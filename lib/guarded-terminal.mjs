import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';

const guard=readFileSync(new URL('./elevation_guard.py',import.meta.url),'utf8').replaceAll('\r\n','\n');
const bootstrap=readFileSync(new URL('./pty_bootstrap.py',import.meta.url),'utf8');
const quote=s=>"'"+s.replaceAll("'","'\"'\"'")+"'";
const broken=()=>new Error('远端交互终端已中断，已提交操作请勿重试');

export function guardProgram(startup,cols,rows){
  const hello=randomBytes(16).toString('hex');
  const payload=Buffer.from(JSON.stringify([guard,startup || '',cols,rows,hello]));
  const sum=createHash('sha256').update(payload).digest('hex');
  const command='exec /usr/bin/python3 -I -S -u -c '+quote(bootstrap)+' '+payload.length+' '+sum;
  return {command,payload,hello};
}

// Native SSH and Node SSH use the same verified remote helper. Unsupported hosts
// retain their normal shell and manual authentication.
export class GuardedTerminal {
  constructor(owner){this.owner=owner;this.buffer='';this.canSend=false;this.started=false;this.requests=new Map();this.serial=0;}
  async open(body){
    const {command,payload,hello}=guardProgram(body.startup,body.cols,body.rows);
    const stream=await new Promise(resolve=>this.owner.client.exec(command,(err,s)=>resolve(err?null:s)));
    if(!stream)return false;
    this.stream=stream;
    stream.setEncoding('utf8');stream.stderr.resume();
    return new Promise((resolve,reject)=>{
      let settled=false, preambleBytes=0;
      const greeting=JSON.stringify(['available',hello]);
      const finish=(err,value)=>{
        if(settled)return;
        settled=true;clearTimeout(timer);
        if(err)reject(err);else resolve(value);
      };
      const stop=()=>{
        if(this.closed)return;
        this.closed=true;this.receipt?.(false);
        if(this.started){finish(broken());this.owner.stop(broken());}
        else finish(null,false);
      };
      const timer=setTimeout(()=>{stream.destroy();stop();},6000);
      stream.on('error',stop);stream.once('close',stop);
      stream.on('data',part=>{
        if(this.closed)return;
        try{
          this.buffer+=part;
          let index;
          while((index=this.buffer.indexOf('\n'))>=0) {
            if(index>65536)throw broken();
            const line=this.buffer.slice(0,index);this.buffer=this.buffer.slice(index+1);
            if(!this.started){
              // A login wrapper or SSH rc file can print a notice before exec.
              // Only our per-channel greeting admits the protocol; no banner
              // content can become a readiness or credential response.
              preambleBytes+=Buffer.byteLength(line)+1;
              if(preambleBytes>65536)throw broken();
              if(line===greeting){this.started=true;stream.write('start\n');}
              continue;
            }
            const [op,value]=JSON.parse(line);
            if(op==='ready' && value===true)finish(null,true);
            else if(this.started && op==='out' && typeof value==='string')this.owner.onOutput(Buffer.from(value,'base64'));
            else if(op==='canSend')this.canSend=value===true;
            else if(op==='inputEcho')this.owner.onInputEcho?.(Buffer.from(value,'base64'));
            else if((op==='identity' || op==='runInput') && Array.isArray(value)){
              const pending=this.requests.get(value[0]);
              if(pending){this.requests.delete(value[0]);pending(value[1]);}
            }
            else if(op==='receipt' && Array.isArray(value) && value.length===2){
              if(value[0]===this.receiptSerial)this.receipt?.(value[1]===true);
            }
            else throw broken();
          }
          if(this.buffer.length>65536)throw broken();
        }catch{stream.destroy();stop();}
      });
      stream.write(payload);
    });
  }
  frame(op,value){
    return new Promise((ok,bad)=>this.stream.write(JSON.stringify([op,value])+'\n',e=>e?bad(broken()):ok({})));
  }
  identity(pid){return this.request('identity',[pid]);}
  async request(op,args){
    const serial=++this.serial;
    const answer=new Promise(resolve=>this.requests.set(serial,resolve));
    let timer;
    try{
      await this.frame(op,[serial,...args]);
      return await Promise.race([answer,new Promise(resolve=>{timer=setTimeout(()=>resolve(null),2500);})]);
    }finally{clearTimeout(timer);this.requests.delete(serial);}
  }
  async send(password,paste=false){
    if((!paste && !this.canSend) || this.receipt || typeof password!=='string' || !password || Buffer.byteLength(password)>4095 || /[\p{Cc}\p{Cs}\u2028\u2029]/u.test(password))
      throw new Error('远端尚未确认安全的密码提示，请使用私密输入');
    this.canSend=false;
    const serial=++this.serial;this.receiptSerial=serial;
    const sent=new Promise((ok,bad)=>{this.receipt=value=>value?ok({sent:true}):bad(new Error('密码提示已改变，未发送'));});
    sent.catch(()=>{});
    try{
      await this.frame(paste?'paste':'password',[serial,Buffer.from(password).toString('base64')]);
      return await sent;
    }finally{this.receipt=null;}
  }
  close(){this.closed=true;this.receipt?.(false);for(const done of this.requests.values())done(null);this.requests.clear();this.stream?.destroy();}
}
