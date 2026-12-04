import {readFileSync} from 'node:fs';
const guard=readFileSync(new URL('./elevation_guard.py',import.meta.url),'utf8');
const quote=value=>"'"+value.replaceAll("'","'\"'\"'")+"'";
const options=(cols,rows)=>({term:'xterm-256color',cols,rows,width:0,height:0});
const error=()=>new Error('独立切换终端无法继续，原登录终端仍可使用');
function execute(client,command,settings={}) {
  return new Promise((ok,bad)=>client.exec(command,settings,(err,stream)=>err?bad(error()):ok(stream)));
}
/** One real SSH exec channel per operator switch. Saved passwords never enter an SSH shell's input stream. */
export class ElevationShell {
  constructor(owner) {
    this.owner=owner;
    this.guarded=false;
    this.canSend=false;
    this.used=false;
    this.tail=Buffer.alloc(0);
    this.buffer='';
  }
  async checkGuard(client) {
    const probe=await execute(client,"test -r /proc/self/status && python3 -c 'import fcntl,pty,termios,select,signal' >/dev/null 2>&1");
    if(this.owner.closed){probe.destroy();throw error();}
    this.probe=probe;
    try {
      probe.resume();probe.stderr.resume();
      return await new Promise(resolve=>{
        probe.once('error',()=>resolve(false));
        probe.once('close',code=>resolve(code===0));
      });
    } finally {this.probe=null;}
  }
  async open({command,hasPassword,cols,rows}) {
    const c=this.owner.client;
    this.guarded=!!hasPassword && await this.checkGuard(c);
    if (this.owner.closed) throw error();
    const remote=this.guarded?'exec python3 -u -c '+quote(guard)+' '+quote(command)+' '+cols+' '+rows:command;
    const stream=await execute(c,remote,this.guarded?{}:{pty:options(cols,rows)});
    if (this.owner.closed) {stream.destroy();throw error();}
    this.stream=stream;
    stream.on('error',()=>this.owner.stop(error()));
    const ready=new Promise((ok,bad)=>{
      stream.once('close',()=>{
        bad(error());this.owner.stop(new Error('切换终端已结束'));
      });
      if (this.guarded) {
        // The helper writes framed stdout only. Tracebacks and server diagnostics must never enter replay.
        stream.stderr.resume();
        stream.setEncoding('utf8');
        stream.on('data',part=>{
          try {
            this.buffer+=part;
            let offset;
            while((offset=this.buffer.indexOf('\n'))>=0) {
              if(offset>65536)throw error();
              const [op,val]=JSON.parse(this.buffer.slice(0,offset));
              this.buffer=this.buffer.slice(offset+1);
              if (op==='ready' && val===true) ok();
              else if (op==='out' && typeof val==='string') this.output(Buffer.from(val,'base64'));
              else if (op==='canSend') this.canSend=val===true && !this.used;
              else if (op==='receipt') this.receipt?.(val===true);
            }
            if(this.buffer.length>65536)throw error();
          } catch {bad(error());this.owner.stop(error());}
        });
      } else {
        stream.on('data',chunk=>this.owner.onOutput(chunk));
        stream.stderr.on('data',chunk=>this.owner.onOutput(chunk));
        ok();
      }
    });
    await ready;
  }
  output(bytes) {
    if (this.owner.closed) return;
    if (!this.secret) {this.owner.onOutput(bytes);return;}
    const data=Buffer.concat([this.tail,bytes]), mask=this.secret;
    let cursor=0,at;
    while ((at=data.indexOf(mask,cursor))>=0) {
      if(at>cursor)this.owner.onOutput(data.subarray(cursor,at));
      this.owner.onOutput(Buffer.from('••••'));
      cursor=at+mask.length;
    }
    let left=Math.min(mask.length-1,data.length-cursor);
    while(left>0 && !data.subarray(data.length-left).equals(mask.subarray(0,left))) left--;
    if(cursor<data.length-left)this.owner.onOutput(data.subarray(cursor,data.length-left));
    this.tail=Buffer.from(data.subarray(data.length-left));
  }
  write(data) {
    return new Promise((ok,bad)=>this.stream.write(data,err=>err?bad(error()):ok({})));
  }
  frame(op,data) {return this.write(JSON.stringify([op,data])+'\n');}
  input(data) {
    this.used=true;
    this.canSend=false;
    return this.guarded?this.frame('input',data):this.write(Buffer.from(data,'base64'));
  }
  resize(cols,rows) {
    if(this.guarded)return this.frame('resize',[cols,rows]);
    this.stream.setWindow(rows,cols,0,0);return {};
  }
  async send(password) {
    if(!this.guarded || !this.canSend || this.used || typeof password!=='string' || !password.length ||
      /[\x00-\x1f\x7f]/.test(password)) throw new Error('远端尚未确认可安全接收已存密码，请在终端手动输入');
    this.used=true;this.canSend=false;this.secret=Buffer.from(password);
    // Keep possible nonstandard application echo out of live output and scrollback, even across packet boundaries.
    try {
      return await new Promise((ok,bad)=>{
        this.receipt=sent=>sent?ok({sent:true}):bad(new Error('远端密码输入状态已改变，未发送密码'));
        this.frame('password',this.secret.toString('base64')).catch(bad);
      });
    } finally {this.receipt=null;}
  }
  close() {
    this.probe?.destroy?.();
    this.stream?.destroy?.();
    this.receipt?.(false);
    this.secret?.fill(0);
    this.secret=null;
    this.tail=Buffer.alloc(0);
  }
}
