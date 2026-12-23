import {StringDecoder} from 'node:string_decoder';

// Only the active, uncommitted line can be a prompt. Keep the raw byte
// stream separate for the terminal viewer. Bound the cursor as well as text.
const width=8192;
export class VrpParser {
  decoder=new StringDecoder('utf8');
  escape='';
  params='';
  constructor(line){this.line=line;this.reset();}
  reset(){
    this.cells=[];this.cursor=0;this.clipped=false;
  }
  get active(){return this.cells.join('');}
  get complete(){
    // VRP may backspace over blanks used to erase a pager marker.
    if(this.escape || this.decoder.lastNeed || this.clipped || this.cursor>this.cells.length)return false;
    return this.cells.slice(this.cursor).every(c=>c===' ');
  }
  control(final){
    const n=Number(this.params);
    if(final==='m' || final==='h' || final==='l')return;
    if(final==='K'){
      if(n===0)this.cells.length=Math.min(this.cells.length,this.cursor);
      if(n===2)this.cells.length=0;
      if(n===1)this.cells.fill(' ',0,this.cursor+1);
      return;
    }
    if(!Number.isSafeInteger(n) || n<0)return;
    if(final==='D')this.cursor=Math.max(0,this.cursor-(n||1));
    if(final==='C')this.cursor=Math.min(width,this.cursor+(n||1));
    if(final==='G')this.cursor=Math.min(width,(n||1)-1);
  }
  feed(bytes){
    for(const c of this.decoder.write(bytes)){
      if(this.escape==='esc'){
        this.escape=c==='['?'csi':']P_^X'.includes(c)?'string':'';
        this.params='';
      }else if(this.escape==='csi'){
        if(c>='@' && c<='~'){this.control(c);this.escape='';}
        else if(this.params.length<24)this.params+=c;
      }else if(this.escape==='string'){
        if(c==='\x07' || c==='\x9c')this.escape='';
        if(c==='\x1b')this.escape='end';
      }else if(this.escape==='end'){
        this.escape=c==='\\'?'':'string';
      }else if(c==='\x1b')this.escape='esc';
      else if(c==='\x9b'){this.escape='csi';this.params='';}
      else if('\x90\x9d\x9e\x9f'.includes(c))this.escape='string';
      else if(c==='\r')this.cursor=0;
      else if(c==='\b')this.cursor=Math.max(0,this.cursor-1);
      else if(c==='\n'){
        this.line(this.active,this.clipped);
        this.reset();
      }else if(c==='\t' || (c>=' ' && !(c>='\x7f' && c<='\x9f'))){
        if(this.cursor>=width){this.clipped=true;continue;}
        while(this.cells.length<this.cursor)this.cells.push(' ');
        this.cells[this.cursor++]=c;
      }
    }
  }
}

// Learn the device name only at a user prompt. An arbitrary [section] in
// a banner or configuration dump is never enough to establish a session.
export function vrpPrompt(text,host){
  const view=text.trimEnd();
  const user=/^<([\p{L}\p{N}_.:-]{1,255})>$/u.exec(view);
  if(user && (!host || host===user[1]))return {host:user[1],view};
  if(!host || !/^\[[~*]?[\p{L}\p{N}_.:/()-]{1,512}\]$/u.test(view))return null;
  const path=view.slice(1,-1).replace(/^[~*]/,'');
  return path===host || path.startsWith(host+'-')?{host,view}:null;
}

export function vrpQuestion(line){
  const text=line.trimEnd();
  if(/\[\s*(?:y(?:es)?\s*\/\s*n(?:o)?|n(?:o)?\s*\/\s*y(?:es)?)\s*\][?:：？]?$/i.test(text) ||
    /(?:continue|confirm|are you sure|是否继续|是否确认)\s*[?？]$/iu.test(text))return 'confirm';
  if(/(?:password|passphrase|verification code|one-time code|密码|口令|验证码)\s*[:：?？]?$/iu.test(text))return 'password';
  if(/^\s*-{2,6}\s*more\s*-{2,6}$/i.test(text))return 'pager';
  return null;
}

export const diagnostic=/^\s*(?:error\s*[:：]|warning\s*[:：]|%|\^\s*$|错误[:：])/iu;
