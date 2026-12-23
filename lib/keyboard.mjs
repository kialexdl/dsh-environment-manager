// Only named keys may introduce terminal controls. Text is never interpreted
// as escape syntax or translated to a shell command.
const maxInputs=32;
const maxBytes=1024;
const forbidden=/[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029]/u;
const keys={
  Escape:'\x1b',Enter:'\r',Tab:'\t',Backspace:'\x7f',Space:' ',
  ArrowUp:'\x1b[A',ArrowDown:'\x1b[B',ArrowRight:'\x1b[C',ArrowLeft:'\x1b[D',
  Home:'\x1b[H',End:'\x1b[F',PageUp:'\x1b[5~',PageDown:'\x1b[6~',
  Insert:'\x1b[2~',Delete:'\x1b[3~'
};
for(const letter of 'ABCDEFGKLNPRUWXYZ')keys['Ctrl+'+letter]=String.fromCharCode(letter.charCodeAt(0)-64);
const aliases={Esc:'Escape',Return:'Enter',Up:'ArrowUp',Down:'ArrowDown',Left:'ArrowLeft',Right:'ArrowRight'};
// A submit, interrupt, end-of-input or suspend may immediately change the
// receiver. Never queue further bytes behind it in the same request.
const standalone=new Set(['Ctrl+C','Ctrl+D','Ctrl+Z']);

export const inputsSchema={
  type:'array',minItems:1,maxItems:maxInputs,
  description:'通用键盘，最多 32 项、合计 1024 字节。每项仅含 key（按键）或 text（可见文字），例如 [{"key":"ArrowDown"},{"key":"Enter"}]。回车只能放在末尾，Ctrl+C、Ctrl+D、Ctrl+Z 必须单独发送。不可与外层 text、key、enter 混用。',
  items:{
    type:'object',additionalProperties:false,minProperties:1,maxProperties:1,
    properties:{
      key:{type:'string',enum:[...Object.keys(keys),...Object.keys(aliases)]},
      text:{type:'string',minLength:1,maxLength:maxBytes,description:'原样输入，不自动回车，不含控制字符。'}
    }
  }
};

export function keyboardAnswer(args){
  if(['text','key','enter'].some(k=>Object.hasOwn(args,k)))
    throw new Error('inputs 与外层 text、key、enter 互斥');
  const {inputs}=args;
  if(!Array.isArray(inputs) || !inputs.length || inputs.length>maxInputs)
    throw new Error('inputs 需要 1 至 32 项按键或文字');
  const texts=[],labels=[];
  let bytes='',size=0;
  for(const [index,item] of inputs.entries()){
    if(!item || typeof item!=='object' || Array.isArray(item) || Reflect.ownKeys(item).length!==1 ||
       !(Object.hasOwn(item,'text') || Object.hasOwn(item,'key')))
      throw new Error('inputs 每项只能提供 text 或 key 其中一种');
    let value;
    if(Object.hasOwn(item,'text')){
      value=item.text;
      if(typeof value!=='string' || !value.length || value.length>maxBytes || forbidden.test(value))
        throw new Error('inputs 的 text 需要单行可见文字，最多 1024 字节');
      texts.push(value);
      labels.push(JSON.stringify(value));
    }else{
      const key=item.key;
      if(typeof key!=='string')throw new Error('inputs 的 key 须为按键名');
      const name=Object.hasOwn(aliases,key)?aliases[key]:key;
      if(!Object.hasOwn(keys,name))throw new Error('inputs 包含不支持的按键');
      if(standalone.has(name) && inputs.length!==1)throw new Error(name+' 必须单独发送，请先确认本轮结果');
      if(name==='Enter' && index!==inputs.length-1)throw new Error('回车只能位于按键序列末尾，请先确认本轮结果');
      value=keys[name];
      labels.push('['+name+']');
    }
    size+=Buffer.byteLength(value);
    if(size>maxBytes)throw new Error('inputs 编码后合计超过 1024 字节');
    bytes+=value;
  }
  return {bytes,label:labels.join(' → '),texts};
}
