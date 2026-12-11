// Rules describe the submitted command line. Remote programs, scripts, aliases and
// filesystem permissions retain the behaviour of the actual account on the host.
const operators = /^(?:\|&|&&|\|\||[;|&\n])/;
const redirect = /^(?:<>|>>|>\||>&|<&|[<>])/;
const shellKeywords = new Set(['if','then','else','elif','fi','case','in','esac','for','select','while','until','do','done','function','coproc','time','[[',']]','!','{','}']);
const shellSyntax = new Set([...shellKeywords,'.','source','eval']);
const shellNames = new Set(['sh','bash','ash','dash','ksh','zsh','csh','tcsh']);
const sameWord = (a,b) => a.kind===b.kind && a.value===b.value && a.pattern===b.pattern && a.assignment===b.assignment;
const sameTokens = (a,b) => a.length===b.length && a.every((token,i)=>sameWord(token,b[i]));
const basename = word => word.slice(word.lastIndexOf('/')+1);
const assignment = word => /^[a-zA-Z_][a-zA-Z0-9_]*=/.test(word);

function shellWords(source) {
  const tokens=[];
  let word='', start=-1, quote='', pattern=false, quoted=false;
  function finish(end){
    if(start!==-1){
      const token={kind:'word',value:word};
      const raw=source.slice(start,end);
      if(pattern)token.pattern=raw;
      if(!quoted && shellKeywords.has(word))token.keyword=true;
      // The shell treats a quoted assignment name as an executable/argument,
      // whereas a plain name followed by '=' can set the command environment.
      if(assignment(word))token.assignment=assignment(raw);
      tokens.push(token);
    }
    word='';start=-1;pattern=false;quoted=false;
  }
  for(let i=0;i<source.length;i++){
    const c=source[i], rest=source.slice(i);
    if(quote && c===quote){quote='';continue;}
    if(c==='\\' && quote!=="'"){
      if(i+1===source.length)return null;
      const next=source[i+1];
      if(quote==='"' && !'\\"$`\n'.includes(next)){word+=c;continue;}
      if(next!=='\n'){if(start===-1)start=i;word+=next;quoted=true;}
      i++;
      continue;
    }
    if(quote!=="'" && c==='$'){
      // These expansions cannot invoke another command. Their values are unknown
      // when a deny rule compares argv, and their quoting matters to allow rules.
      const variable=/^\$(?:[A-Za-z_][A-Za-z0-9_]*|[0-9@*?#$!_-]|\{[A-Za-z_][A-Za-z0-9_]*\})/.exec(rest);
      if(!variable)return null;
      if(start===-1)start=i;
      pattern=true;word+=variable[0];i+=variable[0].length-1;
      continue;
    }
    if(quote){
      if(quote==='"' && /[`!]/.test(c))return null;
      word+=c;
      continue;
    }
    if(c==="'" || c==='"'){if(start===-1)start=i;quoted=true;quote=c;continue;}
    if(c===' '){finish(i);continue;}
    // Whether '#' starts a comment is an interactive Bash option.
    if(c==='#' && start===-1)return null;
    if(c==='<' && source[i+1]==='<')return null;
    if(c==='&' && source[i+1]==='>')return null;
    const op=operators.exec(rest) || redirect.exec(rest);
    if(op){
      const value=op[0];
      const fd=/^[<>]/.test(value) && !quoted && /^\d+$/.test(word);
      const prefix=fd?word:'';
      if(fd)start=-1;
      finish(i);
      tokens.push({kind:/^[<>]/.test(value)?'redirect':'separator',value:prefix+value});
      i+=value.length-1;
      continue;
    }
    if(/[`{}()!]/.test(c))return null;
    if(/[*?\[\]]/.test(c) || (c==='~' && start===-1))pattern=true;
    if(start===-1)start=i;
    word+=c;
  }
  if(quote)return null;
  finish(source.length);
  return tokens;
}

// All invocations must have literal argv. A stage carries the operator before
// it, so a quoted separator remains data and a continued pipeline stays a pipe.
export function staticCommandList(source) {
  if (typeof source !== 'string' || !source.length || source.length > 4096 ||
      /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/u.test(source)) return null;
  const tokens = shellWords(source);
  if (!tokens?.length) return null;
  const stages = [];
  let argv = [], separator = null;
  for (const token of tokens) {
    if (token.kind === 'word') {
      if (token.pattern || token.value.includes('\n') || (!argv.length && (token.assignment || token.keyword))) return null;
      argv.push(token.value);
    } else {
      if (token.kind !== 'separator' || ![';', '\n', '&&', '||', '|', '|&'].includes(token.value)) return null;
      if (!argv.length) {
        if (token.value === '\n') continue;
        return null;
      }
      stages.push({argv, separator});
      argv = [];
      separator = token.value;
    }
  }
  if (argv.length) stages.push({argv, separator});
  else if (separator !== ';' && separator !== '\n') return null;
  return stages;
}

// Return the visible program invocations inside common dispatchers. A mode
// such as env -S or shell -c interprets another command language, so a scoped
// blacklist cannot be checked from the outer arguments alone.
function invocations(argv) {
  const commands=[];
  while(argv.length){
    const name=basename(argv[0].value);
    if(argv[0].pattern || shellSyntax.has(name))return null;
    if(shellNames.has(name) && argv.slice(1).some(arg=>arg.pattern || /^-[a-zA-Z]*c/.test(arg.value)))return null;
    if(['su','runuser'].includes(name) && argv.slice(1).some(arg=>arg.pattern || /^-(?:[a-zA-Z]*c|-(?:session-)?command)/.test(arg.value)))return null;
    if(name==='xargs' || (name==='find' && argv.some(arg=>['-exec','-ok','-execdir','-okdir'].includes(arg.value))))return null;
    commands.push(argv);
    if(!['exec','builtin','command','env','sudo'].includes(name))break;
    let i=1;
    for(;i<argv.length;i++){
      const arg=argv[i];
      if(arg.pattern)return null;
      if(arg.value==='--'){i++;break;}
      if(name==='env' && assignment(arg.value))continue;
      if(!arg.value.startsWith('-'))break;
      if((name==='sudo' && ['-u','-g','-h','-p','-D','-C','-T','-R','-U'].includes(arg.value)) ||
          (name==='env' && ['-u','--unset','-C','--chdir'].includes(arg.value))){
        if(!argv[++i])return null;
        continue;
      }
      if(name==='sudo' && /^(?:-[nHEbisP]+|--(?:user|group|chdir)=.+)$/.test(arg.value))continue;
      if(name==='command' && arg.value==='-p')continue;
      if(name==='env' && arg.value==='-i')continue;
      return null;
    }
    argv=argv.slice(i);
  }
  return commands;
}

export function parseLine(source) {
  const tokens=shellWords(source);
  if(!tokens)return null;
  const steps=[];
  let words=[], args=[], needTarget=false, trailing=null, separator=null;
  function finishStep(){
    if(needTarget || !words.length)return false;
    let start=0;
    while(start<args.length && args[start].assignment)start++;
    const argv=args.slice(start);
    const commands=invocations(argv);
    if(!commands)return false;
    steps.push({tokens:words,argv,commands,separator});
    words=[];args=[];
    return true;
  }
  for(const token of tokens){
    if(token.kind==='separator'){
      if(token.value==='\n' && !words.length)continue;
      if(!finishStep())return null;
      trailing=token.value;separator=token.value;
      continue;
    }
    trailing=null;
    words.push(token);
    if(token.kind==='redirect'){
      if(needTarget)return null;
      needTarget=true;
    }else if(needTarget)needTarget=false;
    else args.push(token);
  }
  if(trailing && ![';','\n','&'].includes(trailing))return null;
  if(words.length && !finishStep())return null;
  return steps.length?{tokens,steps}:null;
}

function matchesPrefix(argv,prefix) {
  for(let i=0;i<prefix.length;i++){
    if(!argv[i])return false;
    // An argument may expand into multiple words. Once a comparison depends
    // on that expansion, deny conservatively for a matching program/prefix.
    if(argv[i].pattern)return 'unknown';
    if(prefix[i].value===argv[i].value)continue;
    if(i===0 && argv[i].resolvedPaths?.has(prefix[i].value))continue;
    if(i===0 && !prefix[i].value.includes('/') && prefix[i].value===basename(argv[0].value))continue;
    // A whole-command exemption is dispatched as submitted, so its program has
    // no configured absolute path. Mark it explicitly: only then may a path rule
    // fall back to the program name, so a bare invocation cannot bypass it.
    if(i===0 && argv[i].unresolvedProgram && !argv[i].value.includes('/') && prefix[i].value.includes('/') && basename(prefix[i].value)===argv[i].value)continue;
    return false;
  }
  return prefix.length>0;
}
const simpleStep = step=>step.argv.length===step.tokens.length && step.tokens.every(t=>t.kind==='word' && !t.pattern);

function stepMatch(step,pattern) {
  let unknown=false;
  for(const argv of step.commands){
    const match=matchesPrefix(argv,pattern.argv);
    if(match===true)return true;
    if(match==='unknown')unknown=true;
  }
  return unknown?'unknown':false;
}
// Bash uses both a semicolon and an unquoted newline for sequential execution.
function sameSeparator(left,right) {
  return left===right || (left===';' && right==='\n') || (left==='\n' && right===';');
}
function sequenceMatch(line,pattern) {
  let unknown=false;
  for(let start=0;start<=line.steps.length-pattern.length;start++){
    let possible=true, certain=true;
    for(const [i,part] of pattern.entries()){
      const step=line.steps[start+i];
      if(i>0 && !sameSeparator(step.separator,part.separator)){possible=false;break;}
      const match=stepMatch(step,part);
      if(match===false){possible=false;break;}
      if(match==='unknown')certain=false;
    }
    if(possible && certain)return true;
    if(possible)unknown=true;
  }
  return unknown?'unknown':false;
}
function denied(line,source,rule) {
  if(rule.source===source)return true;
  // A bare ALL entry addresses the whole submitted line at every scope.
  if(rule.all)return true;
  if(!line || !rule.line)return false;
  const parts=rule.line.tokens;
  if(parts.at(-1).kind!=='separator' && rule.line.steps.every(simpleStep))return sequenceMatch(line,rule.line.steps);
  // Rules with explicit assignments or redirections can still occur after
  // another command. Start only at an actual command boundary.
  return line.tokens.some((_,i)=>(i===0 || line.tokens[i-1].kind==='separator') &&
    parts.every((part,k)=>{
      const word=line.tokens[i+k];
      return word && (sameWord(word,part) || (part.kind==='separator' && word.kind==='separator' && sameSeparator(word.value,part.value)) ||
        (part.kind==='word' && !part.pattern && word.resolvedPaths?.has(part.value)) ||
        (part.kind==='word' && !part.pattern && word.unresolvedProgram && !word.value.includes('/') && part.value.includes('/') && basename(part.value)===word.value));
    }));
}

// Only the checked executable can take an alternate spelling. Keep the
// submitted tokens and separators for whitelist and whole-sequence rules;
// attach all possible concrete programs without enumerating path combinations.
function markUnresolved(line) {
  if(!line)return;
  for(const step of line.steps)for(const argv of step.commands)if(argv[0])argv[0].unresolvedProgram=true;
}
function attachResolvedPaths(line,stages) {
  if(!line || line.steps.length!==stages.length)return false;
  for(const [i,stage] of stages.entries()){
    const step=line.steps[i];
    if(!simpleStep(step) || step.argv.length!==stage.argv.length ||
        !step.argv.every((token,j)=>token.value===stage.argv[j]) || step.separator!==stage.separator)return false;
    // A whole-command exemption keeps the submitted spelling and resolves no
    // absolute path; matchesPrefix then compares such rules by program name.
    if(stage.paths){
      step.argv[0].resolvedPaths=new Set(stage.paths);
      for(const argv of step.commands.slice(1))if(argv[0])argv[0].unresolvedProgram=true;
    }else{
      for(const argv of step.commands)if(argv[0])argv[0].unresolvedProgram=true;
    }
  }
  return true;
}

const prepare = source=>{
  const trimmed=source.trim();
  const line=parseLine(trimmed);
  // The keyword applies to the whole line, not to a quoted program called "ALL".
  return {source:trimmed,line,all:trimmed==='ALL'};
};
const pass = command=>({allowed:true,reason:'已通过当前命令策略',command});

export function commandPolicy(scopes) {
  const active=scopes.filter(s=>s.rule.deny.length || (s.rule.allowEnabled && s.rule.allow.length));
  const rules=active.map(({scope,label,rule})=>({
    scope,label,
    deny:rule.deny.map(prepare),
    allow:rule.allowEnabled?rule.allow.map(prepare):[]
  }));
  return (command,stages,{unresolvedPrograms=false}={})=>{
    if(typeof command!=='string' || !command.trim() || /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028-\u202e\u2066-\u2069]/u.test(command))
      return {allowed:false,reason:'命令为空或包含终端控制字符'};
    if(!rules.length)return pass(command);
    const source=command;
    const line=parseLine(source);
    if(stages && rules.some(({deny})=>deny.length) && !attachResolvedPaths(line,stages))
      return {allowed:false,reason:'黑名单生效，无法核对这条命令中实际执行的程序'};
    if(!stages && unresolvedPrograms && line)markUnresolved(line);
    let uncertain;
    for(const {scope,label,deny} of rules){
      for(const [i,entry] of deny.entries()){
        const match=denied(line,source,entry);
        if(match===true)return {allowed:false,scope,ruleIndex:i+1,reason:label+'黑名单第 '+(i+1)+' 条禁止此命令（'+entry.source+'）'};
        if(match==='unknown' && !uncertain)uncertain={allowed:false,scope,ruleIndex:i+1,
          reason:label+'黑名单第 '+(i+1)+' 条生效，无法静态核对展开后的参数'};
      }
    }
    if(uncertain)return uncertain;
    for(const {scope,label,deny,allow} of rules){
      if(deny.length && !line)return {allowed:false,scope,reason:label+'黑名单生效，无法静态核对这条命令中的操作'};
      if(!allow.length)continue;
      if(allow.some(entry=>entry.all || entry.source===source || (line && entry.line && sameTokens(entry.line.tokens,line.tokens))))continue;
      if(line && !line.tokens.some(token=>token.kind==='separator' && token.value==='&') && line.steps.every(step=>allow.some(entry=>entry.all || (entry.line && sameTokens(entry.line.tokens,step.tokens)))))continue;
      return {allowed:false,scope,reason:label+'白名单未包含此命令或其中一项操作'};
    }
    return pass(command);
  };
}
