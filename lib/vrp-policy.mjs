import {staticCommandList} from './command-policy.mjs';
import {parseVrpDiagnostic,matchesDiagnosticRule} from './vrp-diagnostic.mjs';

const iface=/^(?:(?:100GE|200GE|400GE|800GE|50GE|40GE|25GE|10GE|GE|XGE|GigabitEthernet|XGigabitEthernet|Ethernet) ?\d{1,3}\/\d{1,3}\/\d{1,3}(?::\d{1,2})?|(?:Vlanif|Eth-Trunk|LoopBack|MEth|Nve) ?\d{1,5})(?:\.\d{1,5})?$/i;
export const isVrpPort=value=>iface.test(value);

const blocked=reason=>({allowed:false,reason:'华为 VRP '+reason+'，命令未发送。'});
const configurations=['current-configuration','saved-configuration','configuration','this'];
const sensitive=['history-command','local-user','password','private-key','aaa','rsa','dsa','ecc','file','keychain','key-pair','pki'];
const authenticationServers=['radius-server','hwtacacs-server','tacacs-server'];
const namedSecret=/\b(?:password|passphrase|secret|cipher|private-key|key-string|authentication-key(?:id)?|shared-key|token|credentials?)\b/i;
const credentialValue=/(?:^|[ "'^-])(?:password|passphrase|secret|cipher|key-string|shared-key|private-key|authentication-key|token)(?: *[=:] *| +)[^ |]/i;
// A routing community is a route attribute. An SNMP community may be a credential.
const communityValue=/(?:^|[ "'^])community(?: *[=:] *| +)(?!(?:read|write)(?: *\|| *$))[^ |]/i;
const fileOperation=/(?:^| )(?:save|export|redirect|file|filename|file-name)(?: |$)|\.\.|(?:^|[ "'])(?:[\w.-]+:)?\/|\.(?:log|txt|zip|cfg|dat|tar|gz)\b/i;

function outputFilter(text){
  const value=text.trim();
  if(/^(count|no-more)$/i.test(value))return ' | '+value.toLowerCase();
  const match=/^(include|in|exclude|begin) +(.+)$/i.exec(value);
  if(!match)return null;
  const op=match[1].toLowerCase();
  return ' | '+(op==='in'?'include':op)+' '+match[2];
}

// Classify risk separately from syntax. New display topics and arguments are
// device-defined. Even abbreviated sensitive topics must keep their safeguards.
function displayRisk(topic,base,command){
  const matches=name=>name.startsWith(topic) || topic.startsWith(name+'-');
  if(matches('diagnostic-information') || fileOperation.test(base)){
    return {category:'sensitive',redacted:true,
      reason:'诊断采集或文件操作可能增加设备负载、读取或写入文件。每次需人工审批，仅终端返回内容会脱敏。'};
  }
  // Only this specific command and its common abbreviations return the
  // device text. Short, ambiguous prefixes retain the protected treatment.
  if(topic.length>=3 && 'current-configuration'.startsWith(topic)){
    return {category:'configuration',rawConfiguration:true,redacted:false,
      reason:'读取当前配置在接入授权后默认免逐条审批。模型和共享终端会收到未脱敏的配置原文，内容可能进入对话历史。'};
  }
  if(configurations.some(matches)){
    return {category:'configuration',redacted:true,
      reason:'读取配置每次需人工审批。仅返回脱敏后的配置，接口、网络地址、路由和拓扑仍可见。'};
  }
  if(sensitive.some(matches) || namedSecret.test(command) || (topic!=='bgp' && /(?:^| )community(?: |$)/i.test(command)) ||
     (authenticationServers.some(matches) && !/^display \S+ statistics$/i.test(base)) ||
     (matches('snmp-agent') && !/^display snmp-agent (?:statistics|sys-info version)$/i.test(base))){
    return {category:'sensitive',redacted:true,
      reason:'查询可能包含凭据、密钥或历史输入，每次需人工审批。只向助手和共享终端返回脱敏内容。'};
  }
  return {category:'query',reason:'VRP 普通 display 查询，接入授权后默认免逐条审批，仍遵循命令策略'};
}

export function classifyVrp(source){
  // Validate before trimming. Even a trailing newline, tab or '?' is a keystroke.
  if(typeof source!=='string' || /[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]|[^\S ]/u.test(source) || !source.trim())
    return blocked('只接受单行可见文本，请去掉换行、制表符及控制字符');
  if(Buffer.byteLength(source)>2048)return blocked('单条查询最多 2048 字节，请缩小查询范围');
  if(source.includes('?'))return blocked('问号会触发交互式帮助，请在人工终端查看帮助');
  const [raw,...pipes]=source.split('|');
  if(/[;<>&\x60]|\$\(/.test(source) || /[#\\$]/.test(raw))
    return blocked('不支持输出重定向、命令拼接或脚本表达式');
  // Preserve quoted spaces and case in identifiers, patterns and arguments.
  const base=raw.trim().replace(/"[^"]*"|'[^']*'| +/g,m=>m[0]===' '?' ':m);
  const lower=base.toLowerCase();
  if(!lower.startsWith('display ')){
    if(pipes.length)return blocked('仅 display 查询可使用输出过滤');
    if(lower==='dir')return {allowed:true,command:'dir',category:'query',reason:'VRP 目录查询'};
    const probe=parseVrpDiagnostic(base);
    if(!probe)return blocked('请写全 display 并附上查询内容（如 display version），不支持进入配置视图或单独提交操作命令');
    if(probe.error)return blocked(probe.error);
    const extended=probe.name==='tracert' && probe.options.get('-m')>64;
    return {allowed:true,command:probe.command,category:'diagnostic',ordinaryDiagnostic:!extended,
      reason:extended?'tracert 最大跳数超过 64，可能长时间占用终端，每次需人工审批。':
        '普通单目标诊断会发出探测报文，接入授权后默认免逐条审批，仍遵循命令策略。'};
  }
  const topic=/^display ([a-z0-9][\w.-]*)(?: |$)/i.exec(base)?.[1]?.toLowerCase();
  if(!topic)return blocked('请在 display 后填写设备查询子命令');
  const filters=pipes.map(outputFilter);
  if(filters.includes(null))return blocked('输出过滤可用 | include（或 | in）、| exclude、| begin 加匹配内容，或 | count、| no-more');
  if(credentialValue.test(source) || (topic!=='bgp' && communityValue.test(source)))
    return blocked('请勿在命令或过滤条件中填写凭据值');
  const canonical=base.replace(/^display \S+/i,'display '+topic)
    .replace(/^display interface (brief|description|counters(?: errors)?)$/i,m=>m.toLowerCase())
    .replace(/^display current-configuration interface(?= |$)/i,m=>m.toLowerCase());
  const command=canonical+filters.join('');
  if(Buffer.byteLength(command)>2048)return blocked('整理后超过 2048 字节，请缩小查询范围');
  return {allowed:true,command,...displayRisk(topic,canonical,command)};
}

// VRP's pipe modifies output. It must never be evaluated as a second program
// independently whitelisted by a Linux rule. Retain support for quoted rules.
function ruleSource(text){
  if(!/['"]/.test(text))return text;
  const parsed=staticCommandList(text);
  if(parsed?.every(step=>!step.separator || step.separator==='|'))
    return parsed.map(step=>step.argv.join(' ')).join(' | ');
  return text;
}
function portWords(base){
  // Split attached port numbers so a rule ending in "25GE" covers both
  // "25GE 1/0/1" and "25GE1/0/1" without swallowing an existing prefix.
  return base.toLowerCase().trim().split(/ +/).flatMap(word=>
    iface.test(word)?word.split(/(?<=[a-z])(?=\d)/):[word]);
}
function comparison(text,rule=false){
  // For restrictive rules, quoted and unquoted arguments must both match.
  const [base,...filters]=text.replace(/["']/g,'').split('|');
  const probe=/^(?:ping|tracert)(?: |$)/i.test(base.trim())?parseVrpDiagnostic(base,{rule}):null;
  return {words:portWords(base),probe,filters:filters.map(f=>f.toLowerCase().trim().replace(/ +/g,' ').replace(/^in(?= |$)/,'include'))};
}

function exactKey(decision){
  if(!decision.allowed)return null;
  // Equate split/attached interface numbers only in a port position. Never
  // fold opaque instance names or drop a later filter from an allowance.
  const [base,...filters]=decision.command.split(' | ');
  const port=/^(display (?:current-configuration )?(?:(?:ip|ipv6|transceiver|lldp neighbor|mac-address|arp|stp) )?interface |display port vlan )(.+?)( (?:transceiver(?: verbose)?|verbose|brief|counters(?: errors)?|description))?$/i.exec(base);
  if(!port || !iface.test(port[2]))return decision.command;
  return [portWords(base).join(' '),...filters].join(' | ');
}

function deniedBy(actual,entry){
  if(entry.all)return true;
  if(!entry.filters.every((f,i)=>actual.filters[i]===f || actual.filters[i]?.startsWith(f+' ')))return false;
  if(actual.probe && entry.probe && !entry.probe.error)return matchesDiagnosticRule(actual.probe,entry.probe);
  return entry.words.every((word,i)=>{
    const supplied=actual.words[i];
    return supplied===word || (supplied && supplied!=='ip' && /^[a-z][a-z-]*$/.test(supplied) && word.startsWith(supplied));
  });
}

const familyRule=text=>/^display +\*$/i.test(text.trim());
export function vrpCommandPolicy(scopes){
  const rules=scopes.map(({scope,label,rule})=>({scope,label,
    deny:rule.deny.map(text=>({text,all:text==='ALL',
      ...comparison(ruleSource(text).trim().replace(/^(display(?: +current-configuration)?|ping|tracert) +\*$/i,'$1'),true)})),
    allow:rule.allowEnabled?rule.allow.map(text=>{
      if(text==='ALL')return text;
      if(familyRule(text))return 'display *';
      const literal=classifyVrp(text);
      return exactKey(literal.allowed?literal:classifyVrp(ruleSource(text)));
    }):[]
  }));
  return source=>{
    const decision=classifyVrp(source);
    if(!decision.allowed)return decision;
    const actual=comparison(decision.command);
    for(const {scope,label,deny} of rules){
      const i=deny.findIndex(entry=>deniedBy(actual,entry));
      if(i!==-1)return {allowed:false,scope,ruleIndex:i+1,reason:label+'黑名单第 '+(i+1)+' 条禁止此命令（'+deny[i].text+'）'};
    }
    for(const {scope,label,allow} of rules){
      if(!allow.length || allow.includes('ALL'))continue;
      if(allow.includes('display *') && decision.command.startsWith('display '))continue;
      if(!allow.includes(exactKey(decision)))
        return {allowed:false,scope,reason:label+'白名单未包含这条完整的 VRP 查询，请核对参数和过滤条件'};
    }
    return decision;
  };
}

export function requireVrpQuery(command,view){
  const kind=classifyVrp(command);
  if(!kind.allowed)throw new Error(kind.reason);
  if(!isVrpUserView(view))throw new Error('华为 VRP 受管查询仅限 <设备名> 用户视图，请人工核实视图后交还。命令未发送。');
  return kind;
}
export function isVrpUserView(view){
  return typeof view==='string' && /^<[^<>\r\n]+>$/.test(view);
}
export function requireBash(target,feature){
  if(target?.terminalType==='vrp')throw new Error('华为 VRP 终端暂不支持'+feature+'。请在人工终端操作。');
}

// The inventory (never a tool argument) selects the device. No Linux-specific
// feature may open a connection on its own while checking compatibility.
export function checkVrpOperation(op,args){
  if(op==='interact')throw new Error('华为 VRP 确认、密码和按键需操作者在共享终端接管，未发送输入。请用 env_terminal_state 续查。');
  if(op==='run' && (args.mode===undefined || args.mode==='native') && !Object.hasOwn(args,'planId'))return;
  if(['policy','shortcuts','connect','terminal_state'].includes(op))return;
  throw new Error('华为 VRP 受管终端暂不支持账号切换、文件交换、命令组或隔离交互。请使用默认模式提交单条查询。');
}
