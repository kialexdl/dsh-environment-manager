import {isIP,SocketAddress} from 'node:net';

// Local limits for one managed probe. The device checks support for each
// option and interface type on the installed version of VRP.
// A flag can change type across commands. For example, -q is a switch
// for ping and an integer number of probes per hop for tracert.
const common={
  '-a':'address','-i':'interface','-vpn-instance':'instance','-v':true,
  '-s':[0,9600],'-tos':[0,255],'-dscp':[0,63]
};
const profiles={
  ping:{
    ...common,'-d':true,'-f':true,'-n':true,'-q':true,'-r':true,'-ri':true,'-system-time':true,
    '-p':'pattern','-c':[1,5],'-t':[1,60000],'-m':[1,60000],'-h':[1,255],'-8021p':[0,7]
  },
  tracert:{
    ...common,'-d':true,'-n':true,'-f':[1,255],'-m':[1,255],'-p':[1,65535],
    '-q':[1,5],'-w':[1,60000]
  }
};
const portNumber=/^\d+(?:[/:.]\d+)*$/;
const portType=/^\d*[a-z][a-z-]*$/i;
const port=/^\d*[a-z][a-z-]* ?\d+(?:[/:.]\d+)*$/i;

function addressKey(value,family){
  if(!value || value.includes('%'))return null;
  const version=isIP(value);
  if(!version || (family && version!==family))return null;
  return version===6?new SocketAddress({address:value,family:'ipv6'}).address:value;
}

// A deny rule may omit the destination and may end with a bare option.
// Only comparison keys use folded case and canonical addresses. Keep the
// original argument spelling and order in approvals, audit and device input.
export function parseVrpDiagnostic(base,{rule=false}={}){
  const words=base.trim().split(/ +/);
  const name=words[0].toLowerCase();
  if(!Object.hasOwn(profiles,name))return null;
  const profile=profiles[name];
  let i=1;
  const protocol=words[i]?.toLowerCase();
  const command=[name];
  let family=rule?null:4;
  if(protocol==='ip' || protocol==='ipv6'){
    family=protocol==='ip'?4:6;
    command.push(protocol);
    i++;
  }
  const options=new Map();
  while(words[i]?.startsWith('-')){
    const flag=words[i++].toLowerCase();
    const type=profile[flag];
    if(!type)return {error:name+' 参数未识别，请检查拼写或在人工终端操作'};
    if(options.has(flag))return {error:name+' 参数 '+flag+' 不可重复'};
    command.push(flag);
    if(type===true){
      options.set(flag,true);
      continue;
    }
    if(rule && i===words.length){
      options.set(flag,null);
      break;
    }
    let value=words[i++];
    if(!value || value.startsWith('-'))return {error:name+' 参数 '+flag+' 缺少取值'};
    let key=value.toLowerCase();
    if(type==='address'){
      key=addressKey(value,family);
      if(!key)return {error:name+' -a 需填写与目标同版本的源地址'};
    }else if(type==='interface'){
      if(portType.test(value) && portNumber.test(words[i]))value+=' '+words[i++];
      if(!port.test(value))return {error:name+' -i 需填写出接口，如 Vlanif100 或 25GE 1/0/1'};
      key=value.toLowerCase().replace(' ','');
    }else if(type==='instance'){
      if(!/^[\p{L}\p{N}_][\p{L}\p{N}_.:@-]*$/u.test(value))
        return {error:name+' -vpn-instance 需填写单个实例名'};
    }else if(type==='pattern'){
      if(!/^[a-f0-9]{1,8}$/i.test(value))return {error:'ping -p 需填写 1 至 8 位十六进制数'};
    }else{
      const [min,max]=type;
      if(!/^(0|[1-9]\d*)$/.test(value) || Number(value)<min || Number(value)>max)
        return {error:name+' 参数 '+flag+' 仅允许 '+min+' 至 '+max+' 的整数'};
      key=Number(value);
    }
    command.push(value);
    options.set(flag,key);
  }
  if(options.has('-tos') && options.has('-dscp'))return {error:name+' 的 -tos 和 -dscp 只能选择一项'};
  if(name==='tracert' && options.get('-m') && options.get('-f')>options.get('-m'))
    return {error:'tracert 的 -f 起始跳数不能大于 -m 最大跳数'};
  const target=addressKey(words[i],family);
  if(i<words.length){
    if(!target || i+1!==words.length)return {error:name+' 末尾仅允许一个目标地址，使用 IPv6 时请写 '+name+' ipv6'};
    command.push(words[i]);
  }else if(!rule)return {error:name+' 缺少目标地址，如 '+name+' -a 192.0.2.1 192.0.2.2'};
  return {name,command:command.join(' '),family,options,target};
}

export function matchesDiagnosticRule(actual,rule){
  if(rule.name!==actual.name)return false;
  if(rule.family && rule.family!==actual.family)return false;
  if(rule.target && rule.target!==actual.target)return false;
  for(const [flag,value] of rule.options){
    if(!actual.options.has(flag) || (value!==null && actual.options.get(flag)!==value))return false;
  }
  return true;
}
