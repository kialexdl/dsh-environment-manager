// Operator configuration only. Never evaluate a user-supplied shell template.
const suRoot=/^(?:(?:\/usr)?\/bin\/)?su(?: (?:-|--login|-l))?(?: root)?$/;
const sudoRoot=/^(?:(?:\/usr)?\/bin\/)?sudo (?:-i|-iu root|-u root -i|-i -u root|-u root|-n -i|-n -u root)(?: --)?$/;
const word=/^[A-Za-z0-9_@+.=:,/-]+$/;

// Only these standard su invocations can receive Bash's fixed startup arguments.
// Everything else, including site wrappers and sudo -i, keeps its configured argv.
const managedSu=/^((?:(?:(?:\/usr)?\/bin\/)?sudo +)?(?:(?:\/usr)?\/bin\/)?su)(?: +(-|--login|-l))?(?: +root)?$/;
function managedRootSpec(command,user) {
  if(user!=='root' || typeof command!=='string')return null;
  return managedSu.exec(command);
}
export function supportsManagedRoot(command,user) {return !!managedRootSpec(command,user);}
export function managedRootInvocation(command,user,programForLogin) {
  const match=managedRootSpec(command,user);
  if(!match)return null;
  const login=!!match[2];
  const program=programForLogin(login);
  const quote=value=>"'"+value.replaceAll("'","'\\''")+"'";
  // su takes no -c option: the target Bash receives -c after the option
  // terminator, preserving job control on the shared terminal.
  return match[1]+(login?' --login':'')+' -- root --noprofile --norc -pc '+quote(program);
}

export function parseRunAsLauncher(command,user='root') {
  if(user!=='root' || typeof command!=='string' || /[\x00-\x1f\x7f]/.test(command)) return null;
  const line=command.trim().replace(/ +/g,' ');
  if (/^(?:(?:\/usr)?\/bin\/)?sudo su(?: root)?$/.test(line)) return {kind:'sudo-su',argv:['/usr/bin/sudo','/usr/bin/su']};
  if (suRoot.test(line)) return {kind:'su',argv:['/usr/bin/su']};
  if (sudoRoot.test(line)) return {kind:'sudo',argv:['/usr/bin/sudo',...(line.split(' ').includes('-n')?['-n']:[]),'-u','root','--']};
  const parts=line.split(' ');
  const [file]=parts;
  if (parts.at(-1)!=='{command}' || parts.at(-2)!=='--' || !file?.startsWith('/') ||
      !parts.slice(0,-1).every(p=>word.test(p)) || file.split('/').some(p=>p==='.'||p==='..')) return null;
  // Only a site adapter under the dedicated administrative program roots can forward
  // a fixed argv. Interpreters and system shells are not a configurable launcher.
  if (!/^\/(?:opt\/[^/]+\/(?:[^/]+\/)*|usr\/local\/s?bin\/)[A-Za-z0-9_.+-]+$/.test(file) ||
      /^(?:su|sudo|(?:ba|da|k|c|z|fi)?sh|env|python[.\d]*|perl|ruby|node)$/.test(file.split('/').at(-1))) return null;
  return {kind:'wrapper',argv:parts.slice(0,-1)};
}

export function selectRunAsLauncher(login,runAs,profile) {
  if (login==='root' || login===runAs) return {kind:'direct',argv:[]};
  const result=parseRunAsLauncher(profile?.command,profile?.user);
  if (!result || profile?.user!=='root') throw new Error('请在主机的登录设置中配置可执行固定巡检的 root 切换命令（su、sudo 或带 {command} 的站点程序）');
  return result;
}

// Match the complete reviewed line only. Do not rewrite arbitrary shell syntax,
// quoted data, pipelines, login shells, root switches, or su -c commands.
const persistentBash = /^ *((?:export +TMOUT=0 *(?:;|&&) *)?(?:cd +(?:-- +)?(?:\/[a-zA-Z0-9_./+@-]*|'\/[^'\r\n]*'|"\/[a-zA-Z0-9_. +@/-]*") *&& *)?)((?:(?:\/usr)?\/bin\/)?su +(?:-s +\/bin\/bash|--shell(?: +|=)\/bin\/bash) +)([a-zA-Z_][a-zA-Z0-9_.-]{0,63}) *;? *$/;
export function persistentBashSpec(command) {
  if(typeof command!=='string' || /[\x00-\x1f\x7f]/.test(command))return null;
  const match=persistentBash.exec(command);
  return match && match[3]!=='root'?{prefix:match[1],launcher:match[2],user:match[3]}:null;
}
