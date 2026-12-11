import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {parseExemptions} from '../lib/task-scope.mjs';
import {argumentExpression, glob} from '../lib/exemption-pattern.mjs';

const shipped = readFileSync(new URL('../lib/approval-exemptions.sudoers', import.meta.url), 'utf8');
const shippedRules = parseExemptions(shipped);

test('the installed command list defines the exemption; removal and an empty file have no fallback', () => {
  const single = '/usr/bin/id -u';
  assert.equal(parseExemptions(single).readCommand('id -u')?.kind, 'configured-commands');
  assert.equal(parseExemptions(single).readCommand('free -m'), null);
  assert.equal(parseExemptions(single.replace('-u', '-g')).readCommand('id -u'), null);
  assert.equal(parseExemptions('# no exempt commands\r\n').enabled, false);
  assert.equal(parseExemptions('!'+single).enabled, false);
  assert.equal(parseExemptions('').readCommand('id -u'), null);
});

test('original shipped operations preserve concrete absolute paths and arguments', () => {
  const p = shippedRules;
  for (const command of ['ip route', 'ip -6 link list dev eth0.11', 'ip addr show dev e:0',
    'uname -asnrvm','cat /etc/os-release','/bin/uptime -s','id -u','whoami','free -m','df -hT']) {
    assert.ok(p.readCommand(command), command);
  }
  for (const command of ['ip link show dev eth123456789012345', 'ip link set dev eth0 down', 'uname -q',
    'cat /etc/shadow','df /tmp','uptime -S','/usr/local/bin/df -h','id -u > /tmp/a','pwd; true',
    'id -u &','id -u | cat /unconfigured','id -u$(id)','pwd\t','pwd $PWD','VAR=foo pwd','cd /tmp','pwd & pwd']) {
    assert.equal(p.readCommand(command), null, command);
  }
  assert.deepEqual(p.readCommand('ip link show').executableCommands,
    ['/usr/sbin/ip link show','/sbin/ip link show','/usr/bin/ip link show','/bin/ip link show']);
  assert.deepEqual(p.readCommand('/bin/ip link show').executableCommands, ['/bin/ip link show']);
});

test('sudoers omitted args allow a static argv, empty quoted spec requires zero, argv glob spans spaces and slashes', () => {
  const p = parseExemptions('/opt/inspect, /opt/noargs "", /opt/log --unit *[0-9]?, /opt/rx ^[[:alpha:]]{1,3}$');
  for (const command of ['inspect','inspect --all extra','noargs','log --unit one two/a7x','rx aBc']) assert.ok(p.readCommand(command), command);
  for (const command of ['noargs a','noargs ""','log --unit x4','rx abcd','rx 3']) assert.equal(p.readCommand(command), null, command);
  assert.equal(p.readCommand('inspect file*'), null);
  assert.ok(p.readCommand("inspect 'file*'"));
});

test('relative executable spelling and catch-all program paths are rejected; path wildcard covers one component', () => {
  const p = parseExemptions('/opt/*/bin/status-* "", /var/lib/collect-[!a-z] --v?');
  assert.ok(p.readCommand('/opt/v1/bin/status-db'));
  assert.ok(p.readCommand('/var/lib/collect-8 --v2'));
  for (const source of ['status-db','./status-db','/opt/v1/extra/bin/status-db','/opt/../bin/status-db',
    '/opt//bin/status-db','/var/lib/collect-z --v2','/var/lib/collect-8 --v']) assert.equal(p.readCommand(source), null, source);
  for (const text of ['all','ALLx','/usr/bin/*','/usr/bin/[A-Z]*','/usr/bin/','/usr/bin/../bin/id', 'alice ALL=(ALL) /bin/id',
    '@include /tmp/all', '#includedir /tmp/x','Cmnd_Alias TOOLS = /bin/id','/bin/pwd,', '/bin/log --flag=value',
    '/bin/log ^ABC','/bin/log [a-', '/bin/log ^([a-z]){9999}$']) assert.throws(() => parseExemptions(text), /第 1 行/, text);
});

test('a whole-command ALL entry exempts every statically checked command and keeps the submitted line', () => {
  const p = parseExemptions('ALL\n');
  assert.equal(p.enabled, true);
  assert.equal(p.all, true);
  for (const command of ['pwd','ls -la /tmp','/usr/bin/rm -rf /tmp/x','pwd && df -h','df -h | sort','probe --unit one']) {
    const plan = p.readCommand(command);
    assert.ok(plan, command);
    assert.equal(plan.whole, true);
    assert.equal(plan.shellCommand, command);
    assert.equal(plan.command, command);
  }
  assert.equal(p.readCommand('pwd && df -h').stages.length, 2);
  // 参数部分仍然可用，例如只放开无参数调用。
  const noArgs = parseExemptions('ALL ""\n');
  assert.ok(noArgs.readCommand('ls'));
  assert.equal(noArgs.readCommand('ls -la'), null);
});

test('negated ALL entries apply in config order and narrow a broad exemption', () => {
  const p = parseExemptions('ALL\n!/usr/bin/rm\n!/bin/rm -rf\n');
  assert.equal(p.readCommand('ls -la').whole, true);
  assert.equal(p.readCommand('rm -rf /tmp/x'), null);
  assert.equal(p.readCommand('/usr/bin/rm /tmp/x'), null);
  assert.equal(parseExemptions('!ALL\n').enabled, false);
  assert.equal(parseExemptions('!ALL\n').readCommand('pwd'), null);
  const narrowed = parseExemptions('ALL, !ALL ""\n');
  assert.ok(narrowed.readCommand('ls -la'));
  assert.equal(narrowed.readCommand('ls'), null);
  // 有路径条目时仍逐条匹配，未被收回的命令继续放行。
  const mixed = parseExemptions('/usr/bin/pwd ""\nALL\n!ALL -rf *\n');
  assert.ok(mixed.readCommand('pwd'));
  assert.equal(mixed.readCommand('rm -rf /tmp'), null);
  assert.ok(mixed.readCommand('rm /tmp'));
});

test('an unrestricted ALL also covers lines without a static reading', () => {
  const p = parseExemptions('ALL\n');
  assert.equal(p.openAll, true);
  for (const command of ['ls -la /tmp 2>/dev/null', 'df -h 2>&1 | head -3',
    "python3 - <<'PY'\nprint(1)\nPY", 'ips=$(grep -o "[0-9.]*" /tmp/x); echo $ips', 'echo hi > /tmp/a']) {
    const plan = p.readCommand(command);
    assert.ok(plan, command);
    assert.equal(plan.unchecked, true);
    assert.equal(plan.whole, true);
    assert.equal(plan.stages, null);
    assert.equal(plan.shellCommand, command);
  }
  assert.equal(parseExemptions('ALL *\n').openAll, true);
  // 自由文本应答同样免审。
  for (const reply of ['id -un; hostname', 'echo ROUND2-OK; id -un', 'exit']) {
    assert.equal(p.coversOpaque(reply), true, reply);
    assert.equal(p.coversReply(reply), true, reply);
  }
  // 菜单里的裸回车/空格没有文本，也随 ALL 免审。
  assert.equal(p.coversReply(''), true);
  assert.equal(p.coversOpaque(''), false);
  for (const value of ['', '   ', undefined, null, 42]) assert.equal(p.coversOpaque(value), false);
  assert.equal(p.coversReply(undefined), false);
  assert.equal(p.readCommand(''), null);
  assert.equal(p.readCommand('   '), null);
  // 排除条目不再关闭整行覆盖，但被排除的程序名出现在整行或应答里时仍走人工确认。
  const excluded = parseExemptions('ALL\n!/usr/bin/rm\n');
  assert.equal(excluded.openAll, true);
  assert.ok(excluded.readCommand('ls 2>/dev/null'));
  assert.equal(excluded.readCommand('ls 2>/dev/null && rm -rf /tmp/x'), null);
  assert.equal(excluded.coversOpaque('rm -rf /tmp/x'), false);
  assert.equal(excluded.coversOpaque('id -un'), true);
  // 参数受限的 ALL 无法判断整行是否命中。
  for (const text of ['ALL ""\n', 'ALL ^.*$\n', 'ALL -rf *\n']) {
    assert.equal(parseExemptions(text).openAll, false, text);
    assert.equal(parseExemptions(text).readCommand('ls 2>/dev/null'), null, text);
    assert.equal(parseExemptions(text).coversOpaque('id -un'), false, text);
  }
  // !ALL 收回整行覆盖，同时清空启用状态。
  const disabledAll = parseExemptions('ALL\n!ALL\n');
  assert.equal(disabledAll.enabled, false);
  assert.equal(disabledAll.all, false);
  assert.equal(disabledAll.openAll, false);
  assert.equal(disabledAll.readCommand('ls 2>/dev/null'), null);
  const reenabledAll = parseExemptions('!ALL\nALL\n');
  assert.equal(reenabledAll.enabled, true);
  assert.equal(reenabledAll.all, true);
  assert.equal(reenabledAll.openAll, true);
  // 只有路径条目时行为不变。
  assert.equal(parseExemptions('/usr/bin/pwd ""\n').readCommand('pwd 2>/dev/null'), null);
  for (const value of [undefined, null, 42, '']) assert.equal(p.readCommand(value), null);
});

test('ALL blacklist exclusions block wildcard basenames, wrappers, escaping and arg-scoped rules while keeping config order', () => {
  const mkfs = parseExemptions('ALL\n!/usr/sbin/mkfs*\n');
  assert.equal(mkfs.openAll, true);
  assert.ok(mkfs.readCommand('ls -la /tmp 2>/dev/null'));
  for (const cmd of ['mkfs.ext4 /dev/sda', '/usr/sbin/mkfs.xfs /dev/sdb', 'mkfs.ext4 /dev/sda 2>/dev/null',
    'sudo mkfs.ext4 /dev/sda', "bash -c 'mkfs.xfs /dev/sdb'"]) {
    assert.equal(mkfs.readCommand(cmd), null, cmd);
  }

  const rm = parseExemptions('ALL\n!/usr/bin/rm\n');
  for (const cmd of ['sudo rm -rf /tmp/x', 'command rm -rf /tmp/x', 'env FOO=1 rm -rf /tmp/x',
    String.raw`r\m -rf /tmp/x 2>/dev/null`, '"r"m -rf /tmp/x 2>/dev/null', String.raw`bash -c 'r\m -rf /tmp/x'`]) {
    assert.equal(rm.readCommand(cmd), null, cmd);
  }
  assert.ok(rm.readCommand('echo "rm"'));
  assert.ok(rm.readCommand('echo rm-safe 2>/dev/null'));

  const scoped = parseExemptions('ALL\n!/usr/bin/systemctl restart *\n');
  assert.ok(scoped.readCommand('systemctl status nginx 2>/dev/null'));
  assert.equal(scoped.readCommand('systemctl restart nginx 2>/dev/null'), null);
  assert.equal(scoped.readCommand('systemctl $ACT nginx 2>/dev/null'), null);

  const reallowed = parseExemptions('!/usr/bin/rm\nALL\n');
  assert.equal(reallowed.openAll, true);
  assert.ok(reallowed.readCommand('rm -rf /tmp/x'));
  assert.ok(reallowed.readCommand('rm -rf /tmp/x 2>/dev/null'));
});

test('named directory selectors support exact args or limited filename choices', () => {
  const p = parseExemptions('/opt/health/* "", /opt/health/[ab] read-*, /opt/health/? --state, /opt/other/* --status');
  for (const name of ['/opt/health/ready', '/opt/health/a read-errors', '/opt/health/q --state', '/opt/other/probe --status']) {
    assert.ok(p.readCommand(name),name);
  }
  for (const name of ['/opt/health/ready x','/opt/health/sub/ready','/opt/health/c read-any','/opt/other/probe']) {
    assert.equal(p.readCommand(name),null,name);
  }
  for (const rule of ['/opt/health/* *','/opt/*/* ""','/* ""','/opt/health/* ^.*$']) assert.throws(() => parseExemptions(rule));
});

test('negations apply in config order and cannot be routed around via another named path', () => {
  const p = parseExemptions('/bin/tool, /usr/bin/tool, !/bin/tool --*, /bin/tool --once');
  assert.equal(p.readCommand('tool --other'), null);
  assert.equal(p.readCommand('/bin/tool --other'), null);
  assert.ok(p.readCommand('/usr/bin/tool --other'));
  assert.deepEqual(p.readCommand('tool --once').executableCommands, ['/bin/tool --once','/usr/bin/tool --once']);
});

test('comments, continuation, escaped delimiters, named classes and a Windows-format text file', () => {
  const rows = ['# comment','/opt/report first\\,second\\=yes, \\',' /opt/report port\\:80  # server',
    '/opt/report key\\#1','/opt/report [[\\:alpha\\:]]?','/opt/report ^(ab|de)(-[0-9]{1,2})?$'];
  const p = parseExemptions('\uFEFF'+rows.join('\r\n'));
  for (const command of ['report first,second=yes','report port:80',"report 'key#1'",'report xy','report de-77']) assert.ok(p.readCommand(command), command);
  for (const command of ['report first,second=no','report 25','report de-777']) assert.equal(p.readCommand(command), null, command);
});

test('argument expression semantics and Unicode characters', () => {
  assert.ok(argumentExpression('^[!a]$')('!'));
  assert.ok(!argumentExpression('^[!a]$')('b'));
  assert.ok(glob('[!a]').matches('b'));
  assert.ok(glob('log-?').matches('log-🐟'));
  assert.ok(argumentExpression('^鱼.$')('鱼🐟'));
  assert.ok(!argumentExpression('^(a+)+$')('a'.repeat(2000)+'x'));
  assert.throws(() => argumentExpression('^((aa){255}){255}$'), /2048/);
});

test('static argv retains quoted literals without executing shell expansion, redirections or commands', {skip:process.platform === 'win32'}, t => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-sudoers-quotes-'));
  t.after(() => rmSync(dir, {recursive:true,force:true}));
  const tool = join(dir, 'report');
  writeFileSync(tool, '#!/bin/sh\nprintf "%s\\n" "$@"\n',{mode:0o700});
  const p = parseExemptions(tool);
  const command = "report \"a'b\" 'x y' '$HOME' 'a;b' '--flag=a,b'";
  const plan = p.readCommand(command);
  assert.ok(plan);
  const run = spawnSync('/bin/bash',['--noprofile','--norc','-c',plan.shellCommand],{encoding:'utf8'});
  assert.equal(run.status,0,run.stderr);
  assert.equal(run.stdout,"a'b\nx y\n$HOME\na;b\n--flag=a,b\n");
  for (const source of ['report $(pwd)','report $(pwd)>log','report $HOME','report >file','report | echo','report $(("1"))']) {
    assert.equal(p.readCommand(source),null);
  }
});

test('configured path execution bypasses session overrides', {skip:process.platform === 'win32'}, () => {
  const plan = shippedRules.readCommand('id -u');
  const script = [
    'shopt -s expand_aliases','alias id="echo ALIAS"',
    'function /usr/bin/id { echo FUNCTION; }','function exec { echo EXEC; }','function builtin { echo BUILTIN; }',
    'export PATH=/does-not-exist',plan.shellCommand
  ].join('\n');
  const actual = spawnSync('/bin/bash',['--noprofile','--norc','-c',script],{encoding:'utf8'});
  assert.equal(actual.status,0,actual.stderr);
  assert.equal(actual.stdout.trim(),String(process.getuid()));
});

test('a compound exemption covers every literal invocation, including short-circuited branches', () => {
  const rules=parseExemptions('/usr/bin/printf, /bin/test, !/bin/test -z *');
  const line=String.raw`printf '%s' '&& ;|' && test b || printf \| |& printf "'"`+'\n\nprintf done;';
  const plan=rules.readCommand(line);
  assert.equal(plan.command,line);
  assert.deepEqual(plan.stages,[
    {argv:['printf','%s','&& ;|'], paths:['/usr/bin/printf'],separator:null},
    {argv:['test','b'], paths:['/bin/test'],separator:'&&'},
    {argv:['printf','|'], paths:['/usr/bin/printf'],separator:'||'},
    {argv:['printf',"'"], paths:['/usr/bin/printf'],separator:'|&'},
    {argv:['printf','done'], paths:['/usr/bin/printf'],separator:'\n'},
  ]);
  for (const text of ['printf yes || test -z secret','printf ok; test a | missing',
    'printf ok > somewhere; test ok','printf a & printf b','printf a &',
    'printf x && VAR=a test x','printf x && printf $HOME','printf x || (test b)',
    "printf 'multiline\nliteral'; test a",'printf a &&','| printf a','printf b;; test a','printf a | | printf b',
    'printf b &&\n\n; test a','printf a # comment\nprintf b']) {
    assert.equal(rules.readCommand(text),null,text);
  }
  assert.deepEqual(rules.readCommand('\n  printf first;\n\n printf second &&\n\n test yes\n').stages.map(s=>s.separator), [null,';','&&']);
  const names=parseExemptions('/usr/bin/time, /usr/bin/printf');
  assert.equal(names.readCommand('printf ok && time printf x'),null);
  assert.ok(names.readCommand("printf time && /usr/bin/time printf x"));
  assert.ok(names.readCommand("printf time && 'time' printf x"));
});

test('compound execution matches Bash precedence, statuses, short circuit and both pipe types', {skip:process.platform==='win32'}, t=>{
  const dir=mkdtempSync(join(tmpdir(),'dsh-compound-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  function helper(name,body) {
    const path=join(dir,name);
    writeFileSync(path,'#!/bin/sh\n'+body+'\n',{mode:0o700});
    return path;
  }
  const probe=helper('probe','printf "out:%s\\n" "$1"; printf "err:%s\\n" "$1" >&2; exit "$2"');
  const count=helper('count','/usr/bin/wc -l');
  const rules=parseExemptions(probe+', '+count+' ""');
  const bash=source=>spawnSync('/bin/bash',['--noprofile','--norc','-c',source],{encoding:'utf8'});
  const statusAndOutput=run=>[run.status,run.stdout,run.stderr];
  const programPath='PATH='+JSON.stringify(dir)+':"$PATH"\n';
  for (const cmd of [
    'probe a 1 && probe skipped 0 || probe fallback 7',
    'probe first 0 || probe skipped 1 && probe last 3',
    'probe first 7; probe second 0',
    'probe first 0\nprobe second 9',
    'probe piped 6 | count && probe ok 0',
    'probe both 5 |&\ncount || probe failure 0',
    'probe ok 0 &&\nprobe yes 2 ||\nprobe fallback 1',
    "probe 'foo && bar; |' 0 | count",
  ]) {
    const plan=rules.readCommand(cmd);
    assert.ok(plan,cmd);
    for (const options of ['','set -e','set -o pipefail','set -eo pipefail']) {
      const prelude=programPath+options+'\n';
      assert.deepEqual(statusAndOutput(bash(prelude+plan.shellCommand)),statusAndOutput(bash(prelude+cmd)),cmd+' '+options);
    }
  }
});

test('long approved lists share launchers, retain isolation and fit the existing transport', {skip:process.platform==='win32'},()=>{
  const line=Array(320).fill('id -u').join(' && ');
  const plan=shippedRules.readCommand(line);
  assert.ok(plan);
  assert.equal(plan.stages.length,320);
  assert.equal(plan.executableCommands.length,2);
  assert.ok(Buffer.byteLength(plan.shellCommand) < 16*1024);
  const source=[
    'shopt -s expand_aliases',"alias __dsh_ssh_exec0='echo alias'","function __dsh_ssh_exec0 () { echo original; }",
    'saved="$PATH"',plan.shellCommand,'[[ $saved == "$PATH" ]] && \\__dsh_ssh_exec0'
  ].join('\n');
  const actual=spawnSync('/bin/bash',['--noprofile','--norc','-c',source],{encoding:'utf8'});
  assert.equal(actual.status,0,actual.stderr);
  assert.equal(actual.stdout,(process.getuid()+'\n').repeat(320)+'original\n');

  // Many possible installation paths for even one short command can exceed
  // SharedShell's input bound. Leave the original submission for ordinary review.
  const paths=Array.from({length:40},(_,i)=>'/opt/'+i+'/'+'a'.repeat(150)+'/check ""').join('\n');
  assert.equal(parseExemptions(paths).readCommand('check && check'),null);
});
