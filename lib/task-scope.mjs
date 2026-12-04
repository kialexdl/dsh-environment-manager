import {staticCommandList} from './command-policy.mjs';
import {MAX_SHARED_COMMAND_BYTES} from './shared-shell.mjs';
import {glob, argumentExpression} from './exemption-pattern.mjs';

export function offersConfiguredScope(offer, choice) {
  return offer?.kind === 'configured-commands' && choice === 'configured-commands';
}

function quote(word) {
  return "'" + word.replaceAll("'", "'\\''") + "'";
}

function policyWord(word) {
  return word && !/[^A-Za-z0-9_./:@%+=,-]/u.test(word) ? word : quote(word);
}

// A configured executable is selected once, using only the owner's absolute
// candidate paths. A program that returns nonzero is never retried via an alias.
function dispatchBody(paths, argumentsSource) {
  const branches = paths.map(path => {
    const file = quote(path);
    return '[[ -f ' + file + ' && -x ' + file + ' ]]; then \\exec -c ' + file + ' ' + argumentsSource;
  });
  const missing = "\\printf '%s\\n' '目标主机缺少配置中的可执行文件' >&2; \\exit 127";
  return 'if ' + branches.join('; elif ') + '; else ' + missing + '; fi';
}

function compileShell(stages) {
  const setup = "POSIXLY_CORRECT=y && [[ -o posix ]] && \\unset -f exec printf command_not_found_handle && PATH=/dev/null";
  if (stages.length === 1) {
    const {argv, paths} = stages[0];
    return '(' + setup + ' && { ' + dispatchBody(paths, argv.slice(1).map(quote).join(' ')) + '; })';
  }
  // Compile a short dispatcher per distinct set of paths. Each invocation of
  // that dispatcher runs in a subshell. The outer shell retains Bash pipeline
  // options and evaluates only operators returned by staticCommandList.
  const helpers = new Map(), declarations = [], expression = [];
  for (const {argv, paths, separator} of stages) {
    const key = JSON.stringify(paths);
    if (!helpers.has(key)) {
      const name = '__dsh_ssh_exec' + helpers.size;
      helpers.set(key, name);
      declarations.push('function ' + name + ' () ( ' + dispatchBody(paths, '"$@"') + ' )');
    }
    if (separator) expression.push(separator === '\n' ? ';' : separator);
    expression.push('\\' + helpers.get(key), ...argv.slice(1).map(quote));
  }
  return '(' + setup + ' && ' + declarations.join(' && ') + ' && { ' + expression.join(' ') + '; })';
}

function pathPattern(source) {
  if (!source.startsWith('/') || source.endsWith('/')) throw new Error('需要绝对可执行文件路径，不能使用目录、ALL、别名或用户授权行');
  const segments = source.slice(1).split('/').map(glob);
  if (segments.some(p => !p.wildcard && (!p.fixed || p.fixed === '.' || p.fixed === '..'))) throw new Error('可执行文件路径必须使用规范的绝对路径');
  const name = segments.at(-1);
  const fixedDirectory = segments.length > 1 && segments.slice(0, -1).every(p => !p.wildcard);
  if (!name.fixed && !fixedDirectory) throw new Error('全通配符文件名必须位于指定的固定目录');
  const path = segments.every(p => !p.wildcard) ? '/' + segments.map(p => p.fixed).join('/') : null;
  return {path,
    checkArguments(allow, coverage) {
      if (allow && !name.fixed && (coverage === 'any' || (name.star && coverage !== 'exact'))) {
        throw new Error('全通配符文件名需要限定参数，含星号时需要精确参数或 ""');
      }
    },
    matches(parts) {
    return parts.length === segments.length && segments.every((p, i) => p.matches(parts[i]));
  }};
}

function parseLine(line) {
  const rules = [];
  let i = 0;
  function skipSpace() { while (line[i] === ' ' || line[i] === '\t') i++; }
  function scan(done) {
    const start = i;
    while (i < line.length && !done(line[i])) {
      if (line[i++] === '\\') {
        if (i >= line.length) throw new Error('缺少被转义的字符');
        i++;
      }
    }
    return line.slice(start, i);
  }
  skipSpace();
  while (i < line.length) {
    if (/^[@#]include(?:dir)?(?:[ \t]|$)/.test(line.slice(i))) throw new Error('命令列表不支持包含其他文件');
    if (line[i] === '#') break;
    let allow = true;
    while (line[i] === '!') { allow = !allow; i++; skipSpace(); }
    const program = pathPattern(scan(c => ' \t,#'.includes(c)));
    skipSpace();
    let accepts, coverage;
    if (line[i] === '^') {
      const start = i++;
      for (;;) {
        if (i >= line.length || line[i] === '#') throw new Error('参数正则缺少结尾 $');
        const c = line[i++];
        if (c === '\\') { i++; continue; }
        if (c === '$' && /^[ \t]*(?:[,#]|$)/.test(line.slice(i))) break;
      }
      const re = argumentExpression(line.slice(start, i).replaceAll('\\#', '#'));
      accepts = args => re(args.join(' '));
      coverage = 'pattern';
    } else {
      const raw = scan(c => c === ',' || c === '#').trimEnd();
      if (raw === '""') {
        accepts = args => args.length === 0;
        coverage = 'exact';
      } else if (!raw) {
        accepts = () => true;
        coverage = 'any';
      } else {
        if (/(?:^|[^\\])(?:\\\\)*[:=]/.test(raw)) throw new Error('参数中的冒号和等号需要反斜杠转义');
        const pattern = glob(raw.replaceAll('\\:', ':').replace(/[ \t]+/g, ' '));
        accepts = args => pattern.matches(args.join(' '));
        coverage = /^\*+$/.test(raw) ? 'any' : pattern.wildcard ? 'pattern' : 'exact';
      }
    }
    program.checkArguments(allow, coverage);
    rules.push({allow, program, accepts});
    skipSpace();
    if (i === line.length || line[i] === '#') break;
    if (line[i++] !== ',') throw new Error('命令之间需要逗号');
    skipSpace();
    if (i === line.length || line[i] === '#') throw new Error('逗号后缺少命令');
  }
  return rules;
}

export function parseExemptions(text) {
  if (typeof text !== 'string' || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text)) throw new Error('配置必须为文本');
  const physical = text.replace(/^\uFEFF/, '').replaceAll('\r\n', '\n').split('\n');
  if (physical.some(line => line.includes('\r'))) throw new Error('配置包含意外的回车符');
  const rules = [], byName = new Map();
  for (let n = 0; n < physical.length; n++) {
    const first = n + 1;
    let line = physical[n];
    try {
      while (/(?:^|[^\\])(?:\\\\)*\\$/.test(line)) {
        if (++n === physical.length) throw new Error('续行符后缺少内容');
        line = line.slice(0, -1) + physical[n];
      }
      for (const rule of parseLine(line)) {
        rules.push(rule);
        if (rule.program.path) {
          const path = rule.program.path, name = path.split('/').at(-1);
          if (!byName.has(name)) byName.set(name, new Set());
          byName.get(name).add(path);
        }
      }
    } catch (error) {
      throw new Error('第 ' + first + ' 行：' + error.message);
    }
  }
  function matchPaths([input, ...args]) {
    const candidates = input.startsWith('/') ? [input] : byName.get(input);
    if (!candidates) return null;
    const allowed = [];
    for (const path of candidates) {
      const parts = path.slice(1).split('/');
      if (parts.some(part => !part || part === '.' || part === '..')) return null;
      let decision;
      for (const rule of rules) {
        if (rule.program.matches(parts) && rule.accepts(args)) decision = rule.allow;
      }
      // A named invocation can map to more than one system path. Do not use
      // an allowed alias to route around an explicit exclusion on another.
      if (decision === false) return null;
      if (decision) allowed.push(path);
    }
    return allowed.length ? allowed : null;
  }
  return {enabled:rules.some(rule => rule.allow), readCommand(command) {
    const stages = staticCommandList(command);
    if (!stages) return null;
    const matched = new Map(), executableCommands = new Set();
    for (const stage of stages) {
      const key = JSON.stringify(stage.argv);
      if (!matched.has(key)) {
        const paths = matchPaths(stage.argv);
        if (!paths) return null;
        matched.set(key, paths);
        for (const path of paths) executableCommands.add([path, ...stage.argv.slice(1)].map(policyWord).join(' '));
      }
      stage.paths = matched.get(key);
    }
    const shellCommand = compileShell(stages);
    if (Buffer.byteLength(shellCommand) > MAX_SHARED_COMMAND_BYTES) return null;
    return {kind:'configured-commands', command, shellCommand, stages,
      executableCommands:[...executableCommands], executableCommand:executableCommands.values().next().value};
  }};
}
