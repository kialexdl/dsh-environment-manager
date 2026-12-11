import {parseLine as parseCommandLine, staticCommandList} from './command-policy.mjs';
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

// The whole-command keyword. Unlike a program path it selects any executable,
// including one that only the target host resolves by name. The submitted line
// is then dispatched verbatim instead of through the configured paths.
const anyProgram = {all:true, path:null, matches:() => true, checkArguments() {}};

function programPattern(source) {
  if (/^all$/i.test(source)) {
    if (source !== 'ALL') throw new Error('ALL 必须写成大写');
    return anyProgram;
  }
  return pathPattern(source);
}

function pathPattern(source) {
  if (!source.startsWith('/') || source.endsWith('/')) throw new Error('需要绝对可执行文件路径，不能使用目录、别名或用户授权行');
  const segments = source.slice(1).split('/').map(glob);
  if (segments.some(p => !p.wildcard && (!p.fixed || p.fixed === '.' || p.fixed === '..'))) throw new Error('可执行文件路径必须使用规范的绝对路径');
  const name = segments.at(-1);
  const fixedDirectory = segments.length > 1 && segments.slice(0, -1).every(p => !p.wildcard);
  if (!name.fixed && !fixedDirectory) throw new Error('全通配符文件名必须位于指定的固定目录');
  const path = segments.every(p => !p.wildcard) ? '/' + segments.map(p => p.fixed).join('/') : null;
  return {path, name,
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
    const program = programPattern(scan(c => ' \t,#'.includes(c)));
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
    rules.push({allow, program, accepts, coverage});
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
  const rules = [];
  for (let n = 0; n < physical.length; n++) {
    const first = n + 1;
    let line = physical[n];
    try {
      while (/(?:^|[^\\])(?:\\\\)*\\$/.test(line)) {
        if (++n === physical.length) throw new Error('续行符后缺少内容');
        line = line.slice(0, -1) + physical[n];
      }
      for (const rule of parseLine(line)) rules.push(rule);
    } catch (error) {
      throw new Error('第 ' + first + ' 行：' + error.message);
    }
  }
  const lastFullDeny = rules.findLastIndex(rule => !rule.allow && rule.program.all && rule.coverage === 'any');
  const effectiveRules = rules.slice(lastFullDeny + 1);
  const byName = new Map();
  for (const rule of effectiveRules) {
    if (rule.program.path) {
      const path = rule.program.path, name = path.split('/').at(-1);
      if (!byName.has(name)) byName.set(name, new Set());
      byName.get(name).add(path);
    }
  }
  const anyRules = effectiveRules.filter(rule => rule.program.all);
  // A stage is either bound to the configured absolute paths or, when a whole
  // command entry decides it, dispatched exactly as submitted. Named
  // invocations can map to several system paths; an explicit or wildcard
  // exclusion on a matching program name still denies an unpinned ALL match.
  function matchStage(argv) {
    const [input, ...args] = argv;
    const bare = !input.startsWith('/');
    const candidates = bare ? [...(byName.get(input) ?? [])] : [input];
    if (!candidates.length && !anyRules.length) return null;
    let whole = false;
    const paths = [];
    for (const path of candidates.length ? candidates : [null]) {
      let parts = null;
      if (path) {
        parts = path.slice(1).split('/');
        if (parts.some(part => !part || part === '.' || part === '..')) return null;
      }
      let decision;
      for (const rule of effectiveRules) {
        if (!rule.accepts(args)) continue;
        if (rule.program.all || (parts && rule.program.matches(parts)) ||
            (bare && !rule.allow && (!parts || decision?.program.all) && rule.program.name?.matches(input))) {
          decision = rule;
        }
      }
      if (!decision) continue;
      if (!decision.allow) return null;
      if (decision.program.all) whole = true;
      else paths.push(path);
    }
    if (whole) return {whole:true};
    return paths.length ? {paths} : null;
  }
  // An unrestricted ALL acts as an exemption blacklist mode: everything is
  // exempt unless a later ! entry excludes it. An unrestricted !ALL negates
  // everything before it. Exclusions after the final unrestricted ALL apply to
  // both parsed commands (including redirections and wrappers like sudo/env)
  // and truly opaque lines (heredocs, command substitution, free-form replies).
  const enabled = effectiveRules.some(rule => rule.allow);
  const all = effectiveRules.some(rule => rule.allow && rule.program.all);
  const lastOpenAll = effectiveRules.findLastIndex(rule => rule.allow && rule.program.all && rule.coverage === 'any');
  const openAll = lastOpenAll >= 0 && !effectiveRules.slice(lastOpenAll + 1).some(rule => !rule.allow && rule.program.all);
  const activeExclusions = openAll ? effectiveRules.slice(lastOpenAll + 1).filter(rule => !rule.allow) : [];
  const allExclusions = effectiveRules.filter(rule => !rule.allow);
  function matchesExcludedProgram(input, exclusions) {
    const bare = !input.startsWith('/');
    const parts = bare ? null : input.slice(1).split('/');
    for (const rule of exclusions) {
      if (rule.program.all) return true;
      if (bare ? rule.program.name?.matches(input)
        : (parts && !parts.some(p => !p || p === '.' || p === '..') && rule.program.matches(parts))) return true;
    }
    return false;
  }
  function excludedInOpaqueText(text, exclusions) {
    if (!exclusions.length) return false;
    const sources = [text, text.replace(/\\(.)/g, '$1').replace(/['"]/g, '')];
    const words = new Set();
    for (const src of sources) {
      for (const match of src.matchAll(/[A-Za-z0-9_./+-]+/g)) {
        const token = match[0];
        words.add(token);
        const slash = token.lastIndexOf('/');
        if (slash >= 0 && slash + 1 < token.length) words.add(token.slice(slash + 1));
      }
    }
    for (const rule of exclusions) {
      if (rule.program.all) return true;
      const matcher = rule.program.name;
      if (!matcher) continue;
      for (const word of words) {
        if (!word.includes('/') && matcher.matches(word)) return true;
      }
    }
    return false;
  }
  function excludedByRules(text, exclusions) {
    if (!exclusions.length) return false;
    const parsed = parseCommandLine(text);
    if (!parsed) return excludedInOpaqueText(text, exclusions);
    for (const step of parsed.steps) {
      for (const argv of step.commands) {
        if (!argv.length) continue;
        if (argv[0].pattern) return true;
        if (argv.slice(1).some(token => token.pattern)) {
          if (matchesExcludedProgram(argv[0].value, exclusions)) return true;
          continue;
        }
        if (!matchStage(argv.map(token => token.value))) return true;
      }
    }
    return false;
  }
  // Static arguments cannot be checked for opaque replies, so the caller still
  // applies command policy and approval rules to the submitted text.
  function coversReply(text) {
    if (!openAll || typeof text !== 'string' || Buffer.byteLength(text) > MAX_SHARED_COMMAND_BYTES) return false;
    if (!text.trim()) return true;
    return !excludedByRules(text, activeExclusions);
  }
  function coversOpaque(text) {
    return typeof text === 'string' && !!text.trim() && coversReply(text);
  }
  return {enabled, all, openAll,
    coversOpaque, coversReply,
    readCommand(command) {
    const stages = staticCommandList(command);
    if (!stages) {
      if (!coversOpaque(command)) return null;
      // The submitted line is kept verbatim: no static argv exists to compile.
      return {kind:'configured-commands', command, shellCommand:command, stages:null, whole:true, unchecked:true,
        executableCommands:[command], executableCommand:command};
    }
    const matched = new Map(), executableCommands = new Set();
    let whole = false;
    for (const stage of stages) {
      const key = JSON.stringify(stage.argv);
      if (!matched.has(key)) {
        const decision = matchStage(stage.argv);
        if (!decision) return null;
        matched.set(key, decision);
        if (decision.paths) for (const path of decision.paths) executableCommands.add([path, ...stage.argv.slice(1)].map(policyWord).join(' '));
      }
      const decision = matched.get(key);
      if (decision.whole) whole = true;
      else stage.paths = decision.paths;
    }
    // Whole-command entries also run inner dispatchers (sudo/env/command/bash -c)
    // as submitted; verify exclusions against parsed inner commands or raw text.
    if (whole) {
      const exclusions = openAll ? activeExclusions : allExclusions;
      if (exclusions.length && excludedByRules(command, exclusions)) return null;
    }
    // A whole command entry cannot pin an absolute path, so the submitted line
    // keeps its own spelling, PATH and environment. The line still had to pass
    // the static reading above, which keeps the blacklist checkable.
    const shellCommand = whole ? command : compileShell(stages);
    if (Buffer.byteLength(shellCommand) > MAX_SHARED_COMMAND_BYTES) return null;
    return {kind:'configured-commands', command, shellCommand, stages, whole,
      executableCommands:whole ? [command] : [...executableCommands],
      executableCommand:whole ? command : executableCommands.values().next().value};
  }};
}
