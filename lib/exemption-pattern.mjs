// sudoers applies wildcards to paths component by component and applies
// argument patterns to a single space-joined string. Both matchers are full
// matches. Configured expressions are never passed to the JavaScript RegExp VM.
const asciiClasses = {
  alnum: /[A-Za-z0-9]/, alpha: /[A-Za-z]/, blank: /[ \t]/, cntrl: /[\x00-\x1f\x7f]/,
  digit: /[0-9]/, graph: /[!-~]/, lower: /[a-z]/, print: /[ -~]/,
  punct: /[!-/:-@[-\x60{-~]/, space: /[ \t\n\r\f\v]/, upper: /[A-Z]/, xdigit: /[A-Fa-f0-9]/
};

function character(source, index) {
  return String.fromCodePoint(source.codePointAt(index));
}

function bracket(s, start, allowBang) {
  let i = start + 1;
  const negated = (allowBang && s[i] === '!') || s[i] === '^';
  if (negated) i++;
  const alternatives = [];
  function atom() {
    if (s.startsWith('[:', i)) {
      const end = s.indexOf(':]', i + 2);
      const name = s.slice(i + 2, end);
      if (end < 0 || !Object.hasOwn(asciiClasses, name)) throw new Error('字符类名称无效');
      i = end + 2;
      return char => asciiClasses[name].test(char);
    }
    if (s[i] === '\\') i++;
    if (i >= s.length) throw new Error('字符组不完整');
    const value = character(s, i);
    i += value.length;
    return value;
  }
  while (i < s.length && (s[i] !== ']' || !alternatives.length)) {
    const first = atom();
    if (s[i] === '-' && i + 1 < s.length && s[i + 1] !== ']') {
      i++;
      const last = atom();
      if (typeof first !== 'string' || typeof last !== 'string' || first > last) throw new Error('字符范围无效');
      alternatives.push(char => char >= first && char <= last);
    } else alternatives.push(typeof first === 'string' ? char => char === first : first);
  }
  if (s[i] !== ']') throw new Error('字符组缺少闭括号');
  return {end:i + 1, accepts:char => alternatives.some(test => test(char)) !== negated};
}

export function glob(source) {
  const units = [];
  let fixed = '', wildcard = false;
  for (let i = 0; i < source.length;) {
    let char = character(source, i);
    i += char.length;
    if (char === '*') {
      wildcard = true;
      if (units.at(-1) !== '*') units.push('*');
    } else if (char === '?') {
      wildcard = true;
      units.push(() => true);
    } else if (char === '[') {
      wildcard = true;
      const parsed = bracket(source, i - 1, true);
      units.push(parsed.accepts);
      i = parsed.end;
    } else {
      if (char === '\\') {
        if (i >= source.length) throw new Error('转义字符后缺少内容');
        char = character(source, i);
        i += char.length;
      }
      fixed += char;
      units.push(value => value === char);
    }
  }
  return {fixed, wildcard, star:units.includes('*'), matches(value) {
    if (!wildcard) return value === fixed;
    const chars = [...value];
    let pos = 0, unit = 0, star = -1, retry = 0;
    while (pos < chars.length) {
      if (units[unit] === '*') {
        star = unit++;
        retry = pos;
      } else if (unit < units.length && units[unit](chars[pos])) {
        unit++;
        pos++;
      } else if (star >= 0) {
        unit = star + 1;
        pos = ++retry;
      } else return false;
    }
    while (units[unit] === '*') unit++;
    return unit === units.length;
  }};
}

// Compile a POSIX-style ERE to a bounded Thompson NFA. No backtracking,
// backreferences, lookarounds or invocation of external regex tools.
export function argumentExpression(source) {
  if (!source.startsWith('^') || !source.endsWith('$') || source.length > 1024) throw new Error('参数正则需要首尾锚点且不得超过 1024 字符');
  const body = source.slice(1, -1);
  let i = 0;
  function alternatives(depth) {
    if (depth > 32) throw new Error('正则分组深度超过 32');
    const branches = [];
    do {
      const sequence = [];
      while (i < body.length && body[i] !== ')' && body[i] !== '|') {
        let char = character(body, i), part;
        i += char.length;
        if (char === '(') {
          part = alternatives(depth + 1);
          if (body[i++] !== ')') throw new Error('正则分组未闭合');
        } else if (char === '[') {
          const b = bracket(body, i - 1, false);
          i = b.end;
          part = {accepts:b.accepts};
        } else if (char === '.') part = {accepts:() => true};
        else {
          if (char === '\\') {
            if (i >= body.length || /[0-9]/.test(body[i])) throw new Error('不支持反向引用或不完整转义');
            char = character(body, i);
            i += char.length;
          } else if ('*+?{}^$'.includes(char)) throw new Error('不支持的正则结构');
          part = {accepts:c => c === char};
        }
        const quantifier = body[i];
        if (quantifier === '*' || quantifier === '+' || quantifier === '?') {
          i++;
          part = {child:part, min:quantifier === '+' ? 1 : 0, max:quantifier === '?' ? 1 : Infinity};
        } else if (quantifier === '{') {
          const match = /^\{(\d+)(?:,(\d*))?\}/.exec(body.slice(i));
          if (!match) throw new Error('无效的正则重复次数');
          const min = Number(match[1]);
          const max = match[2] === undefined ? min : match[2] === '' ? Infinity : Number(match[2]);
          if (min > 255 || (max !== Infinity && max > 255) || max < min) throw new Error('正则重复次数超出范围');
          i += match[0].length;
          part = {child:part, min, max};
        }
        sequence.push(part);
      }
      branches.push({sequence});
      if (body[i] !== '|') break;
      i++;
    } while (true);
    return branches.length === 1 ? branches[0] : {branches};
  }
  const tree = alternatives(0);
  if (i !== body.length) throw new Error('正则分组无效');
  const states = [];
  function state() {
    if (states.length >= 2048) throw new Error('正则展开后的状态超过 2048');
    const id = states.length;
    states.push({empty:[]});
    return id;
  }
  function build(node, from, to) {
    if (node.accepts) {
      states[from].edge = {accepts:node.accepts, to};
    } else if (node.sequence) {
      let tail = from;
      for (const child of node.sequence) {
        const next = state();
        build(child, tail, next);
        tail = next;
      }
      states[tail].empty.push(to);
    } else if (node.branches) {
      for (const child of node.branches) {
        const start = state();
        states[from].empty.push(start);
        build(child, start, to);
      }
    } else {
      let tail = from;
      for (let n = 0; n < node.min; n++) {
        const next = state();
        build(node.child, tail, next);
        tail = next;
      }
      if (node.max === Infinity) {
        const loop = state();
        states[tail].empty.push(to, loop);
        build(node.child, loop, tail);
      } else {
        for (let n = node.min; n < node.max; n++) {
          const next = state();
          states[tail].empty.push(next);
          build(node.child, tail, next);
          tail = next;
        }
        states[tail].empty.push(to);
      }
    }
  }
  const start = state(), end = state();
  build(tree, start, end);
  function closure(ids) {
    const stack = [...ids];
    while (stack.length) {
      for (const next of states[stack.pop()].empty) {
        if (ids.has(next)) continue;
        ids.add(next);
        stack.push(next);
      }
    }
    return ids;
  }
  return value => {
    let active = closure(new Set([start]));
    for (const char of value) {
      const next = new Set();
      for (const id of active) {
        const edge = states[id].edge;
        if (edge && edge.accepts(char)) next.add(edge.to);
      }
      if (!next.size) return false;
      active = closure(next);
    }
    return active.has(end);
  };
}
