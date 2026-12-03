const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

const html = fs.readFileSync('index.html', 'utf8');
assert.match(html, /MySQL：<a href="https:\/\/docs\.oracle\.com\/cd\/G34755_01\/docs\.90\/SDS%20Software%20Upgrade%20Guide\/sanity-check-passwords-mysql-user-accounts\.html">/);
assert.match(html, /Unix User：<a href="https:\/\/wmich\.edu\/arts-sciences\/technology-password-tips">/);
const core = html.slice(html.indexOf('  const CHARS ='), html.indexOf('  /* ---------- 表示 ---------- */'));
const parser = html.slice(html.indexOf('  const SYMBOL_NAMES ='), html.indexOf('  function renderChips'));
const examples = html.slice(html.indexOf('  const EXAMPLES ='), html.indexOf('  EXAMPLES.forEach'));
const context = vm.createContext({ crypto: webcrypto });
vm.runInContext(`${core}\nconst esc = s => s;\n${parser}\n${examples}\nthis.api = { EXAMPLES, parseRule, setState: s => S = s, sets, passes, generate };`, context);
const { EXAMPLES, parseRule, setState, sets, passes, generate } = context.api;
const symbols = {
  MySQL: '#!~%^*_-+=?{}()<>|.,;',
  'Unix User': '~`!@#$%^&*()_-+={[}]|\\:;"\'<,>.?/',
};

for (const name of ['MySQL', 'Unix User']) {
  const example = EXAMPLES.find(([label]) => label === name);
  assert.ok(example, `${name} preset exists`);
  const { state } = parseRule(example[1]);
  setState(state);
  const ss = sets();
  assert.equal([...ss.find(s => s.k === 'symbol').c].sort().join(''), [...symbols[name]].sort().join(''), `${name} symbol set`);
  for (let i = 0; i < 100; i++) {
    const password = generate(ss);
    assert.ok(password, `${name} generates a password`);
    if (name === 'Unix User') assert.ok(!password.includes('~.'), 'Unix avoids SSH escape');
    assert.equal(password.length, 16);
    assert.match(password, /[a-z]/);
    assert.match(password, /[A-Z]/);
    assert.match(password, /[0-9]/);
    assert.ok([...password].some(c => symbols[name].includes(c)));
    assert.ok([...password].every(c => /[a-zA-Z0-9]/.test(c) || symbols[name].includes(c)));
  }
}

const unix = parseRule(EXAMPLES.find(([label]) => label === 'Unix User')[1]);
setState(unix.state);
const unixSets = sets();
assert.ok(unixSets.find(s => s.k === 'symbol').c.includes('~'));
assert.ok(unixSets.find(s => s.k === 'symbol').c.includes('.'));
for (const password of ['~.aA1!', 'aA1!~.a', 'aA1!~.']) {
  assert.equal(passes(password, unixSets), false, 'Unix rule rejects ~. at any position');
}
for (const password of ['aA1!~a', 'aA1!.a', 'aA1!.~a']) {
  assert.equal(passes(password, unixSets), true, 'Unix rule allows either symbol and reversed order');
}
setState(parseRule('英大文字・英小文字・数字・記号をそれぞれ含める\n記号は ~ . のみ').state);
assert.equal(passes('aA1~.', sets()), true, 'switching rules clears the SSH restriction');
const combined = parseRule('英大文字・数字を必ず含める、~. は使用できません\n記号は ~ . のみ');
assert.equal(combined.state.noSshEscape, true);
assert.equal(combined.state.types.upper.must, true);
assert.equal(combined.state.types.digit.must, true);
assert.ok(combined.state.types.symbol.chars.includes('~'));
assert.ok(combined.state.types.symbol.chars.includes('.'));
console.log('Password presets passed');
