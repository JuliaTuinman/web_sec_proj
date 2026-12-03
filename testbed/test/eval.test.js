// Unit tests for the regex and sanitizer baselines, the payload set and the traffic
// generator, offline. The cross-payload checks (every family matched, duplicate names,
// 403 is never a success, fraction prefix) live in baselines.test.js. Run: npm test
const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { execFile } = require('node:child_process');
const path = require('node:path');
const { match, middleware, RULES } = require('../app/protections/regex');
const sanitizer = require('../app/protections/sanitizer');
const { ATTACKS, BENIGN, benign } = require('../eval/payloads');

const req = (query = {}, body = {}) => ({ query, body });
const res = () => { const r = {}; r.status = (c) => { r.code = c; return r; }; r.json = (b) => { r.body = b; return r; }; return r; };

// --- regex.js -------------------------------------------------------------------

test('each regex rule fires on its own target, first rule wins', () => {
  assert.deepEqual(RULES.map(([n]) => n), ['mongo-operator', 'server-side-js', 'tautology', 'quote-break', 'js-comment']);
  assert.equal(match(req({ password: { $ne: null } })), 'mongo-operator');
  assert.equal(match(req({ category: "zzz' || this.price > 0 || 'a" })), 'server-side-js');
  assert.equal(match(req({ maxPrice: '0 || true' })), 'tautology');
  assert.equal(match(req({ category: "zzz'); drop" })), 'quote-break');
  assert.equal(match(req({ note: 'see /* nothing */' })), 'js-comment');
  assert.equal(match(req({ category: "zzz'; return true; var a = '" })), 'server-side-js');
});

test('benign look-alikes pass, the pasted URL is the one false positive', () => {
  for (const q of ['$100 Desk Lamp', 't-shirt', 'carol!pw', 'price > 100', 'rock & roll && co', 'ne or and in regex where']) {
    assert.equal(match(req({ q })), null, `"${q}" was blocked`);
  }
  assert.equal(match(req({ q: 'https://shop.example/lamp' })), 'js-comment');
});

test('rules run per key and per value, not on the request as JSON', () => {
  assert.equal(match(req({ 'password[$ne]': 'x' })), 'mongo-operator', 'operator in a key');
  assert.equal(match(req({}, { tags: ['ok', { $where: '1' }] })), 'mongo-operator', 'nested array element key');
  assert.equal(match(req({ q: 'return true' })), 'server-side-js', 'JS in a value');
  // JSON.stringify of this contains "} after a quote and would trip quote-break
  assert.equal(match(req({}, { username: 'alice', password: 'alice123' })), null);
  let deep = { $ne: 1 };
  for (let i = 0; i < 10; i++) deep = { k: deep };
  assert.equal(match(req({}, deep)), null, 'depth cap at 8');
});

test('regex middleware: 403 with the rule name, or next()', () => {
  let r = res(); let nexts = 0;
  middleware(req({ 'q[$ne]': 'zzz' }), r, () => nexts++);
  assert.deepEqual([r.code, r.body, nexts], [403, { error: 'blocked', detail: 'regex filter: mongo-operator' }, 0]);
  r = res();
  middleware(req({ q: 'Laptop' }), r, () => nexts++);
  assert.deepEqual([r.body, nexts], [undefined, 1]);
});

// --- sanitizer.js ------------------------------------------------------------------

test('sanitizer strips $ and . keys from body, query and params, nested too', () => {
  const r = {
    body: { username: 'admin', password: { $ne: null }, 'a.b': 1, list: [{ $gt: '' }, 'ok'] },
    query: { q: { $regex: '.*', plain: '$100 Desk Lamp' }, 'q[$regex]': '.*' },
    params: { id: { $in: [1] } },
  };
  let nexts = 0;
  sanitizer.middleware(r, res(), () => nexts++);
  assert.equal(nexts, 1);
  assert.deepEqual(r.body, { username: 'admin', password: {}, list: [{}, 'ok'] });
  // rule is "starts with $ or contains .": $ in a value stays, and a flat "q[$regex]"
  // key survives, fine only because Express's extended parser nests it first
  assert.deepEqual(r.query, { q: { plain: '$100 Desk Lamp' }, 'q[$regex]': '.*' });
  assert.deepEqual(r.params, { id: {} });
});

// --- payloads.js -------------------------------------------------------------------

test('42 attacks in four families, 33 benign, every one has an oracle and a known path', () => {
  const counts = {};
  for (const a of ATTACKS) { assert.equal(typeof a.succeeded, 'function', a.name); counts[a.family] = (counts[a.family] || 0) + 1; }
  assert.deepEqual(counts, { operator: 30, js: 7, 'js-evasion': 2, 'regex-pattern': 3 });
  assert.equal(BENIGN.length, 33);
  for (const b of BENIGN) assert.equal(typeof b.ok, 'function', b.name);
  const paths = ['/login', '/search', '/profile', '/filter', '/browse'];
  for (const r of [...ATTACKS, ...BENIGN]) {
    assert.ok(paths.includes(r.path), `${r.name} -> ${r.path}`);
    assert.ok([r.json, r.form, r.query].filter(Boolean).length <= 1, `${r.name} carries two payload kinds`);
  }
});

test('oracles judge the body, not just the status', () => {
  const by = (name) => [...ATTACKS, ...BENIGN].find((r) => r.name === name);
  assert.equal(by('login-ne-null').succeeded(200, { success: false }), false);
  assert.equal(by('search-ne').succeeded(200, { count: 1 }), false, 'one row is the normal answer');
  assert.equal(by('browse-category-ne').succeeded(200, { products: [{ category: 'books' }, { category: 'home' }] }), true);
  assert.equal(by('browse-books-book').ok(200, { products: [{ name: 'Textbook' }, { name: 'Cookbook' }] }), true, 'order-free');
  assert.equal(by('browse-books-book').ok(200, { products: [] }), false, 'empty answer = silent false positive');
});

test('benign(fraction) clamps to [1, pool]', () => {
  assert.deepEqual([benign(0.001).length, benign(0.1).length, benign(5).length, benign().length], [1, 4, 33, 33]);
});

// --- traffic.js --------------------------------------------------------------------

// Runs the real script as a child. Must be async: a sync spawn would block the event
// loop the stub server below needs to answer the child.
const traffic = (...args) => new Promise((ok) =>
  execFile(process.execPath, [path.join(__dirname, '../eval/traffic.js'), ...args], (err, stdout, stderr) =>
    ok({ status: err ? err.code : 0, lines: stdout.trim().split('\n').filter(Boolean).map((l) => JSON.parse(l)), stderr })));

test('traffic.js exits 2 on bad args, 1 when the testbed is unreachable', async () => {
  for (const args of [['bogus'], ['all', '--fraction', '0'], ['all', '--fraction', '1.5'], ['all', '--repeat', '0']]) {
    const r = await traffic(...args);
    assert.deepEqual([r.status, /usage:/.test(r.stderr)], [2, true], args.join(' '));
  }
  const r = await traffic('all', '--base', 'http://127.0.0.1:1');
  assert.deepEqual([r.status, /cannot reach/.test(r.stderr)], [1, true]);
});

test('traffic.js: JSONL rows, --fraction is a prefix, --repeat multiplies', async () => {
  // stub testbed: 200 {} for everything, so attacks are "prevented" and benign "rejected"
  const srv = http.createServer((q, s) => s.end(q.url === '/health' ? '{"protection":"none"}' : '{}'));
  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    const [head, ...rows] = (await traffic('all', '--base', base, '--fraction', '0.4', '--repeat', '3')).lines;
    assert.deepEqual([head.kind, head.protection, head.fraction, head.repeat], ['run', 'none', 0.4, 3]);
    assert.equal(rows.length, 3 * (benign(0.4).length + ATTACKS.length));
    for (const x of rows) {
      assert.deepEqual(Object.keys(x).sort(), ['blocked', 'family', 'kind', 'ms', 'name', 'outcome', 'path', 'status']);
      assert.equal(x.outcome, x.kind === 'attack' ? 'prevented' : 'rejected');
    }
    const names = async (f) => (await traffic('benign', '--base', base, '--fraction', f)).lines.slice(1).map((x) => x.name);
    const [small, big] = await Promise.all([names('0.3'), names('0.8')]);
    assert.deepEqual(small, big.slice(0, small.length));
    assert.deepEqual(big, benign(0.8).map((b) => b.name), 'benign run sends exactly the prefix, no attacks');
  } finally { srv.close(); }
});
