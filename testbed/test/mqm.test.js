// Unit tests for MQM. No MongoDB needed: a fake collection mimics the driver API
// (including findOne() calling this.find() internally, like mongodb v6 does).
// Run: npm test
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createGuard } = require('../app/protections/mqm/guard');
const { shapeOf, canonical } = require('../app/protections/mqm/shape');
const { jsStructure } = require('../app/protections/mqm/js-structure');

class FakeCollection {
  constructor(name) { this.collectionName = name; this.calls = []; }
  find(filter) { this.calls.push(filter); return { toArray: async () => [] }; }
  async findOne(filter) { this.find(filter); return null; }
  async updateOne() { return { acknowledged: true }; }
}
const fakeDb = () => ({ collection: (name) => new FakeCollection(name) });

function guard(mode, extra = {}) {
  return createGuard({ mode, persist: false, logger: () => {}, ...extra });
}

// Same site, as the routes do it: one line per query.
const login = (db, username, password) => db.collection('users').findOne({ username, password });
const search = (db, q) => db.collection('products').find({ name: q });
const browse = (db, category, name = '') => db.collection('products').find({ category, name: { $regex: name, $options: 'i' } });
const filter = (db, category, maxPrice) =>
  db.collection('products').find({ $where: `this.category == '${category}' && this.price <= ${maxPrice || 1e9}` });

// Learn with one guard, then enforce with a second guard sharing the learned model.
// Both get the same options: e.g. regexClasses changes the shapes that are learned.
function trained(trainFn, extra = {}) {
  const g = guard('learn', extra);
  trainFn(g.wrapDb(fakeDb()));
  const e = guard('enforce', extra);
  e.model.sites = g.model.sites;
  return e.wrapDb(fakeDb());
}

const blocked = async (fn) => {
  try { await fn(); } catch (e) { if (e.mqmBlocked) return e; throw e; }
  assert.fail('expected the query to be blocked');
};

test('shape drops values but keeps fields, types and operators', () => {
  assert.equal(canonical(shapeOf({ username: 'alice', password: 'x' })), '{"password":"string","username":"string"}');
  assert.equal(canonical(shapeOf({ password: { $ne: null } })), '{"password":{"$ne":"null"}}');
  assert.equal(canonical(shapeOf({ t: { $in: ['a', 'b', 'c'] } })), canonical(shapeOf({ t: { $in: ['z'] } })));
  assert.equal(canonical(shapeOf({ b: 1, a: 2 })), canonical(shapeOf({ a: 3, b: 4 })));
});

test('JS structure ignores literal values but not injected code', () => {
  const tpl = (c, p) => `this.category == '${c}' && this.price <= ${p}`;
  assert.equal(jsStructure(tpl('books', 500)), 'this . category == STR && this . price <= NUM');
  assert.equal(jsStructure(tpl('home & garden', 1e9)), jsStructure(tpl('books', 500)));
  assert.notEqual(jsStructure(tpl("x' || true || 'a", 0)), jsStructure(tpl('books', 500)));
  assert.notEqual(jsStructure(tpl("books' //", 500)), jsStructure(tpl('books', 500)));
  assert.notEqual(jsStructure(tpl('books', '0 || true')), jsStructure(tpl('books', 500)));
  assert.equal(jsStructure("'it\\'s' == x"), 'STR == x'); // escaped quote stays inside the string
  assert.equal(jsStructure("'oops"), 'STR!');
});

test('login: operator injection is blocked, normal logins pass', async () => {
  const db = trained((db) => { login(db, 'alice', 'alice123'); login(db, 'bob', 'pw'); });
  await login(db, 'carol', 'whatever'); // unseen values, same shape
  const err = await blocked(() => login(db, 'admin', { $ne: null }));
  assert.match(err.message, /new operator \$ne at filter\.password/);
  assert.match(err.message, /object where string expected at filter\.password/);
  assert.equal(err.mqm.site.split('@')[0], 'users.findOne');
});

test('search/profile: $regex and $ne injection via query-string objects are blocked', async () => {
  const db = trained((db) => { search(db, 'Laptop'); });
  search(db, 'Desk Lamp');
  await blocked(() => search(db, { $regex: '.*' }));
  await blocked(() => search(db, { $ne: 'x' }));
  await blocked(() => search(db, ['a', 'b'])); // ?q=a&q=b
});

test('$where: data passes, JS injection is blocked', async () => {
  const db = trained((db) => { filter(db, 'books', '500'); filter(db, 'electronics', undefined); });
  filter(db, 'clothing', '20');
  const err = await blocked(() => filter(db, "x' || true || 'a", '0'));
  assert.match(err.message, /JavaScript structure changed/);
  await blocked(() => filter(db, 'books', '0 || true'));
  await blocked(() => filter(db, "books'; while(true){}; '", '1'));
});

test('operators the app itself uses stay allowed (precise, not blanket)', async () => {
  const regexSearch = (db, q, extra) => db.collection('products').find({ name: { $regex: q, $options: 'i' }, ...extra });
  const db = trained((db) => { regexSearch(db, '^lap'); });
  regexSearch(db, 'desk'); // legitimate $regex, new pattern: allowed
  const err = await blocked(() => regexSearch(db, 'x', { $or: [{ role: 'admin' }] }));
  assert.match(err.message, /new operator \$or/);
});

test('browse: the app\'s $regex stays allowed, an operator in category is blocked', async () => {
  const db = trained((db) => { browse(db, 'books', 'book'); browse(db, 'electronics'); });
  await browse(db, 'clothing', 't-shirt'); // unseen values, same shape
  const err = await blocked(() => browse(db, { $ne: 'zzz' }));
  assert.match(err.message, /new operator \$ne at filter\.category/);
  await blocked(() => browse(db, { $regex: '.' })); // $regex where the app never put one
  await blocked(() => browse(db, 'books', { $ne: 'x' })); // object inside the app's $regex
});

test('browse: a malicious pattern inside the learned $regex keeps the shape (known limitation)', async () => {
  const db = trained((db) => { browse(db, 'books', 'book'); });
  await browse(db, 'books', '.*'); // passes: MQM checks structure, not regex contents
  await browse(db, 'home', 'zzz|e');
});

test('sites are keyed by call site: same collection+method on another line is separate', async () => {
  const db = trained((db) => { login(db, 'alice', 'pw'); });
  // same collection and method, different line in the code, never learned:
  const err = await blocked(() => db.collection('users').findOne({ username: 'alice', password: 'pw' }));
  assert.match(err.message, /never seen in learn mode/);
});

test('collection keying and MQM_UNKNOWN=allow loosen the policy', async () => {
  const g = guard('learn', { siteKeying: 'collection' });
  login(g.wrapDb(fakeDb()), 'alice', 'pw');
  const e = guard('enforce', { siteKeying: 'collection' });
  e.model.sites = g.model.sites;
  const db = e.wrapDb(fakeDb());
  await db.collection('users').findOne({ username: 'x', password: 'y' }); // other line, same key
  await blocked(() => db.collection('users').findOne({ username: 'x', password: { $gt: '' } }));

  const open = trained(() => {}, { unknownSite: 'allow' });
  await open.collection('users').findOne({ anything: { $ne: 1 } });
});

test('driver-internal calls (findOne -> find) are checked once', async () => {
  const g = guard('learn');
  const db = g.wrapDb(fakeDb());
  await login(db, 'alice', 'pw');
  assert.equal(g.stats.checked, 1);
  assert.deepEqual([...g.model.sites.keys()].map((s) => s.split('@')[0]), ['users.findOne']);
});

test('update documents are part of the shape', async () => {
  const setName = (db, id, name) => db.collection('users').updateOne({ username: id }, { $set: { name } });
  const db = trained((db) => { setName(db, 'alice', 'Alice'); });
  await setName(db, 'bob', 'Bob');
  await blocked(() => setName(db, 'bob', { $gt: '' }));
});

test('monitor mode flags but does not block', async () => {
  const g = guard('learn');
  login(g.wrapDb(fakeDb()), 'alice', 'pw');
  const lines = [];
  const m = guard('monitor', { logger: (l) => lines.push(l) });
  m.model.sites = g.model.sites;
  await login(m.wrapDb(fakeDb()), 'admin', { $ne: null });
  assert.equal(m.stats.flagged, 1);
  assert.ok(lines.some((l) => l.includes('"mqm":"flagged"')));
});

test('model persists to disk and is reloaded for enforce mode', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mqm-'));
  const modelPath = path.join(dir, 'model.json');
  const logPath = path.join(dir, 'blocked.jsonl');
  const g = createGuard({ mode: 'learn', modelPath, logger: () => {} });
  await login(g.wrapDb(fakeDb()), 'alice', 'pw');
  assert.ok(fs.existsSync(modelPath));

  const e = createGuard({ mode: 'enforce', modelPath, logPath, logger: () => {} });
  const db = e.wrapDb(fakeDb());
  await login(db, 'bob', 'pw2');
  await blocked(() => login(db, 'admin', { $ne: null }));
  const logged = fs.readFileSync(logPath, 'utf8').trim().split('\n').map(JSON.parse);
  assert.equal(logged.length, 1);
  assert.equal(logged[0].mqm, 'blocked');
  fs.rmSync(dir, { recursive: true });
});

test('hostile keys do not confuse shapes or diffs', async () => {
  const db = trained((db) => { login(db, 'alice', 'pw'); });
  await blocked(() => login(db, { __proto__: { $ne: 1 } }, 'pw'));
  await blocked(() => login(db, { toString: 'x' }, 'pw'));
  await blocked(() => login(db, JSON.parse('{"__proto__": {"$gt": ""}}'), 'pw'));
});

test('plain objects posing as BSON values stay containers', () => {
  const { ObjectId } = require('mongodb');
  assert.equal(shapeOf(new ObjectId()), 'objectId');
  assert.equal(canonical(shapeOf({ _bsontype: 'ObjectId', $ne: 1 })), '{"$ne":"number","_bsontype":"string"}');
});

// --- adaptive attackers, poisoning and unseen shapes (professor/TA feedback) ---
const { reviewModel, pending, promote } = require('../app/protections/mqm/review');
const browseQ = (db, category, name = '') => db.collection('products').find({ category, name: { $regex: name, $options: 'i' } });

test('regex classes: plain text in the learned $regex passes, regex syntax is blocked', async () => {
  const db = trained((db) => { browseQ(db, 'books', 'book'); browseQ(db, 'electronics', ''); }, { regexClasses: true });
  await browseQ(db, 'clothing', 't-shirt');
  await browseQ(db, 'home', 'a\\.b'); // an escaped metacharacter is still text
  for (const p of ['.*', '^[a-z]', 'zzz|e', '\\d', '(a+)+$']) {
    const err = await blocked(() => browseQ(db, 'books', p));
    assert.match(err.message, /regex:pattern where regex:literal expected/);
  }
});

test('min count: a shape seen once while learning (a poisoned request) is not accepted', async () => {
  const g = guard('learn');
  const ldb = g.wrapDb(fakeDb());
  for (let i = 0; i < 3; i++) login(ldb, 'alice', 'pw');
  login(ldb, 'admin', { $ne: null }); // the attacker's request during the learn phase
  const plain = guard('enforce');
  plain.model.sites = g.model.sites;
  await login(plain.wrapDb(fakeDb()), 'admin', { $ne: null }); // min count 1: poisoned shape accepted
  const e = guard('enforce', { minCount: 2 });
  e.model.sites = g.model.sites;
  const db = e.wrapDb(fakeDb());
  await login(db, 'bob', 'pw2');
  const err = await blocked(() => login(db, 'admin', { $ne: null }));
  assert.match(err.message, /seen only 1 time\(s\) in learn mode \(minimum 2\)/);
});

test('graded policy: soft deviations alert, hard ones still block', async () => {
  const db = trained((db) => { search(db, 'Laptop'); login(db, 'alice', 'pw'); }, { policy: 'graded' });
  await search(db, undefined); // missing parameter: soft, allowed (and logged)
  await blocked(() => search(db, { $ne: 'x' })); // operator: hard
  await blocked(() => search(db, ['a', 'b'])); // array: hard
  await blocked(() => login(db, 'admin', { $gt: '' }));
  const strict = trained((db) => { search(db, 'Laptop'); });
  await blocked(() => search(strict, undefined)); // strict (default) blocks it
});

test('review: poisoned shapes are flagged, flagged shapes can be promoted', () => {
  const g = guard('learn');
  const db = g.wrapDb(fakeDb());
  login(db, 'alice', 'pw'); login(db, 'bob', 'pw');
  login(db, 'admin', { $ne: null });
  const rows = reviewModel(g.model, 2);
  const bad = rows.find((r) => r.shape.includes('$ne'));
  assert.ok(bad.rare && bad.suspicious.some((s) => /operator \$ne/.test(s)));
  assert.ok(rows.filter((r) => r !== bad).every((r) => !r.suspicious.length));

  const m = guard('monitor', { logger: () => {} });
  m.model.sites = g.model.sites;
  const log = [];
  const site = [...g.model.sites.keys()][0];
  const shape = '{"password":"string","username":"undefined"}';
  log.push({ mqm: 'flagged', site, shape, soft: true, reasons: ['undefined where string expected at filter.username'] });
  log.push({ mqm: 'flagged', site, shape, soft: true });
  const groups = pending(log, m.model);
  assert.equal(groups.length, 1);
  assert.equal(groups[0].count, 2);
  assert.equal(promote(m.model, groups), 1);
  assert.ok(m.model.has(site, shape, 2));
});
