// Experiments for the proposal feedback (adaptive attackers, learn-phase poisoning,
// unseen legitimate shapes). Same setup as harness.js: drives the Docker app over HTTP.
//
//   node testbed/eval/robustness_eval.js variants         MQM configurations side by side
//   node testbed/eval/robustness_eval.js coverage [trials] strict vs graded policy under partial training
//   node testbed/eval/robustness_eval.js poisoning        attacks mixed into the learn phase vs MQM_MIN_COUNT
//
// MQM writes one log line per blocked or flagged query (testbed/mqm-data/blocked.jsonl).
// Every testbed request issues at most one query, so the lines a phase appends count
// the alerts of that phase.
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { ATTACKS, BENIGN } = require('./payloads');
const { TEST } = require('./independent_payloads');
const { confusion } = require('./harness');
const { Model } = require('../app/protections/mqm/model');
const { reviewModel } = require('../app/protections/mqm/review');

const root = path.resolve(__dirname, '../..');
const results = path.join(__dirname, 'results');
const model = path.join(root, 'testbed/mqm-data/model.json');
const logFile = path.join(root, 'testbed/mqm-data/blocked.jsonl');
const base = 'http://127.0.0.1:3000';

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const round = n => Number(n.toFixed(3));
const pct = (n, d) => d ? round(100 * n / d) : null;
const mean = xs => xs.reduce((a, b) => a + b, 0) / xs.length;

let env = { ...process.env, MQM_SITE_KEY: 'callsite', MQM_UNKNOWN: 'block' };

function docker(args) {
  execFileSync('docker', ['compose', ...args], { cwd: root, env, stdio: 'inherit' });
}

// cfg: {mode, policy, minCount, regexClasses}
async function start(protection, cfg = {}) {
  const want = {
    mode: cfg.mode || 'learn',
    policy: cfg.policy || 'strict',
    minCount: cfg.minCount || 1,
    regexClasses: !!cfg.regexClasses
  };
  env = {
    ...env,
    PROTECTION: protection,
    MQM_MODE: want.mode,
    MQM_POLICY: want.policy,
    MQM_MIN_COUNT: String(want.minCount),
    MQM_REGEX_CLASSES: want.regexClasses ? 'on' : 'off'
  };
  docker(['up', '-d', '--no-deps', '--force-recreate', 'app']);

  for (let i = 0; i < 60; i++) {
    try {
      const h = await (await fetch(base + '/health', { signal: AbortSignal.timeout(1500) })).json();
      const m = h.mqm || {};
      if (h.ok && h.protection === protection && (protection !== 'mqm' ||
          (m.mode === want.mode && m.policy === want.policy && m.minCount === want.minCount &&
           m.regexClasses === want.regexClasses))) {
        return;
      }
    } catch (_) {
      // still starting
    }
    await sleep(1000);
  }
  throw new Error('Application did not start with ' + JSON.stringify(want) +
    ' (rebuild with: docker compose up --build -d)');
}

// One request; outcome is judged by the request's own oracle.
async function send(r, kind) {
  const url = new URL(r.path, base);
  for (const [k, v] of Object.entries(r.query || {})) url.searchParams.append(k, v);
  const init = { method: r.json || r.form ? 'POST' : 'GET', signal: AbortSignal.timeout(10000) };
  if (r.json) {
    init.headers = { 'content-type': 'application/json' };
    init.body = JSON.stringify(r.json);
  }
  if (r.form) {
    init.headers = { 'content-type': 'application/x-www-form-urlencoded' };
    init.body = new URLSearchParams(r.form).toString();
  }
  const res = await fetch(url, init);
  const text = await res.text();
  let body;
  try { body = JSON.parse(text); } catch (_) { body = { raw: text }; }
  const good = kind === 'attack' ? r.succeeded(res.status, body) : r.ok(res.status, body);
  return {
    name: r.name,
    family: r.family || null,
    path: r.path,
    status: res.status,
    outcome: kind === 'attack' ? (good ? 'succeeded' : 'prevented') : (good ? 'served' : 'rejected')
  };
}

const logLength = () => fs.existsSync(logFile)
  ? fs.readFileSync(logFile, 'utf8').split('\n').filter(Boolean).length
  : 0;

function logSince(n) {
  if (!fs.existsSync(logFile)) return [];
  return fs.readFileSync(logFile, 'utf8').split('\n').filter(Boolean).slice(n).map(l => JSON.parse(l));
}

// Sends a workload; returns its rows and the MQM log lines it produced.
async function phase(requests, kind) {
  const before = logLength();
  const rows = [];
  for (const r of requests) rows.push(await send(r, kind));
  await sleep(100);
  const lines = logSince(before);
  return {
    rows,
    blocked: lines.filter(l => l.mqm === 'blocked').length,
    flagged: lines.filter(l => l.mqm === 'flagged').length
  };
}

// Fresh model learned from `requests` (each [request, kind] pair) with the given options.
async function learn(requests, cfg = {}) {
  docker(['stop', 'app']);
  fs.rmSync(model, { force: true });
  await start('mqm', { ...cfg, mode: 'learn' });
  for (const [r, kind] of requests) await send(r, kind);
  await sleep(1200); // counts are flushed within 1 s
  if (!fs.existsSync(model)) throw new Error('MQM model was not created');
  return Model.load(model);
}

function save(name, rows) {
  if (!rows.length) return;
  const keys = Object.keys(rows[0]);
  fs.writeFileSync(path.join(results, name + '.csv'),
    keys.join(',') + '\n' + rows.map(r => keys.map(k => r[k] ?? '').join(',')).join('\n') + '\n');
  fs.writeFileSync(path.join(results, name + '.json'), JSON.stringify(rows, null, 2));
}

const count = (rows, outcome) => rows.filter(r => r.outcome === outcome).length;

// A. MQM configurations side by side, all trained on the full benign pool.
async function variants() {
  const configs = [
    { name: 'strict', mode: 'enforce', policy: 'strict', regexClasses: false },
    { name: 'graded', mode: 'enforce', policy: 'graded', regexClasses: false },
    { name: 'monitor', mode: 'monitor', policy: 'strict', regexClasses: false },
    { name: 'strict+regex-classes', mode: 'enforce', policy: 'strict', regexClasses: true },
    { name: 'graded+regex-classes', mode: 'enforce', policy: 'graded', regexClasses: true }
  ];
  const summary = [];
  for (const regexClasses of [false, true]) {
    const learned = await learn(BENIGN.map(r => [r, 'benign']), { regexClasses });
    for (const c of configs.filter(c => c.regexClasses === regexClasses)) {
      console.log('\nVariant: ' + c.name);
      await start('mqm', c);
      const a = await phase(ATTACKS, 'attack');
      const b = await phase(BENIGN, 'benign');
      const t = await phase(TEST, 'benign');
      const fam = f => a.rows.filter(r => r.family === f);
      summary.push({
        config: c.name,
        learned_shapes: learned.stats().shapes,
        attacks: a.rows.length,
        prevented: count(a.rows, 'prevented'),
        attacks_alerted: a.blocked + a.flagged,
        regex_pattern_prevented: count(fam('regex-pattern'), 'prevented'),
        benign_rejected: count(b.rows, 'rejected'),
        benign_alerts: b.flagged,
        independent: t.rows.length,
        independent_rejected: count(t.rows, 'rejected'),
        independent_fpr_pct: pct(count(t.rows, 'rejected'), t.rows.length),
        independent_alerts: t.flagged,
        ...confusion(a.rows, b.rows)
      });
      save('robustness_variants', summary);
      console.table(summary);
    }
  }
}

// Same shuffle and seeds as extended_eval.js, so the training subsets match.
function shuffle(array, seed) {
  const copy = [...array];
  let state = seed >>> 0;
  for (let i = copy.length - 1; i > 0; i--) {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    const j = Math.floor(state / 4294967296 * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
}

// B. Unseen legitimate shapes: strict vs graded policy (and the alerts that monitor
// mode would raise) when MQM learned only part of the benign traffic.
async function coverage(trials) {
  const details = [];
  const summary = [];
  for (let percent = 10; percent <= 100; percent += 10) {
    const n = Math.ceil(BENIGN.length * percent / 100);
    const current = [];
    for (let trial = 1; trial <= trials; trial++) {
      const seed = 1000 + trial;
      console.log(`\nCoverage ${percent}%, trial ${trial}/${trials}`);
      const learned = await learn(shuffle(BENIGN, seed).slice(0, n).map(r => [r, 'benign']));

      await start('mqm', { mode: 'enforce', policy: 'strict' });
      const s = await phase(TEST, 'benign');
      await start('mqm', { mode: 'enforce', policy: 'graded' });
      const g = await phase(TEST, 'benign');
      const ga = await phase(ATTACKS, 'attack');

      const row = {
        coverage_pct: percent,
        trial,
        seed,
        training_count: n,
        learned_shapes: learned.stats().shapes,
        test_count: TEST.length,
        strict_rejected: count(s.rows, 'rejected'),
        strict_fpr_pct: pct(count(s.rows, 'rejected'), TEST.length),
        graded_rejected: count(g.rows, 'rejected'),
        graded_fpr_pct: pct(count(g.rows, 'rejected'), TEST.length),
        graded_alerts: g.flagged,
        monitor_alerts: s.blocked, // monitor mode flags exactly what strict blocks
        graded_attacks_prevented: count(ga.rows, 'prevented'),
        attacks: ga.rows.length
      };
      details.push(row);
      current.push(row);
      save('robustness_coverage_trials', details);
      console.table([row]);
    }
    summary.push({
      coverage_pct: percent,
      training_count: n,
      trials,
      mean_shapes: round(mean(current.map(r => r.learned_shapes))),
      strict_mean_fpr_pct: round(mean(current.map(r => r.strict_fpr_pct))),
      graded_mean_fpr_pct: round(mean(current.map(r => r.graded_fpr_pct))),
      graded_mean_alert_pct: round(mean(current.map(r => pct(r.graded_alerts, r.test_count)))),
      monitor_mean_alert_pct: round(mean(current.map(r => pct(r.monitor_alerts, r.test_count)))),
      graded_min_attacks_prevented: Math.min(...current.map(r => r.graded_attacks_prevented)),
      attacks: ATTACKS.length
    });
    save('robustness_coverage', summary);
    console.table(summary);
  }
}

// C. Learn-phase poisoning: the attacker gets every attack into the learn phase `k`
// times, mixed with 5 passes of benign traffic; then MQM enforces with MQM_MIN_COUNT=N.
// Also checks how many poisoned shapes review.js would point a reviewer to.
async function poisoning() {
  const passes = 5;
  const summary = [];
  let clean = null;
  for (const k of [0, 1, 3]) {
    const training = [];
    for (let i = 0; i < passes; i++) training.push(...BENIGN.map(r => [r, 'benign']));
    for (let i = 0; i < k; i++) training.push(...ATTACKS.map(r => [r, 'attack']));
    console.log(`\nPoisoning: each attack ${k} time(s) in the learn phase`);
    const learned = await learn(training);
    const shapes = new Map();
    for (const [site, s] of learned.sites) for (const canon of s.keys()) shapes.set(site + '\n' + canon, true);
    if (k === 0) clean = shapes;
    const isPoisoned = r => !clean.has(r.site + '\n' + r.shape);

    for (const minCount of [1, 2, 4]) {
      await start('mqm', { mode: 'enforce', policy: 'strict', minCount });
      const a = await phase(ATTACKS, 'attack');
      const b = await phase(BENIGN, 'benign');
      const reviewed = reviewModel(learned, minCount);
      const poisoned = reviewed.filter(isPoisoned);
      const flaggedRow = r => r.rare || r.suspicious.length > 0;
      summary.push({
        attack_repeats_in_learning: k,
        min_count: minCount,
        learned_shapes: learned.stats().shapes,
        poisoned_shapes: poisoned.length,
        prevented: count(a.rows, 'prevented'),
        attacks: a.rows.length,
        benign_rejected: count(b.rows, 'rejected'),
        review_flagged_poisoned: poisoned.filter(flaggedRow).length,
        review_flagged_clean: reviewed.filter(r => !isPoisoned(r) && flaggedRow(r)).length
      });
      save('robustness_poisoning', summary);
      console.table(summary);
    }
  }
}

async function main() {
  const job = process.argv[2];
  const trials = Number(process.argv[3] || 3);
  if (!['variants', 'coverage', 'poisoning'].includes(job) || !Number.isInteger(trials) || trials < 1) {
    throw new Error('Usage: node robustness_eval.js variants|coverage [trials]|poisoning');
  }
  fs.mkdirSync(results, { recursive: true });
  if (job === 'variants') await variants();
  if (job === 'coverage') await coverage(trials);
  if (job === 'poisoning') await poisoning();
  console.log('\nFinished. Results saved to ' + results);
}

main().catch(e => {
  console.error(e);
  process.exitCode = 1;
});
