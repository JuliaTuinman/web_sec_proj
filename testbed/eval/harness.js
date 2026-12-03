
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { BENIGN, ATTACKS, benign } = require('./payloads');

const root = path.resolve(__dirname, '../..');
const results = path.join(__dirname, 'results');
const model = path.join(root, 'testbed/mqm-data/model.json');
const base = 'http://127.0.0.1:3000';

const defenses = [
  'none',
  'sanitizer',
  'sanitizefilter',
  'regex',
  'mqm'
];

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const pct = (n, d) => d ? 100 * n / d : null;
const round = n => n === null ? null : Number(n.toFixed(3));

const job = process.argv[2] || 'all';
const repeats = Number(process.argv[3] || 20);

let env = {
  ...process.env,
  BASE: base,
  MQM_SITE_KEY: 'callsite',
  MQM_UNKNOWN: 'block'
};

// Run a Docker Compose command.
function docker(args) {
  execFileSync('docker', ['compose', ...args], {
    cwd: root,
    env,
    stdio: 'inherit'
  });
}

// start the application with the specified protection
async function start(protection, mode = 'learn') {
  env = {
    ...env,
    PROTECTION: protection,
    MQM_MODE: mode
  };

  docker(['up', '-d', '--no-deps', '--force-recreate', 'app']);

  // wait until the application is ready
  for (let i = 0; i < 60; i++) {
    try {
      const r = await fetch(base + '/health', {
        signal: AbortSignal.timeout(1500)
      });

      const h = await r.json();

      if (
        h.ok &&
        h.protection === protection &&
        h.mqmMode === mode
      ) {
        return;
      }
    } catch (_) {
      // server is still starting
    }

    await sleep(1000);
  }

  throw new Error(
    'Application did not become ready: ' + protection + '/' + mode
  );
}

// run the existing traffic generator and save its output
function traffic(kind, label, args = []) {
  const output = execFileSync(
    process.execPath,
    [
      path.join(__dirname, 'traffic.js'),
      kind,
      '--base',
      base,
      ...args
    ],
    {
      cwd: root,
      env,
      encoding: 'utf8',
      maxBuffer: 20 * 1024 * 1024,
      timeout: 300000
    }
  );

  fs.writeFileSync(
    path.join(results, label + '.jsonl'),
    output
  );

  const rows = output.trim().split(/\r?\n/).map(JSON.parse);
  const header = rows.shift();

  if (
    header.kind !== 'run' ||
    header.protection !== env.PROTECTION ||
    header.mqmMode !== env.MQM_MODE
  ) {
    throw new Error('Wrong configuration');
  }

  if (
    rows.some(r =>
      r.outcome === 'error' || !Number.isFinite(r.ms)
    )
  ) {
    throw new Error('Invalid request result');
  }

  return rows;
}

// train MQM on a fraction of the benign traffic
async function train(fraction, label) {
  docker(['stop', 'app']);

  fs.rmSync(model, { force: true });

  await start('mqm', 'learn');

  const rows = traffic(
    'benign',
    label + '-train',
    ['--fraction', String(fraction)]
  );

  if (
    rows.length !== benign(fraction).length ||
    rows.some(r => r.outcome !== 'served')
  ) {
    throw new Error('Training workload failed');
  }

  await sleep(1200);

  if (!fs.existsSync(model)) {
    throw new Error('No learned model file');
  }

  await start('mqm', 'enforce');
}

// Confusion matrix over distinct requests (an attack is a positive, a benign request a
// negative; repeats of the same benign request count once, as rejected if any repeat was):
//   TP = attack prevented     FN = attack succeeded   (false negative)
//   FP = benign rejected      TN = benign served      (false positive)
// F2 weighs recall (missed attacks) twice as much as precision, as in Islam et al.
function confusion(attacks, benignRows) {
  const tp = attacks.filter(r => r.outcome === 'prevented').length;
  const fn = attacks.length - tp;
  const byName = new Map();
  for (const r of benignRows) byName.set(r.name, byName.get(r.name) || r.outcome === 'rejected');
  const fp = [...byName.values()].filter(Boolean).length;
  const tn = byName.size - fp;
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  const f = b => precision + recall ? (1 + b * b) * precision * recall / (b * b * precision + recall) : 0;
  return {
    tp, fn, fp, tn,
    fnr_pct: round(pct(fn, tp + fn)),
    precision: round(precision),
    recall: round(recall),
    f1: round(f(1)),
    f2: round(f(2))
  };
}

// calculate a latency percentile
function quantile(rows, q) {
  const xs = rows.map(r => r.ms).sort((a, b) => a - b);

  return xs[Math.floor(q * (xs.length - 1))];
}

// save results as both JSON and CSV
function save(name, rows) {
  fs.writeFileSync(
    path.join(results, name + '.json'),
    JSON.stringify(rows, null, 2)
  );

  const keys = Object.keys(rows[0]);

  const csv =
    keys.join(',') + '\n' +
    rows.map(r =>
      keys.map(k => r[k] ?? '').join(',')
    ).join('\n') + '\n';

  fs.writeFileSync(
    path.join(results, name + '.csv'),
    csv
  );

  console.table(rows);
}

module.exports = { confusion };

// compare the five defense configurations
async function comparison() {
  const summary = [];
  const families = [];

  for (const defense of defenses) {
    console.log('\nEvaluating ' + defense);

    if (defense === 'mqm') {
      await train(1, defense);
    } else {
      await start(defense);
    }

    // warm-up requests are excluded from measurements
    traffic('benign', defense + '-warmup');

    const b = traffic(
      'benign',
      defense + '-benign',
      ['--repeat', String(repeats)]
    );

    const a = traffic('attack', defense + '-attack');

    if (
      b.length !== BENIGN.length * repeats ||
      a.length !== ATTACKS.length
    ) {
      throw new Error('Unexpected workload size');
    }

    const prevented = a.filter(
      r => r.outcome === 'prevented'
    ).length;

    const rejected = b.filter(
      r => r.outcome === 'rejected'
    ).length;

    const median = quantile(b, 0.5);

    const baseline = summary.length
      ? summary[0].median_ms
      : median;

    summary.push({
      defense,
      attacks: a.length,
      prevented,
      prevention_pct: round(pct(prevented, a.length)),
      attack_403: a.filter(r => r.status === 403).length,
      attack_5xx: a.filter(r => r.status >= 500).length,
      benign: b.length,
      rejected,
      fpr_pct: round(pct(rejected, b.length)),
      median_ms: median,
      p95_ms: quantile(b, 0.95),
      added_ms: round(median - baseline),
      overhead_pct: round(pct(median - baseline, baseline)),
      ...confusion(a, b)
    });

    save('comparison', summary);

    // attack prevention per payload family (operator, js, js-evasion, regex-pattern)
    for (const family of [...new Set(ATTACKS.map(x => x.family))]) {
      const rows = a.filter(r => r.family === family);
      const ok = rows.filter(r => r.outcome === 'prevented').length;

      families.push({
        defense,
        family,
        total: rows.length,
        prevented: ok,
        prevention_pct: round(pct(ok, rows.length))
      });
    }

    save('attack_families', families);
  }
}

// evaluate MQM at different training coverage levels
async function coverage() {
  const summary = [];

  for (let percent = 10; percent <= 100; percent += 10) {
    const fraction = percent / 100;
    const label = 'coverage-' + percent;

    console.log('\nTraining coverage: ' + percent + '%');

    await train(fraction, label);

    const rows = traffic('benign', label + '-test');

    if (rows.length !== BENIGN.length) {
      throw new Error('Unexpected coverage test size');
    }

    // identify requests that were not used during training
    const trained = new Set(
      benign(fraction).map(r => r.name)
    );

    const held = rows.filter(
      r => !trained.has(r.name)
    );

    const rejected = rows.filter(
      r => r.outcome === 'rejected'
    ).length;

    const heldRejected = held.filter(
      r => r.outcome === 'rejected'
    ).length;

    summary.push({
      coverage_pct: percent,
      training_count: trained.size,
      test_count: rows.length,
      rejected,
      fpr_pct: round(pct(rejected, rows.length)),
      heldout_count: held.length,
      heldout_rejected: heldRejected,
      heldout_fpr_pct: round(pct(heldRejected, held.length))
    });

    save('coverage', summary);
  }
}

// run the selected experiment
async function main() {
  if (
    !['all', 'comparison', 'coverage'].includes(job) ||
    !Number.isInteger(repeats) ||
    repeats < 1
  ) {
    throw new Error(
      'Usage: node harness.js [all|comparison|coverage] [repeats]'
    );
  }

  fs.mkdirSync(results, { recursive: true });

  if (job !== 'coverage') {
    await comparison();
  }

  if (job !== 'comparison') {
    await coverage();
  }

  console.log('Finished. Results: ' + results);
}

if (require.main === module) {
  main().catch(e => {
    console.error(e.message);
    process.exitCode = 1;
  });
}
