// this is a separate evaluation harness that supports two commands:
//    independent: evaluates all five defenses using the new dataset in independ_payloads.js
//    randomized: performs the training-coverage experiment with *randomized* sampling of the training requests unlike before


const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { BENIGN } = require('./payloads');
const { TEST } = require('./independent_payloads');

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

const sleep = ms =>
  new Promise(resolve => setTimeout(resolve, ms));

const round = n => Number(n.toFixed(3));

let env = {
  ...process.env,
  MQM_SITE_KEY: 'callsite',
  MQM_UNKNOWN: 'block'
};

// Execute Docker Compose commands
function docker(args) {
  execFileSync('docker', ['compose', ...args], {
    cwd: root,
    env,
    stdio: 'inherit'
  });
}

// Start the selected defense and wait until ready
async function start(protection, mode = 'learn') {
  env = {
    ...env,
    PROTECTION: protection,
    MQM_MODE: mode
  };

  docker([
    'up', '-d', '--no-deps',
    '--force-recreate', 'app'
  ]);

  for (let i = 0; i < 60; i++) {
    try {
      const response = await fetch(base + '/health', {
        signal: AbortSignal.timeout(1500)
      });

      const health = await response.json();

      if (
        health.ok &&
        health.protection === protection &&
        health.mqmMode === mode
      ) {
        return;
      }
    } catch (_) {
      // Application is still starting
    }

    await sleep(1000);
  }

  throw new Error('Application did not start');
}

// Send one legitimate request
async function send(request) {
  const url = new URL(request.path, base);

  for (const [key, value] of
    Object.entries(request.query || {})) {
    url.searchParams.append(key, value);
  }

  const options = {
    method: request.json || request.form ? 'POST' : 'GET',
    signal: AbortSignal.timeout(10000)
  };

  if (request.json) {
    options.headers = {
      'content-type': 'application/json'
    };

    options.body = JSON.stringify(request.json);
  }

  if (request.form) {
    options.headers = {
      'content-type': 'application/x-www-form-urlencoded'
    };

    options.body =
      new URLSearchParams(request.form).toString();
  }

  const startTime = process.hrtime.bigint();

  const response = await fetch(url, options);
  const text = await response.text();

  const ms = Number(
    process.hrtime.bigint() - startTime
  ) / 1e6;

  let body;

  try {
    body = JSON.parse(text);
  } catch (_) {
    throw new Error(
      'Invalid JSON response: ' + request.name
    );
  }

  const status = response.status;

  return {
    name: request.name,
    path: request.path,
    status,
    ms: round(ms),
    outcome: request.ok(status, body)
      ? 'served'
      : 'rejected'
  };
}

// Run a legitimate workload and save individual results
async function run(requests, label) {
  const rows = [];

  for (const request of requests) {
    rows.push(await send(request));
  }

  fs.writeFileSync(
    path.join(results, label + '.jsonl'),
    rows.map(r => JSON.stringify(r)).join('\n') + '\n'
  );

  return rows;
}

// Calculate false positive metrics
function metrics(rows) {
  const rejected = rows.filter(
    r => r.outcome === 'rejected'
  ).length;

  return {
    total: rows.length,
    rejected,
    fpr_pct: round(100 * rejected / rows.length),
    explicit_403: rows.filter(
      r => r.status === 403
    ).length,
    server_errors: rows.filter(
      r => r.status >= 500
    ).length
  };
}

// Count learned site-specific structures
function countShapes() {
  const data = JSON.parse(
    fs.readFileSync(model, 'utf8')
  );

  return Object.values(data.sites).reduce(
    (total, site) => total + site.shapes.length,
    0
  );
}

// Train from scratch on the selected requests
async function train(requests, label) {
  docker(['stop', 'app']);

  fs.rmSync(model, { force: true });

  await start('mqm', 'learn');

  const training = await run(
    requests,
    label + '-train'
  );

  if (training.some(r => r.outcome !== 'served')) {
    throw new Error('A training request failed');
  }

  await sleep(1200);

  if (!fs.existsSync(model)) {
    throw new Error('MQM model was not created');
  }

  const shapes = countShapes();

  await start('mqm', 'enforce');

  return shapes;
}

// Write summary results to CSV and JSON
function save(name, rows) {
  if (!rows.length) return;

  const keys = Object.keys(rows[0]);

  const csv = keys.join(',') + '\n' +
    rows.map(row =>
      keys.map(key => row[key] ?? '').join(',')
    ).join('\n') + '\n';

  fs.writeFileSync(
    path.join(results, name + '.csv'),
    csv
  );

  fs.writeFileSync(
    path.join(results, name + '.json'),
    JSON.stringify(rows, null, 2)
  );
}

// Experiment A: independent benign test dataset
async function independent() {
  const summary = [];
  const byEndpoint = [];

  for (const defense of defenses) {
    console.log('\nIndependent test: ' + defense);

    let shapes = null;

    if (defense === 'mqm') {
      shapes = await train(BENIGN, 'independent-mqm');
    } else {
      await start(defense);
    }

    const rows = await run(
      TEST,
      'independent-' + defense
    );

    const result = metrics(rows);

    // Check that the test expectations are correct
    if (defense === 'none' && result.rejected !== 0) {
      console.table(
        rows.filter(r => r.outcome === 'rejected')
      );

      throw new Error(
        'Independent dataset failed baseline validation'
      );
    }

    summary.push({
      defense,
      learned_shapes: shapes,
      ...result
    });

    for (const endpoint of [
      '/login', '/profile', '/search', '/filter', '/browse'
    ]) {
      const subset = rows.filter(
        r => r.path === endpoint
      );

      byEndpoint.push({
        defense,
        endpoint,
        ...metrics(subset)
      });
    }

    save('independent', summary);
    save('independent_by_endpoint', byEndpoint);

    console.table(summary);
  }
}

// Reproducible pseudorandom shuffle
function shuffle(array, seed) {
  const copy = [...array];
  let state = seed >>> 0;

  for (let i = copy.length - 1; i > 0; i--) {
    state = (
      Math.imul(1664525, state) + 1013904223
    ) >>> 0;

    const random = state / 4294967296;
    const j = Math.floor(random * (i + 1));

    [copy[i], copy[j]] = [copy[j], copy[i]];
  }

  return copy;
}

function mean(values) {
  return values.reduce((a, b) => a + b, 0)
    / values.length;
}

function std(values) {
  if (values.length < 2) return 0;

  const average = mean(values);

  return Math.sqrt(
    values.reduce(
      (sum, v) => sum + (v - average) ** 2, 0
    ) / (values.length - 1)
  );
}

// Experiment B: randomized training coverage
async function randomized(trials) {
  const details = [];
  const summary = [];

  // Verify the independent test dataset first
  await start('none');

  const validation = await run(
    TEST,
    'randomized-validation'
  );

  if (metrics(validation).rejected !== 0) {
    throw new Error('Baseline validation failed');
  }

  for (
    let percent = 10;
    percent <= 100;
    percent += 10
  ) {
    const current = [];

    const count = Math.ceil(
      BENIGN.length * percent / 100
    );

    for (let trial = 1; trial <= trials; trial++) {
      const seed = 1000 + trial;

      const selected = shuffle(
        BENIGN,
        seed
      ).slice(0, count);

      const label =
        `random-${percent}-trial-${trial}`;

      console.log(
        `\nCoverage ${percent}%, trial ${trial}/${trials}`
      );

      const shapes = await train(selected, label);

      const rows = await run(
        TEST,
        label + '-test'
      );

      const result = {
        coverage_pct: percent,
        trial,
        seed,
        training_count: count,
        learned_shapes: shapes,
        ...metrics(rows)
      };

      details.push(result);
      current.push(result);

      save('randomized_trials', details);

      console.table([result]);
    }

    const rates = current.map(r => r.fpr_pct);
    const shapes = current.map(r => r.learned_shapes);

    summary.push({
      coverage_pct: percent,
      training_count: count,
      trials,
      test_count_per_trial: TEST.length,
      mean_shapes: round(mean(shapes)),
      mean_fpr_pct: round(mean(rates)),
      std_fpr_pct: round(std(rates)),
      min_fpr_pct: Math.min(...rates),
      max_fpr_pct: Math.max(...rates)
    });

    save('randomized_coverage', summary);

    console.table(summary);
  }
}

async function main() {
  const job = process.argv[2];
  const trials = Number(process.argv[3] || 5);

  if (!['independent', 'randomized'].includes(job)) {
    throw new Error(
      'Usage: node extended_eval.js independent|randomized [trials]'
    );
  }

  if (!Number.isInteger(trials) || trials < 1) {
    throw new Error('Trials must be a positive integer');
  }

  fs.mkdirSync(results, { recursive: true });

  if (job === 'independent') {
    await independent();
  } else {
    await randomized(trials);
  }

  console.log('\nFinished. Results saved to ' + results);
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});