#!/usr/bin/env node
// Human review of what MQM learned and what it flagged: the answer to learn-phase
// poisoning (check the model before enforcing it) and to shape drift (turn the alerts
// from monitor mode or the graded policy into learned shapes once someone approved them).
//
//   node review.js model   [--model F] [--min-count N]   learned shapes, rare and suspicious ones marked
//   node review.js pending [--log F] [--model F]          blocked/flagged queries grouped by site and shape
//   node review.js promote [--log F] [--model F] [--site S] [--include-hard] [--yes]
//                                                         add pending shapes to the model (dry run without --yes)
//
// promote only takes soft deviations by default (a missing or extra plain field, a scalar
// type change): the log also holds every blocked attack. A hard deviation (new operator,
// object where a scalar was expected, changed JavaScript, ...) is only promoted with
// --include-hard, which should be combined with --site after a person checked it.
//
// Defaults: --model mqm-data/model.json, --log mqm-data/blocked.jsonl (relative to testbed/).
// Stop the app before `promote --yes`: a running learn-mode app writes the model too.
const fs = require('fs');
const path = require('path');
const { Model } = require('./model');
const { diff, formatReason } = require('./diff');

// A shape is suspicious when, compared with another shape of the same site, it puts an
// operator or a container where that one has a plain value, or runs different
// JavaScript: the signature of an injection that was recorded during learning.
function suspicion(shape, others) {
  const found = new Set();
  for (const other of others) {
    for (const r of diff(other, shape)) {
      if (r.code === 'NEW_OPERATOR') found.add(`operator ${r.operator} at ${r.path}`);
      if (r.code === 'JS_STRUCTURE') found.add(`JavaScript differs at ${r.path}`);
      if (r.code === 'TYPE_MISMATCH' && ['object', 'array'].includes(r.actual)) {
        found.add(`${r.actual} where ${r.expected} at ${r.path}`);
      }
    }
  }
  return [...found];
}

// Every learned shape with its count and flags. rare = below minCount.
function reviewModel(model, minCount = 1) {
  const out = [];
  for (const [site, shapes] of model.sites) {
    const entries = [...shapes.entries()];
    for (const [canon, e] of entries) {
      const others = entries.filter(([c]) => c !== canon).map(([, o]) => o.shape);
      out.push({
        site,
        shape: canon,
        count: e.count,
        rare: e.count < minCount,
        suspicious: suspicion(e.shape, others),
        source: e.source || 'learn',
      });
    }
  }
  return out;
}

function readLog(file) {
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
}

// Log entries grouped by (site, shape), minus shapes the model already accepts.
function pending(entries, model) {
  const groups = new Map();
  for (const e of entries) {
    if (!e.site || !e.shape) continue;
    if (model && model.has(e.site, e.shape)) continue;
    const key = `${e.site}\n${e.shape}`;
    const g = groups.get(key) || { site: e.site, shape: e.shape, count: 0, actions: {}, soft: e.soft, reasons: e.reasons, first: e.ts, last: e.ts };
    g.count++;
    g.actions[e.mqm] = (g.actions[e.mqm] || 0) + 1;
    g.last = e.ts;
    groups.set(key, g);
  }
  return [...groups.values()].sort((a, b) => b.count - a.count);
}

// Adds the given pending groups to the model. Returns how many shapes were new.
function promote(model, groups) {
  let added = 0;
  for (const g of groups) {
    if (model.learn(g.site, g.shape, JSON.parse(g.shape), g.count, 'promoted')) added++;
  }
  return added;
}

function main(argv) {
  const cmd = argv[0];
  const opt = (name, fallback) => (argv.includes(`--${name}`) ? argv[argv.indexOf(`--${name}`) + 1] : fallback);
  const base = path.resolve(__dirname, '../../..');
  const modelPath = path.resolve(opt('model', path.join(base, 'mqm-data/model.json')));
  const logPath = path.resolve(opt('log', path.join(base, 'mqm-data/blocked.jsonl')));
  const model = Model.load(modelPath) || new Model();

  if (cmd === 'model') {
    const minCount = Number(opt('min-count', 1));
    const rows = reviewModel(model, minCount);
    for (const r of rows) {
      const flags = [r.rare && `RARE (< ${minCount})`, ...r.suspicious.map((s) => `SUSPICIOUS: ${s}`), r.source !== 'learn' && r.source].filter(Boolean);
      console.log(`${r.site}  x${r.count}  ${r.shape}${flags.length ? `\n    ${flags.join('\n    ')}` : ''}`);
    }
    const flagged = rows.filter((r) => r.rare || r.suspicious.length).length;
    console.log(`\n${rows.length} shapes at ${model.sites.size} sites, ${flagged} to review`);
    return;
  }

  if (cmd === 'pending' || cmd === 'promote') {
    let groups = pending(readLog(logPath), model);
    const site = opt('site', null);
    if (site) groups = groups.filter((g) => g.site.includes(site));
    const skipped = cmd === 'promote' && !argv.includes('--include-hard') ? groups.filter((g) => !g.soft).length : 0;
    if (skipped) groups = groups.filter((g) => g.soft);
    for (const g of groups) {
      console.log(`${g.site}  x${g.count} ${JSON.stringify(g.actions)}${g.soft ? ' (soft)' : ''}\n    ${g.shape}\n    ${(g.reasons || []).join('; ')}`);
    }
    if (cmd === 'pending') return console.log(`\n${groups.length} shape(s) pending review (log: ${logPath})`);
    if (skipped) console.log(`\nskipped ${skipped} hard deviation(s) (possible attacks); add --include-hard to promote them`);
    if (!argv.includes('--yes')) return console.log(`\ndry run: would add ${groups.length} shape(s) to ${modelPath}; rerun with --yes`);
    const added = promote(model, groups);
    model.save(modelPath);
    return console.log(`\nadded ${added} shape(s) to ${modelPath}`);
  }

  console.error('usage: node review.js model|pending|promote [--model F] [--log F] [--min-count N] [--site S] [--yes]');
  process.exitCode = 2;
}

if (require.main === module) main(process.argv.slice(2));

module.exports = { reviewModel, pending, promote, suspicion, readLog };
