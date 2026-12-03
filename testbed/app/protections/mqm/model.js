// The learned model: for each query site, the set of shapes seen in learn mode.
// Stored as human-readable JSON so it can be inspected and diffed.
//
// {
//   "version": 1,
//   "sites": {
//     "users.findOne@app/routes.js:20": {
//       "shapes": [ { "shape": {...}, "count": 42, "firstSeen": "2026-..." } ]
//     }
//   }
// }
const fs = require('fs');
const path = require('path');
const { canonical } = require('./shape');

class Model {
  constructor() {
    this.sites = new Map(); // site -> Map(canonical -> {shape, count, firstSeen})
  }

  // minCount: a shape only counts once it was seen that many times while learning
  // (MQM_MIN_COUNT). A shape seen fewer times is treated as never learned, so an
  // attacker who slips a few requests into the learn phase does not get them accepted.
  has(site, canon, minCount = 1) {
    const s = this.sites.get(site);
    const e = s && s.get(canon);
    return !!e && e.count >= minCount;
  }

  // How often a shape was seen while learning (0 if never).
  count(site, canon) {
    const s = this.sites.get(site);
    const e = s && s.get(canon);
    return e ? e.count : 0;
  }

  hasSite(site) {
    return this.sites.has(site);
  }

  shapesFor(site, minCount = 1) {
    const s = this.sites.get(site);
    return s ? [...s.values()].filter((e) => e.count >= minCount).map((e) => e.shape) : [];
  }

  // Returns true when the shape is new for this site. `times` adds several sightings at
  // once (used when promoting reviewed shapes, see review.js); `source` is recorded.
  learn(site, canon, shape, times = 1, source = null) {
    let s = this.sites.get(site);
    if (!s) this.sites.set(site, (s = new Map()));
    const entry = s.get(canon);
    if (entry) { entry.count += times; return false; }
    const e = { shape, count: times, firstSeen: new Date().toISOString() };
    if (source) e.source = source;
    s.set(canon, e);
    return true;
  }

  toJSON() {
    const sites = {};
    for (const site of [...this.sites.keys()].sort()) {
      sites[site] = { shapes: [...this.sites.get(site).values()] };
    }
    return { version: 1, sites };
  }

  static fromJSON(obj) {
    const m = new Model();
    if (!obj || obj.version !== 1 || !obj.sites) throw new Error('MQM: unrecognized model file format');
    for (const [site, { shapes }] of Object.entries(obj.sites)) {
      const s = new Map();
      for (const e of shapes) s.set(canonical(e.shape), { ...e });
      m.sites.set(site, s);
    }
    return m;
  }

  static load(file) {
    if (!fs.existsSync(file)) return null;
    return Model.fromJSON(JSON.parse(fs.readFileSync(file, 'utf8')));
  }

  // Atomic write (temp file + rename) so a crash never leaves a half-written model.
  save(file) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.toJSON(), null, 2) + '\n');
    fs.renameSync(tmp, file);
  }

  stats() {
    let shapes = 0;
    for (const s of this.sites.values()) shapes += s.size;
    return { sites: this.sites.size, shapes };
  }
}

module.exports = { Model };
