// MQM - MongoDB Query Monitor. Loaded when PROTECTION=mqm (see protections/index.js).
// Wraps the driver handle in app/db.js; the implementation lives in ./mqm/.
//
// Environment:
//   MQM_MODE      learn | enforce | monitor            (default: learn)
//   MQM_MODEL     path of the learned model JSON       (default: ./mqm-data/model.json)
//   MQM_SITE_KEY  callsite | collection                (default: callsite)
//   MQM_UNKNOWN   block | allow  - queries from a site never seen while learning (default: block)
//   MQM_LOG       optional JSONL file that receives one line per blocked/flagged query
//   MQM_POLICY    strict | graded - graded only alerts on soft deviations (default: strict)
//   MQM_MIN_COUNT a shape counts only after this many sightings in learn mode (default: 1)
//   MQM_REGEX_CLASSES  on | off - tell regex text from regex syntax under $regex (default: off)
const { createGuard } = require('./mqm/guard');

let guard;

function wrapDb(db) {
  guard = createGuard({
    mode: process.env.MQM_MODE || 'learn',
    modelPath: process.env.MQM_MODEL || undefined,
    siteKeying: process.env.MQM_SITE_KEY || 'callsite',
    unknownSite: process.env.MQM_UNKNOWN || 'block',
    logPath: process.env.MQM_LOG || null,
    policy: process.env.MQM_POLICY || 'strict',
    minCount: process.env.MQM_MIN_COUNT || 1,
    regexClasses: ['on', 'true', '1'].includes(String(process.env.MQM_REGEX_CLASSES || '').toLowerCase()),
  });
  return guard.wrapDb(db);
}

module.exports = { wrapDb, getGuard: () => guard };
