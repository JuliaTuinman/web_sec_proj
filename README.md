# MQM - MongoDB Query Monitor

MQM sits between a Node.js app and MongoDB and watches every query.
- **Learn mode:** records the normal "shape" of each query (fields, types, operators).
- **Enforce mode:** blocks and logs any query whose shape deviates (e.g. `password` becomes `{"$ne": null}`).

This repo contains the vulnerable **testbed** app, the defenses we compare (none, express-mongo-sanitize,
Mongoose `sanitizeFilter`, a regex filter, MQM), and the evaluation harness.

> The testbed is **intentionally vulnerable**. Never deploy it or expose it beyond localhost.

## Status
| Piece | Owner | State |
|---|---|---|
| Testbed app, Docker, seed data, `$regex` endpoint (`/browse`), integration and final evaluation run | Julia | Done, smoke-tested, 21/21 tests pass |
| MQM (driver wrapping, shapes, modes) | Philip | Done, unit + end-to-end tested (`npm test`) |
| Payloads, baselines, traffic generator | Samson | Done (`eval/`, `protections/regex.js`, `protections/sanitizefilter.js`) |
| Test harness, metrics, latency, training-coverage experiments, results | Jonathan | Done (`eval/harness.js`, `eval/extended_eval.js`, `eval/results/`) |
| Final report | everyone | In progress |

### Contributions
- **Julia Tuinman (testbed, `$regex` endpoint, integration)**
  - Built the testbed: the Express 4 app with its intentionally vulnerable endpoints, the Docker Compose setup
    (MongoDB, seed job, app), the deterministic seed data and `smoke-test.sh`.
  - Added `/browse`, the endpoint from the proposal that **legitimately uses `$regex`**. It tests whether a defense
    is "precise, not blanket": it must allow `$regex` on `name` while blocking an operator injected into
    `category`. It also carries the shape-preserving attack the proposal names as MQM's limitation (a malicious
    pattern inside the learned `$regex`).
  - Extended the workloads for it: 7 new attacks (4 operator, plus the new `regex-pattern` family of 3), 8 benign
    requests with exact-result oracles, 20 requests in the independent benign set, and new unit tests for MQM and
    the sanitizeFilter baseline.
  - Reviewed and merged each member's branch. Made `harness.js` generate `attack_families.csv` (it was written by
    hand) and the attack-family chart read its families from the data. Reran every experiment on the five-endpoint
    testbed and wrote up the results in [`testbed/eval/README.md`](testbed/eval/README.md#evaluation-results).
  - Addressed the feedback on the proposal ([`docs/threat-model.md`](docs/threat-model.md)): a confusion matrix
    (TP/FN/FP/TN, precision, recall, F1/F2) in the harness; regex classes against shape-preserving `$regex` attacks;
    a minimum-count threshold and a model review tool against learn-phase poisoning; a graded policy and a
    review-and-promote workflow for unseen legitimate shapes and shape drift; and `robustness_eval.js`, which
    measures all of them.
- **Philip Palomeque (MQM detector):** driver interception, shape extraction, `$where` JavaScript structure,
  call-site keying, learn/enforce/monitor modes, block explanations, unit and end-to-end tests.
- **Samson Cournane (attacks and baselines):** the adapted payload set with a per-request oracle, the
  express-mongo-sanitize, Mongoose `sanitizeFilter` and regex-signature baselines, and the benign traffic generator.
  Offline unit tests for all of it (`test/baselines.test.js`, `test/eval.test.js`): every attack family trips a
  signature except the disguised ones, the benign look-alikes pass, the oracles never read a 403 as a success, and
  the traffic generator's `--fraction` and `--repeat` flags behave as documented.
- **Jonathan Wang (evaluation and reporting):** the automated test harness that switches defenses, trains MQM and
  measures each setup (`eval/harness.js`): attack prevention, false positive rate, median and p95 latency and
  overhead, and the fixed-order training-coverage experiment. The extended evaluation (`eval/extended_eval.js`): an
  independent benign test set validated against the unprotected app, and a randomized training-coverage experiment
  over five seeds. Plotting scripts, the results tables and figures, and restricting the Docker ports to localhost.

## Results at a glance
From the full run (42 attacks; 33 benign requests repeated 20 times; 120 independent benign requests). Details,
the coverage experiments and limitations are in [`testbed/eval/README.md`](testbed/eval/README.md#evaluation-results).

| Defense | Attacks prevented | Benign false positives | Independent benign false positives |
|---|---:|---:|---:|
| none | 0/42 | 0% | 0% |
| express-mongo-sanitize | 30/42 | 0% | 0% |
| Mongoose `sanitizeFilter` | 42/42* | 33.3% | 45.8% |
| regex filter | 37/42 | 3.0% | 0% |
| **MQM** | **39/42** | **0%** | **0%** |

\* by breaking legitimate queries: it rejects every `$where` and silently disables the app's own `$regex`.
MQM's 3 misses are the shape-preserving `regex-pattern` attacks, the limitation stated in the proposal; with
`MQM_REGEX_CLASSES=on` it prevents all 42, still with no false positives (see [`docs/threat-model.md`](docs/threat-model.md)). Latency
differences between defenses were within run-to-run noise (MQM: at most about 0.3 ms per request).

## Quick start
Prerequisite: Docker Desktop installed **and running**.

```
docker compose up --build -d
./testbed/smoke-test.sh
docker compose down
```
`up` starts mongo, seeds the DB and starts the app (PROTECTION=none). `smoke-test.sh` sends one normal and one attack
request per endpoint. `down` stops everything (add `-v` to also delete the DB volume).
App: http://localhost:3000, Mongo: localhost:27017. First run takes 1-3 minutes (image pulls).

Useful commands (copy one line at a time, without any trailing comment):

| Command | What it does |
|---|---|
| `docker compose logs -f app` | follow app logs |
| `docker compose ps -a` | container status (seed should show "Exited (0)") |
| `docker compose run --rm seed` | reset data to the original seed |
| `PROTECTION=sanitizer docker compose up -d --force-recreate --build app` | switch defense (`--build` picks up code changes) |
| `curl localhost:3000/health` | show which protection is active |

Without Docker: `cd testbed && npm i && MONGO_URL=mongodb://localhost:27017 npm run seed && npm start`.

### Running the evaluation
With the stack up (`docker compose up --build -d`; the harness restarts the app itself but does not rebuild it):
```
node testbed/eval/harness.js all
node testbed/eval/extended_eval.js independent
node testbed/eval/extended_eval.js randomized 5
node testbed/eval/robustness_eval.js variants
node testbed/eval/robustness_eval.js poisoning
node testbed/eval/robustness_eval.js coverage 3
python3 testbed/eval/plot_results.py
python3 testbed/eval/plot_extended.py
python3 testbed/eval/plot_robustness.py
```
In order: the five-defense comparison plus fixed-order coverage, the independent benign set, randomized coverage
(50 models, slow), the MQM configurations side by side, learn-phase poisoning, strict vs graded policy under partial
training (slow), and the figures (needs `matplotlib`). These overwrite `testbed/eval/results/`. See [`testbed/eval/README.md`](testbed/eval/README.md) for what each
experiment measures.

## Layout
```
docker-compose.yml        mongo + seed job + vulnerable app
docs/threat-model.md      threat model, adaptive attackers, FP/FN plan, poisoning, drift (proposal feedback)
testbed/
  app/server.js           Express bootstrap (permissive body/query parsing on purpose)
  app/routes.js           5 vulnerable endpoints: /login /search /profile /filter /browse
  app/db.js               ONE place the DB handle is created -> MQM wraps it here
  app/protections/        pluggable defenses chosen by PROTECTION env var
  eval/payloads.js        42 attack payloads + 33 benign requests, each with its own oracle
  eval/traffic.js         traffic generator: sends them, prints JSONL + a summary
  eval/harness.js         five-defense comparison (prevention, FPR, latency) + fixed-order training coverage
  eval/extended_eval.js   independent benign set + randomized training coverage
  eval/independent_payloads.js  120 benign requests never used for training
  eval/robustness_eval.js MQM options, learn-phase poisoning, strict vs graded policy under partial training
  eval/plot_*.py          figures from the CSVs
  eval/results/           raw JSONL, summary CSV/JSON and figures from the last full run
  seed/seed.js            deterministic reseed (10 users, 26 products)
  smoke-test.sh           normal + attack request for each endpoint
  test/                   offline unit tests (npm test): baselines, payloads, traffic generator, MQM
```

## Endpoints and example attacks
| Endpoint | Normal request | Attack |
|---|---|---|
| `POST /login` | `{"username":"alice","password":"alice123"}` | `{"username":"admin","password":{"$ne":null}}` logs in as admin |
| `GET /search?q=` | `q=Laptop` (1 result) | `q[$regex]=.*` returns all 26 products |
| `GET /profile?username=` | `username=alice` | `username[$ne]=x` leaks admin's password and secret |
| `GET /filter?category=&maxPrice=` | `category=books&maxPrice=500` (5 results) | `category=x' \|\| true \|\| 'a&maxPrice=0` (`$where` JS injection) returns everything |
| `GET /browse?category=&name=` | `category=books&name=book` (Cookbook, Textbook; case-insensitive `$regex` the app itself uses) | `category[$ne]=x&name=` returns every category (operator injection); `category=books&name=.*` matches every book, because `name` is never escaped (pattern injection, same shape) |

Normal query shapes (what MQM should learn): login = `{username: string, password: string}`;
search = `{name: string}`; profile = `{username: string}`; filter = `{$where: string}` with a text category and a number;
browse = `{category: string, name: {$regex: string, $options: string}}`. `/browse` is the endpoint that legitimately uses
an operator: a defense has to allow `$regex` on `name` and still block one injected into `category`. It sits last in
`routes.js` so the line numbers (MQM site keys) of the other four did not change.

## MQM detector
Code: `testbed/app/protections/mqm.js` (entry, reads env) and `testbed/app/protections/mqm/`:

| File | Role |
|---|---|
| `guard.js` | wraps `db.collection()` so `find`, `findOne`, `updateOne`, `aggregate`, ... call `check()` first; learn/enforce/monitor logic |
| `shape.js` | query -> shape: keeps fields, operators, value types; drops values; arrays become the set of element shapes |
| `js-structure.js` | `$where` JavaScript -> token structure with literals replaced (`this . category == STR && this . price <= NUM`) |
| `callsite.js` | query-site key = `<collection>.<method>@<file>:<line>` of the app code that issued the query |
| `diff.js` | explains a block against the closest learned shape (`NEW_OPERATOR`, `TYPE_MISMATCH`, `JS_STRUCTURE`, ...) |
| `model.js` | learned model, saved as readable JSON (with a count per shape) |
| `review.js` | CLI for people: `model` (shapes with counts; rare and suspicious ones marked), `pending` (what was blocked or alerted), `promote` (add reviewed shapes to the model) |

Learn, then enforce:
```
PROTECTION=mqm MQM_MODE=learn docker compose up --build -d
node testbed/eval/traffic.js benign   # sends ONLY benign traffic (learn-traffic.sh calls this too)
PROTECTION=mqm MQM_MODE=enforce docker compose up -d --force-recreate app
./testbed/smoke-test.sh
```
Skipping the learn step (or editing `routes.js`, since site keys include line numbers) leaves MQM with no matching
model, so **every** query, normal ones included, is blocked with "query site never seen in learn mode".
Delete `testbed/mqm-data/model.json` and relearn. If you add an endpoint, add benign requests for it to `eval/payloads.js`.
The model is written to `testbed/mqm-data/model.json` (bind-mounted, gitignored), so it survives the restart.
New shapes are saved immediately; counts are flushed within 1 s. Learning adds to an existing model: delete the file
(or point `MQM_MODEL` elsewhere) to start fresh, e.g. for each training-coverage run.

| Env var | Values | Default |
|---|---|---|
| `MQM_MODE` | `learn` (record, never block) / `enforce` (block) / `monitor` (log only) | `learn` |
| `MQM_MODEL` | path of model JSON | `./mqm-data/model.json` |
| `MQM_SITE_KEY` | `callsite` / `collection` (coarser: one model per collection+method) | `callsite` |
| `MQM_UNKNOWN` | `block` / `allow` queries from a site never seen while learning | `block` |
| `MQM_LOG` | JSONL file, one line per blocked/flagged query (site, shape, reasons) | set in compose |
| `MQM_POLICY` | `strict` (block every deviation) / `graded` (block operator, type, JavaScript and regex changes; only alert on a missing or extra plain field or a scalar type change) | `strict` |
| `MQM_MIN_COUNT` | a learned shape counts only after this many sightings in learn mode (against learn-phase poisoning) | `1` |
| `MQM_REGEX_CLASSES` | `on`: a `$regex` string is `regex:literal` (plain text) or `regex:pattern` (regex syntax), so a malicious pattern inside a learned `$regex` changes the shape. Relearn after changing it | `off` |

All three are passed through `docker-compose.yml`, e.g.
`PROTECTION=mqm MQM_MODE=enforce MQM_REGEX_CLASSES=on docker compose up -d --force-recreate app`.
`GET /health` shows the settings in effect.

Reviewing the model and alerts (from `testbed/`): `node app/protections/mqm/review.js model --min-count 2`,
`node app/protections/mqm/review.js pending`, `node app/protections/mqm/review.js promote --yes` (stop the app first;
promotes only soft deviations unless given `--include-hard`).
How these answer poisoning, shape drift and unseen shapes is in [`docs/threat-model.md`](docs/threat-model.md).

For the harness: a blocked query returns **403** with `detail` naming the site and reasons, e.g.
`MQM blocked query at users.findOne@app/routes.js:18: object where string expected at filter.password; new operator $ne at filter.password`.

Notes and limitations:
- Site keys contain line numbers: **relearn after editing `routes.js`**, or use `MQM_SITE_KEY=collection`.
- Shapes are exact: a benign request whose shape was never seen in training (e.g. a missing field, a number
  instead of a string) is blocked. That is the false-positive rate the coverage experiment measures.
  `MQM_MODE=monitor` (alert only) and `MQM_POLICY=graded` (alert on soft deviations) keep such requests working.
- Attacks that keep the shape get through, e.g. a malicious pattern inside a `$regex` the site already uses: the
  3 `regex-pattern` attacks on `/browse` measure this. `MQM_REGEX_CLASSES=on` closes this case (42/42 prevented,
  no false positives); other value-level attacks remain out of reach of a shape.
- Anything seen in learn mode is learned, attacks included (poisoning): learn from trusted traffic, set
  `MQM_MIN_COUNT`, and check `review.js model` before enforcing.
- Not inspected: `insert*` documents, cursor modifiers such as `.sort(userInput)`, regex literals inside `$where`
  (lexed as division, so they can only cause false positives, never misses).
- Overhead (microbenchmark, M-series Mac): ~9 µs/query with `callsite` keying (mostly stack capture),
  ~1-3 µs with `collection` keying.

## Payloads, baselines and traffic
`testbed/eval/payloads.js` holds the requests, `testbed/eval/traffic.js` sends them.

42 attacks, adapted from the MongoDB Injection Dataset, PayloadsAllTheThings and NoSQLMap and reduced to the ones that
exploit this testbed: **all 42 succeed with `PROTECTION=none`**. Plus 33 benign requests over all 5 endpoints (valid
logins, a form login, a wrong password, searches that hit and miss, an unknown user, filters with and without
`maxPrice`, `/browse` name searches within a category, with and without a name, one without a category), including
text that only looks malicious (a pasted URL, `$100 Desk Lamp`) and two with a parameter left out, which have a query
shape of their own. The `/browse` oracles check the exact products returned, so a defense that silently breaks the
app's own `$regex` counts as a false positive. Every request carries its own oracle - `succeeded(status, body)` for an
attack, `ok(status, body)` for a benign one - because the sanitizer baselines rewrite a query silently (200, no 403),
so a status code is not enough.

| Family | Count | What it is |
|---|---|---|
| `operator` | 30 | injected operators (`$ne`, `$gt`, `$regex`, `$in`, `$exists`, `$not`, ...) on `/login` (JSON and form body), `/search`, `/profile`, and `category` of `/browse` |
| `js` | 7 | JavaScript injected into the `$where` string of `/filter` (tautology, `return`, a function expression, a regex literal) |
| `js-evasion` | 2 | the same, written as a ternary: none of the tokens a signature filter looks for |
| `regex-pattern` | 3 | a malicious pattern (`.*`, `^[a-z]`, `zzz\|e`) inside the `$regex` `/browse` already uses: the query keeps its shape, so MQM is **expected to miss these** (the limitation from the proposal) |

```
node testbed/eval/traffic.js benign|attack|all [--base URL] [--fraction 0..1] [--repeat N]
```
JSONL on stdout (`{kind, name, family, path, status, ms, blocked, outcome}`; the first line records which protection
answered), summary on stderr. `--fraction` sends the first F of the benign pool (training-coverage runs; a smaller F
is always a subset of a larger one), `--repeat` sends everything N times (latency runs). `learn-traffic.sh` calls it
too, so learning and measuring always use the same traffic.

One pass over the 5 setups (MQM learned from the full benign pool first):

| Setup | Attacks prevented | operator | js | js-evasion | regex-pattern | False positives |
|---|---|---|---|---|---|---|
| `none` | 0/42 | 0/30 | 0/7 | 0/2 | 0/3 | 0/33 |
| `sanitizer` (express-mongo-sanitize) | 30/42 | 30/30 | 0/7 | 0/2 | 0/3 | 0/33 |
| `sanitizefilter` (Mongoose) | 42/42 | 30/30 | 7/7 | 2/2 | 3/3* | 11/33 - every legitimate `$where` query and every `/browse` search that should find something |
| `regex` (signatures) | 37/42 | 30/30 | 7/7 | 0/2 | 0/3 | 1/33 - a URL pasted into the search box |
| `mqm` (enforce) | 39/42 | 30/30 | 7/7 | 2/2 | 0/3 | 0/33 |

\* only because it breaks `/browse` altogether: it wraps the app's own `$regex` in `$eq`, so the search matches
nothing for attackers and users alike (the `/browse` false positives).

MQM false positives vs training coverage (delete the model, learn with `--fraction F`, measure the full pool):
10% -> 9/33, 50% -> 2/33, 100% -> 0/33. Latency is the `ms` field of every line; `eval/harness.js` measures it
over 20 repetitions (see [`testbed/eval/README.md`](testbed/eval/README.md)).

- `protections/regex.js` - 5 WAF-style rules (mongo operator, server-side JS, tautology, quote break, JS comment)
  tested per key and value, not on the request as one JSON string: the quotes `JSON.stringify` adds match
  `quote-break` on their own and block everything.
- `protections/sanitizefilter.js` - Mongoose's `sanitizeFilter` applied to each filter at the driver level, since the
  testbed has no ODM. It wraps operators in `$eq` and **throws on a top-level `$where`**, so it stops JS injection
  but also rejects all 5 legitimate `/filter` requests (reported as 403). It also wraps the app's own `$regex` on
  `/browse` in `$eq`, which fails silently (200, no results).

**Tests.** `cd testbed && npm test` runs everything offline, no MongoDB needed. `test/baselines.test.js` checks the
whole payload set against the regex rules and `sanitizeFilter` (via a fake collection), the oracles against a 403 and
a 500, and that `benign(F)` is a prefix. `test/eval.test.js` covers the pieces on their own: each of the 5 regex
rules fires on its target and is checked per key and per value (an operator in a key, a `$where` inside a nested
array, a 10-deep payload past the depth cap); benign look-alikes such as `$100 Desk Lamp` and `t-shirt` pass while
the pasted URL is asserted as the one known false positive; express-mongo-sanitize strips `$` and `.` keys from body,
query and params but leaves `$` inside a value alone; the family counts add up to 42 and every request has an oracle
that judges the body, not just the status; and `traffic.js` is run as a real child process against a stub HTTP
server to check its exit codes, that every line is JSON with the documented keys, that `--repeat 3` triples the rows
and that a smaller `--fraction` is a prefix of a larger one.

## Seed data
10 users (`admin`, `alice`, `bob`, ... `ivan`) with plaintext passwords and a `secret` field, and 26 products across
4 categories (electronics, books, clothing, home). Plaintext passwords are deliberate: the login endpoint compares
them inside the query. Run `docker compose run --rm seed` to restore the original data.

## Integration points for teammates
- **Selecting a defense:** the `PROTECTION` env var (`none` | `sanitizer` | `sanitizefilter` | `regex` | `mqm`) loads
  `testbed/app/protections/<name>.js`. A protection module may export:
  - `middleware(req, res, next)`: HTTP-level filter (sanitizer, regex).
  - `wrapDb(db)` returning a db: driver-level wrapper (MQM, sanitizefilter). Called from `app/db.js`.
- **MQM:** create `protections/mqm.js` exporting `wrapDb(db)`. Wrap collection methods (`find`, `findOne`, ...).
  To block, throw an error with `err.mqmBlocked = true`; the routes turn it into a 403. Mode is
  `process.env.MQM_MODE` (`learn` | `enforce`).
- **Baselines:** `sanitizer.js` (express-mongo-sanitize), `regex.js` (signature matching), `sanitizefilter.js`
  (Mongoose `sanitizeFilter`) - see "Payloads, baselines and traffic".
- **Harness:** switch setups by restarting `app` with a different `PROTECTION`; `GET /health` confirms it.
  Blocked requests return 403 (MQM, regex, and sanitizefilter on `$where`). The sanitizer neutralizes input
  silently, so judge an attack by the response content (e.g. login `success:false`), not by status code alone -
  `eval/payloads.js` carries an oracle per request, and `eval/traffic.js` prints the JSONL the harness needs.
- **Resetting between runs:** `docker compose run --rm seed`.

## Troubleshooting
- **`docker: command not found`:** open Docker Desktop once, then open a new terminal. If still missing:
  `export PATH="$PATH:/Applications/Docker.app/Contents/Resources/bin"`.
- **"Cannot connect to the Docker daemon":** Docker Desktop isn't running.
- **Port 3000 or 27017 already in use:** stop whatever uses it, or change the left side of the `ports` mapping in `docker-compose.yml`.
- **Code changes not showing up:** rebuild with `docker compose up --build -d`.
- **Endless "Connection accepted/ended" lines in the Mongo log:** just the healthcheck; use `docker compose logs app seed`.

## Git workflow
Work on a branch (`<name>/<topic>`) and open a PR into `main`.
