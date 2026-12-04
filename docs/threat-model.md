# Threat model, adaptive attackers and evaluation plan

This document answers the feedback on our proposal. Each section names the comment, says what
the project already did, what this branch added, and what the measurements show. Numbers come
from the experiments in `testbed/eval/` (see [`testbed/eval/README.md`](../testbed/eval/README.md)).

| Feedback | Where it is addressed |
|---|---|
| Professor: plans to evaluate false positives and false negatives | [1. FP/FN evaluation plan](#1-fpfn-evaluation-plan) |
| Professor: existing attacks can bypass the defense; discuss adaptive attackers | [2. Adaptive attackers](#2-adaptive-attackers) |
| TA (1): change a query's behavior without changing its structure | [2.1 Shape-preserving attacks](#21-shape-preserving-attacks-ta-1) |
| TA (2): learn-phase poisoning | [2.2 Learn-phase poisoning](#22-learn-phase-poisoning-ta-2) |
| TA (2) and (3): shape drift, legitimate shapes missing from training | [3. Unseen legitimate shapes and drift](#3-unseen-legitimate-shapes-and-shape-drift-ta-2-and-3) |
| TA (3): novelty relative to Bandhakavi et al. | [4. Novelty](#4-novelty) |

## What MQM assumes

- **Attacker:** controls every part of an HTTP request (query string, JSON or form body, headers)
  and knows how MQM works, including which shapes it learned. They cannot change the application
  code, MQM's configuration or its model file.
- **Goal:** make a query read or change data the application did not intend, by changing what the
  query does.
- **Defender:** trains MQM on traffic they trust (a test suite, staging, or a reviewed sample of
  production) and reviews the model before enforcing it.
- **Out of scope:** attacks that are not query injection (broken access control, brute force),
  denial of service, and compromise of the server itself.

## 1. FP/FN evaluation plan

Each request carries its own oracle in `eval/payloads.js`: `succeeded(status, body)` for an attack,
`ok(status, body)` for a benign request. The outcome is judged from the response content, not the
status code, because the sanitizer baselines rewrite queries silently (200, no 403).

| | Defense stops it | Defense lets it through |
|---|---|---|
| **Attack** (positive) | true positive (attack prevented) | **false negative** (attack succeeded) |
| **Benign request** (negative) | **false positive** (request rejected or answered wrongly) | true negative (request served correctly) |

`harness.js comparison` now reports TP, FN, FP and TN for every defense, plus the false negative
rate, precision, recall, F1 and F2. Each distinct request counts once, so the 20 repetitions used
for latency do not weight the matrix. F2 weighs missed attacks twice as much as false alarms and is
the score Islam et al. report. Results on the current workload (42 attacks, 33 benign requests):

| Defense | TP | FN | FP | TN | FNR | Precision | Recall | F2 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| none | 0 | 42 | 0 | 33 | 100% | - | 0 | 0 |
| express-mongo-sanitize | 30 | 12 | 0 | 33 | 28.6% | 1.000 | 0.714 | 0.758 |
| Mongoose sanitizeFilter | 42 | 0 | 11 | 22 | 0% | 0.792 | 1.000 | 0.950 |
| regex filter | 37 | 5 | 1 | 32 | 11.9% | 0.974 | 0.881 | 0.898 |
| MQM (default) | 39 | 3 | 0 | 33 | 7.1% | 1.000 | 0.929 | 0.942 |
| MQM + regex classes | 42 | 0 | 0 | 33 | 0% | 1.000 | 1.000 | 1.000 |

F2 rates sanitizeFilter above default MQM because it favors recall, even though sanitizeFilter
breaks a third of the legitimate requests. That is why we report the false positive and false
negative rates separately rather than a single score.

False positives are measured three ways:
1. **On the training workload:** whether learning worked at all.
2. **On 120 independent benign requests** that MQM never trained on (`extended_eval.js independent`):
   whether it generalizes to new values.
3. **Against training coverage** (`harness.js coverage`, `extended_eval.js randomized`,
   `robustness_eval.js coverage`): how false positives depend on how much legitimate traffic MQM saw.

False negatives are measured on the fixed attack set, and also under an adaptive attacker who
poisons the learn phase (`robustness_eval.js poisoning`, section 2.2).

## 2. Adaptive attackers

An attacker who knows MQM will look for a query that does what they want and still has a shape MQM
learned. These are the ways to do that, and what stops each one.

| Strategy | Example on the testbed | Default MQM | With this branch's options |
|---|---|---|---|
| Change the structure (operators, objects, arrays, JavaScript) | `password[$ne]=x`, `category=x' \|\| true \|\| 'a` | blocked (39/39) | blocked |
| Keep the structure, change the value's meaning | `name=.*` in `/browse`'s `$regex` | **missed (0/3)** | blocked with `MQM_REGEX_CLASSES=on` (3/3) |
| Get the attack learned (poisoning) | send attacks while MQM is learning | **0/42 prevented** once each attack is learned | `MQM_MIN_COUNT` and `review.js` (section 2.2) |
| Reuse another legitimate shape | a shape that is legitimate at another query site | prevented by call-site keying (default) | - |
| Use another input channel | operator in a header, cookie or JSON body instead of the URL | checked: MQM sees the final query, not the request | - |
| Second-order injection | stored data later concatenated into `$where` | checked: the JavaScript structure changes at query time | - |
| Target what MQM does not inspect | inserted documents, `.sort(userInput)` | **not covered** | not covered |

### 2.1 Shape-preserving attacks (TA 1)

`/browse` builds `{category, name: {$regex: name, $options: 'i'}}` and never escapes `name`.
Sending `name=.*`, `^[a-z]` or `zzz|e` changes what the query matches without changing its shape,
so default MQM lets all three `regex-pattern` attacks through, as the proposal expected. Every
defense we compare misses them except sanitizeFilter, and it only "stops" them by breaking `/browse`
for everyone.

**Added:** `MQM_REGEX_CLASSES=on` refines the shape of a string under `$regex` into `regex:literal`
(plain text: `book`, `t-shirt`, `a\.b`) or `regex:pattern` (uses regex syntax: `.`, `^`, `|`, `*`,
`(...)`, `\d`, ...). The app's own searches send text, so MQM learns `regex:literal`. An attacker who
wants to change what the `$regex` matches has to send syntax, which changes the shape. This also
blocks regex-based denial of service (`(a+)+$`), since that needs syntax too.

**Result** (`robustness_eval.js variants`): with regex classes, MQM prevents 42/42 attacks with 0
false positives on both the 33 training requests and the 120 independent ones.

**Limit:** an application whose users legitimately type regex syntax (an "advanced search") teaches
MQM `regex:pattern`, and then malicious patterns pass again. The same is true of any value whose
meaning MQM does not model: `maxPrice=1e9` returns everything in a category, and that is the app's
intended behavior, not an injection. Beyond shape, only the application can decide what a value is
allowed to mean.

### 2.2 Learn-phase poisoning (TA 2)

MQM learns whatever it sees in learn mode. If attack requests reach it during learning, their
shapes become "normal".

**Added:**
- **`MQM_MIN_COUNT=N`:** a learned shape is only accepted once it was seen at least N times while
  learning. Rarer shapes are treated as unlearned (reason `RARE_SHAPE`).
- **`review.js model`:** lists every learned shape with its count. It marks shapes below the
  threshold and shapes that look like injections compared with another shape at the same query site
  (an operator, object or array where the other has a plain value, or different JavaScript).

**Experiment** (`robustness_eval.js poisoning`): MQM learns from 5 passes over the benign traffic,
with every attack mixed in k times. It then enforces with different thresholds.

| Attacks in the learn phase | Min count | Poisoned shapes learned | Attacks prevented | Benign rejected | Poisoned shapes flagged by review |
|---|---:|---:|---:|---:|---:|
| none | 1, 2, 4 | 0 | 39/42 | 0/33 | - |
| each attack once | 1 | 37 | **0/42** | 0/33 | 37/37 |
| each attack once | 2 | 37 | 35/42 | 0/33 | 37/37 |
| each attack once | 4 | 37 | 39/42 | 0/33 | 37/37 |
| each attack 3 times | 2 | 37 | 0/42 | 0/33 | 37/37 |
| each attack 3 times | 4 | 37 | 35/42 | 0/33 | 37/37 |

- **Poisoning works:** one copy of each attack during learning switches MQM off for those attacks.
- **The threshold raises the attacker's cost but does not remove the risk.** An attacker who can
  send N requests while MQM learns defeats `MQM_MIN_COUNT=N`. Some attacks also share a shape, which
  is why 35 rather than 39 are prevented when the threshold equals the number of copies. A higher
  threshold also blocks legitimate shapes that are rare in training.
- **Review is the stronger control.** The review flagged all 37 poisoned shapes at every threshold,
  and only one legitimate shape: the normal `$where` query, because poisoned JavaScript variants now
  share its query site.

**Recommended practice:**
- learn from traffic the attacker cannot reach (a test suite, staging, or replayed and reviewed
  logs), not from live production;
- set `MQM_MIN_COUNT` above 1 when learning from busier sources;
- run `review.js model` and investigate every flagged shape before switching to enforce mode.

## 3. Unseen legitimate shapes and shape drift (TA 2 and 3)

MQM's shapes are exact, so a legitimate query whose shape training never saw is blocked. Examples
are a request that leaves out an optional parameter (that is what our coverage experiments measure),
or a new version of the app that builds a query differently (shape drift). The project already had
**alert-only mode** (`MQM_MODE=monitor`: check and log, never block). This branch adds two more
mechanisms.

**Graded policy (`MQM_POLICY=graded`)** blocks only deviations an injection needs:
- a new operator;
- an object or array where a plain value was expected;
- changed JavaScript;
- regex syntax where text was expected;
- a query site never seen in training;
- a shape seen fewer times than the minimum count.

It allows "soft" deviations but logs them as alerts:
- a field left out;
- a field added with a plain value;
- one plain type for another, for example a missing parameter arriving as `undefined` instead of a
  string.

The exact list is `isSoft()` in `testbed/app/protections/mqm/diff.js`.

**Review and promote (`review.js pending` / `review.js promote`)** turns alerts into learned shapes
once a person has approved them. It groups the blocked and flagged queries in MQM's log by query site
and shape, with counts and reasons. `promote --yes` adds them to the model, marked `"source": "promoted"`.
By default it only takes soft deviations, since the same log also holds every blocked attack. A hard
one needs `--include-hard`, together with `--site` once a person has checked it.

**Deploying a new version of the app (shape drift):**
1. Deploy in `monitor` mode (or `enforce` with `MQM_POLICY=graded`), so new shapes alert instead of
   breaking the app. Call-site keys include line numbers, so an edited file means new query sites.
   Relearn from the test suite, or use `MQM_SITE_KEY=collection` for keys that survive edits, at the
   cost of a coarser model.
2. Run `review.js pending` and check what is new.
3. Run `review.js promote --yes` for the legitimate shapes, then switch back to `enforce` mode.

**Experiment** (`robustness_eval.js coverage 3`): MQM learns a random 10% to 100% of the benign
traffic (the same seeds as `extended_eval.js randomized`), then serves the 120 independent requests
under the strict and graded policies. It also serves the 42 attacks under the graded policy.

<!-- COVERAGE_RESULTS -->

**Risk of the graded policy:** a soft deviation can still change what a query does. The clearest case
is a missing parameter: the driver sends `undefined` as `null`, and `{field: null}` also matches
documents that do not have the field. With `/login`, a user document without a `password` field would
match `{username: 'x', password: null}`. That is why soft deviations are logged and reviewed, not
silently accepted, and why the default policy stays `strict`.

## 4. Novelty

The TA is right that the central idea, learning the intended structure of each query and rejecting
queries that deviate from it, comes from the SQL work we cite. Bandhakavi et al.'s CANDID derives the
intended structure at runtime by evaluating the program on benign candidate inputs. Learning-based
detectors such as Valeur et al. (DIMVA 2005) learn models of normal SQL queries from training traffic.
What is specific to MongoDB and Node.js, and what this project adds:

- **Structure lives in objects, not query text.** NoSQL operator injection changes a query object's
  keys, which Express's extended query parser and JSON bodies let the client create. MQM's shapes
  (fields, operators and value types, with values dropped) capture that. A SQL parse-tree comparison
  has nothing to compare against here.
- **JavaScript inside the query.** `$where` holds code, which MQM reduces to a token structure. This
  catches JavaScript injection, including the ternary evasions that signature matching misses.
- **No source analysis or program changes.** MQM wraps the Node.js driver and keys each query site by
  its call site at runtime, so it needs neither the application's source nor a modified interpreter.
- **Values of operators the app uses.** Regex classes extend the shape into the arguments of
  `$regex`, which closes the shape-preserving attack the proposal listed as a limitation.
- **Handling the weaknesses of learning-based detection:** a poisoning threshold and model review, a
  graded policy and alert-only mode for unseen shapes, and a review-then-promote workflow for drift.
  The experiments above measure each of these.
- **The comparison itself.** Five defenses, judged by response content, on the same traffic, including
  the false positives that sanitizers cause on queries that legitimately use operators.

## Remaining limitations

- The attack set is small (42 attacks on five endpoints) and the independent benign requests mostly
  exercise the same query structures as training.
- MQM does not inspect inserted documents or cursor modifiers such as `.sort()`.
- Shape-preserving attacks on values other than `$regex` text are outside what a shape can express.
- Poisoning resistance depends on how training traffic is collected and reviewed. The threshold alone
  only raises the attacker's cost.
- Call-site keys change when the code changes. Drift needs a relearn or the review workflow.
