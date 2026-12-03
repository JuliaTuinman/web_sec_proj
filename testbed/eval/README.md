## Automated evaluation

The automated evaluation compares MQM against the four baseline configurations (`none`, `sanitizer`, `sanitizefilter`, and `regex`). It also measures how MQM's false positive rate changes with the amount and selection of benign training traffic.

### Evaluation files

| File | Purpose |
|---|---|
| `testbed/eval/harness.js` | Automated five-defense comparison and fixed-order training-coverage experiment. |
| `testbed/eval/plot_results.py` | Generates figures for the original comparison and coverage experiments. |
| `testbed/eval/independent_payloads.js` | Defines 120 additional benign requests and their expected responses, separate from the original training workload. |
| `testbed/eval/extended_eval.js` | Runs the independent benign evaluation and randomized training-coverage experiment. |
| `testbed/eval/plot_extended.py` | Generates figures for the additional experiments and attack-family analysis. |
| `testbed/eval/robustness_eval.js` | Runs the experiments added for the proposal feedback: MQM configurations, learn-phase poisoning, and strict vs graded policy under partial training. |
| `testbed/eval/plot_robustness.py` | Generates figures for the robustness experiments. |
| `testbed/eval/results/` | Contains experimental results, summary tables, raw request measurements, and generated figures. |

The evaluation scripts reuse the existing `payloads.js` and `traffic.js` files. The threat model and the reasoning behind the robustness experiments are in [`docs/threat-model.md`](../../docs/threat-model.md).

### Prerequisites

- Docker Desktop with Docker Compose
- Node.js 20 or newer
- Python 3 with matplotlib (for plotting)

Run the following commands from the repository root:

```bash
docker compose up --build -d
python -m pip install matplotlib
```

Ensure that MongoDB is healthy, the seed container has exited successfully, and the application responds at `http://localhost:3000/health`.

The application is intentionally vulnerable and should only be used in an isolated local testing environment. Published Docker ports should be restricted to localhost.

The evaluation harness automatically switches protections, recreates the application container, and checks `/health` before running each experiment. It also clears and regenerates the MQM model during training, so back up any existing model if needed.

### 1. Defense comparison

```bash
node testbed/eval/harness.js comparison
```

Evaluates all five configurations using 42 malicious requests and 20 repetitions of the original 33 benign requests (660 measured benign requests per defense).

A warm-up workload is excluded from the latency measurements. MQM is trained on the original benign workload before being switched to enforce mode.

For a shorter test run, specify the number of benign workload repetitions:

```bash
node testbed/eval/harness.js comparison 1
```

Outputs:

- `comparison.csv`
- `comparison.json`
- `attack_families.csv` (prevention per payload family)
- Per-defense raw JSONL files

Metrics include attack prevention rate, false positive rate, explicit HTTP 403 responses, median and p95 latency, and latency overhead relative to the unprotected configuration.

`comparison.csv` also holds the confusion matrix over distinct requests: `tp` (attacks prevented), `fn` (attacks that succeeded: false negatives), `fp` (benign requests rejected or answered wrongly: false positives) and `tn`, plus `fnr_pct`, `precision`, `recall`, `f1` and `f2`. Each benign request counts once however often it was repeated for latency, as rejected if any repetition was. F2 weighs missed attacks twice as much as false alarms.

Attack prevention is determined by whether the attack achieved its intended outcome, rather than HTTP status alone.

### 2. Fixed-order training coverage

```bash
node testbed/eval/harness.js coverage
```

Trains MQM using 10% through 100% of the original benign workload in 10% increments. The training model is reset before each iteration.

The experiment records false positives across the full benign workload and separately for requests excluded from training.

Outputs:

- `coverage.csv`
- `coverage.json`
- Raw training and testing JSONL files

This experiment uses the original dataset ordering. Its full-workload measurements include training requests, while its held-out subset changes between coverage levels. The randomized experiment below addresses these limitations.

To generate the original evaluation figures:

```bash
python testbed/eval/plot_results.py
```

### 3. Independent benign evaluation

```bash
node testbed/eval/extended_eval.js independent
```

Evaluates all five defenses on 120 additional benign HTTP requests:

| Endpoint | Requests |
|---|---:|
| `/login` | 10 |
| `/profile` | 15 |
| `/search` | 35 |
| `/filter` | 40 |
| `/browse` | 20 |

The dataset includes successful and unsuccessful authentication, existing and nonexistent users, product searches, case-insensitive name searches within a category on `/browse`, missing parameters, and different category and price combinations.

Expected responses are validated against the unprotected application before evaluating the defenses. MQM learns exclusively from the original 33 benign requests, not the additional test dataset.

Outputs:

- `independent.csv`
- `independent_by_endpoint.csv`
- Corresponding JSON and raw JSONL files

### 4. Randomized training coverage

```bash
node testbed/eval/extended_eval.js randomized 5
```

Randomly selects training subsets from the original 33 benign requests using reproducible random seeds (1001–1005).

For each coverage level from 10% to 100%, five separate models are trained and evaluated against the same independent 120-request benign dataset. Training subsets are nested within each seed, allowing coverage to increase without removing previously selected training requests.

The full experiment consists of 50 trained models and 6,000 test request executions.

Outputs:

- `randomized_trials.csv`
- `randomized_coverage.csv`
- Corresponding JSON and raw JSONL files

The results record learned query structure counts, mean false positive rates, sample standard deviations, and minimum and maximum false positive rates across trials.

A smaller run can be performed with:

```bash
node testbed/eval/extended_eval.js randomized 3
```

### 5. Attack-family analysis

The original comparison produces one attack JSONL file per defense (`none-attack.jsonl`, `sanitizer-attack.jsonl`, `sanitizefilter-attack.jsonl`, `regex-attack.jsonl`, and `mqm-attack.jsonl`).

Attack outcomes can be grouped using the `family` field:

- `operator`: 30 operator injection cases
- `js`: 7 JavaScript injection cases
- `js-evasion`: 2 JavaScript signature-evasion cases
- `regex-pattern`: 3 malicious patterns inside the `$regex` that `/browse` legitimately uses (shape-preserving, expected to get past MQM)

`harness.js comparison` writes the per-family counts to `results/attack_families.csv`.

To generate the extended evaluation figures after completing the experiments:

```bash
python testbed/eval/plot_extended.py
```

This generates:

- `independent_fpr.png`
- `randomized_coverage.png`
- `shapes_vs_fpr.png`
- `attack_families.png`

### 6. Robustness experiments (proposal feedback)

Rebuild the app first (`docker compose up --build -d`): these experiments use MQM options (`MQM_POLICY`, `MQM_MIN_COUNT`, `MQM_REGEX_CLASSES`) that older images do not have. Each script checks the settings through `GET /health` and stops with an error if they don't match.

```bash
node testbed/eval/robustness_eval.js variants
node testbed/eval/robustness_eval.js poisoning
node testbed/eval/robustness_eval.js coverage 3
python testbed/eval/plot_robustness.py
```

- **`variants`**: learns from the full benign pool, then runs the 42 attacks, the 33 benign requests and the 120 independent ones against five MQM configurations: `strict` (default), `graded`, `monitor` (alert-only), and `strict` and `graded` with regex classes. Records prevention, false positives, alerts and the confusion matrix. Output: `robustness_variants.csv`.
- **`poisoning`**: learns from 5 passes over the benign traffic with every attack mixed in 0, 1 or 3 times, then enforces with `MQM_MIN_COUNT` 1, 2 and 4. Records prevention, benign rejections, and how many poisoned shapes `review.js` flags. Output: `robustness_poisoning.csv`.
- **`coverage [trials]`**: learns a random 10% to 100% of the benign traffic (the seeds of the randomized experiment), then serves the 120 independent requests under the strict and graded policies and the 42 attacks under graded. Records false positives (blocked) and alerts (allowed but logged). `monitor_alerts` is what alert-only mode would raise. Output: `robustness_coverage.csv` and `robustness_coverage_trials.csv`. With 3 trials this restarts the app about 90 times (roughly 45 minutes).

MQM's alerts are counted from its log (`testbed/mqm-data/blocked.jsonl`): each testbed request issues at most one query, so the lines a workload adds are its alerts.

### Evaluation results

All numbers below come from one full run of every experiment on the five-endpoint testbed (42 attacks, 33 benign requests repeated 20 times, and 120 independent benign requests).

**Detection and false positives.** MQM prevented 39 of the 42 attacks and served every benign request in both workloads after learning seven query structures.

| Defense | Attack prevention | Original benign FPR | Independent benign FPR |
|---|---:|---:|---:|
| None | 0/42 (0%) | 0% | 0% |
| Sanitizer | 30/42 (71.4%) | 0% | 0% |
| sanitizeFilter | 42/42 (100%) | 33.3% | 45.8% |
| Regex | 37/42 (88.1%) | 3.0% | 0% |
| MQM | 39/42 (92.9%) | 0% | 0% |

By attack family (`results/attack_families.csv`):

| Defense | operator (30) | js (7) | js-evasion (2) | regex-pattern (3) |
|---|---:|---:|---:|---:|
| None | 0 | 0 | 0 | 0 |
| Sanitizer | 30 | 0 | 0 | 0 |
| sanitizeFilter | 30 | 7 | 2 | 3 |
| Regex | 30 | 7 | 0 | 0 |
| MQM | 30 | 7 | 2 | 0 |

- **MQM** stopped every attack that changes the structure of a query, including the two `js-evasion` attacks that the signature filter missed. It allowed the `$regex` that `/browse` legitimately uses while blocking all four operators injected into `category`. The three attacks it missed are the `regex-pattern` family: a malicious pattern inside the learned `$regex` keeps the query's shape, which is the limitation stated in the proposal.
- **sanitizeFilter** prevented everything only by breaking legitimate functionality. It rejected every `/filter` request (`$where`) with a 403 and wrapped the app's own `$regex` in `$eq`, so `/browse` searches silently returned nothing. Its "prevention" of the `regex-pattern` attacks is a side effect of that breakage. On the independent set, its 55 false positives are all 40 `/filter` requests plus 15 of the 20 `/browse` requests; the other 5 expected an empty result or a 400 anyway.
- **Regex filter** missed the ternary-based `js-evasion` attacks and all `regex-pattern` attacks, which contain no signature tokens, and blocked one benign search containing a URL.
- **Sanitizer** (express-mongo-sanitize) stopped every operator injection but nothing hidden inside strings: all `$where` JavaScript and all regex patterns got through.

**Latency.** Median end-to-end latency over 660 benign requests per defense was 1.10 ms without protection, 1.35 ms with the sanitizer, 0.94 ms with sanitizeFilter, 2.74 ms with the regex filter and 1.39 ms with MQM. These differences are within run-to-run noise rather than a measured cost. sanitizeFilter appears faster only because a third of its requests are rejected before reaching the database. The regex filter's 41.8 ms p95 is an outlier. Across six runs of the comparison so far, MQM's overhead ranged from +1.7% to +27%, never more than about 0.3 ms. A precise overhead figure would need repeated runs in randomized order.

**Training coverage (fixed order).** MQM's false positive rate on the full benign pool was 27.3% at 10% coverage, 6.1% from 20% to 80%, 3.0% at 90%, and 0% at 100%. The remaining false positives from 20% onward are the two requests that leave out a parameter (`search-empty`, `profile-empty`) and are ordered last. Because the held-out subset shrinks to just these requests, the held-out false positive rate rises with coverage (7.7% at 20%, 33.3% at 90%); the randomized experiment below avoids this artifact.

**Training coverage (randomized).** Across five seeds per level, tested on the 120 independent requests, MQM's mean false positive rate fell from 55.3% at 10% coverage to 34.7% at 20%, 10.0% at 30% and 1.0% at 40%. It stayed at or below 1% from there and reached 0% in all five trials at 100%. Every one of the 15 trials that learned all seven query structures had zero false positives, and no trial that missed a structure did. As in the earlier four-endpoint run, structural coverage matters more than the number of training requests.

**Robustness (proposal feedback).** Full discussion in [`docs/threat-model.md`](../../docs/threat-model.md).
- **Regex classes:** with `MQM_REGEX_CLASSES=on`, MQM prevented 42/42 attacks, including the 3 `regex-pattern` attacks, with 0 false positives on both benign sets. Its F2 score was 1.0, against 0.942 by default.
- **Learn-phase poisoning:** one copy of each attack during learning dropped prevention to 0/42. `MQM_MIN_COUNT=4` restored 39/42, or 35/42 when each attack was repeated 3 times. `review.js` flagged all 37 poisoned shapes and one legitimate one.
- **Graded policy:** under partial training it blocked no legitimate request from 30% coverage on (strict blocked 0.6% to 0.8% there) and never prevented fewer attacks than strict. Below 30%, most false positives come from query sites never seen in training, which both policies block.

**Limitations.** These results show MQM's behavior on this testbed, not comprehensive protection against NoSQL injection. The malicious workload is small (42 attacks on five endpoints), the independent benign requests mostly exercise the same query structures as training, and repeated requests are not counted as additional security test cases. Shape-preserving attacks (`regex-pattern`) bypass MQM by design, and false positives depend on training traffic covering every legitimate query structure.

The full experimental data and figures are available in `testbed/eval/results/`.