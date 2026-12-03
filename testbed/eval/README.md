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
| `testbed/eval/results/` | Contains experimental results, summary tables, raw request measurements, and generated figures. |

The evaluation scripts reuse the existing `payloads.js` and `traffic.js` files. No changes to the detector or baseline implementations are required.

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

### Evaluation results

> **Out of date:** the numbers below are from the four-endpoint testbed (35 attacks, 25 + 100 benign requests). `/browse` and its payloads have since been added, so rerun every experiment (after `docker compose up --build -d`) and replace this section and the files in `results/`.

MQM prevented all 35 attacks in the original workload and correctly served all 100 additional benign requests after learning six legitimate query structures.

| Defense | Attack prevention | Original benign FPR | Independent benign FPR |
|---|---:|---:|---:|
| None | 0% | 0% | 0% |
| Sanitizer | 74.29% | 0% | 0% |
| sanitizeFilter | 100% | 20% | 40% |
| Regex | 94.29% | 4% | 0% |
| MQM | 100% | 0% | 0% |

MQM's measured median end-to-end latency was 1.765 ms, compared to 1.736 ms without protection (approximately 1.67% observed overhead). Latency measurements are specific to the evaluation environment and may vary between runs.

In the randomized coverage experiment, MQM's mean false positive rate decreased from 45% with 10% training coverage to 1.6% with 30% coverage. All five trials achieved zero false positives at 90% and 100% coverage. All 17 trials that learned the complete set of six query structures achieved zero false positives, suggesting that structural coverage is more important than training volume alone.

These results demonstrate MQM's effectiveness on the current testbed, rather than comprehensive protection against all NoSQL injections. The malicious workload remains small, the application contains only four endpoints, and the independent benign requests primarily exercise the same underlying query structures. Repeated requests are not treated as additional unique security test cases.

The full experimental data and figures are available in `testbed/eval/results/`.