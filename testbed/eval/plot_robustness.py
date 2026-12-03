"""Figures for robustness_eval.js (MQM options, poisoning, strict vs graded policy).

Skips any experiment whose CSV is missing, so it can run after a single job.
"""
import csv
from pathlib import Path

import matplotlib.pyplot as plt

results = Path(__file__).resolve().parent / "results"


def read_csv(name):
    path = results / name
    if not path.exists():
        print("skipping", name, "(not found)")
        return None
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def finish(name):
    plt.tight_layout()
    plt.savefig(results / name, dpi=200)
    plt.close()
    print("saved", name)


# Figure 1: MQM configurations - attacks prevented and false positives.
rows = read_csv("robustness_variants.csv")
if rows:
    names = [r["config"] for r in rows]
    x = list(range(len(names)))
    width = 0.4
    prevented = [100 * int(r["prevented"]) / int(r["attacks"]) for r in rows]
    fpr = [float(r["independent_fpr_pct"]) for r in rows]
    plt.figure(figsize=(9, 4.8))
    bars = plt.bar([v - width / 2 for v in x], prevented, width, label="Attacks prevented (%)")
    plt.bar_label(bars, fmt="%.0f", padding=2)
    bars = plt.bar([v + width / 2 for v in x], fpr, width, label="Independent benign FPR (%)")
    plt.bar_label(bars, fmt="%.0f", padding=2)
    plt.xticks(x, names, rotation=15)
    plt.ylim(0, 130)
    plt.ylabel("%")
    plt.title("MQM configurations (monitor mode alerts but never blocks)")
    plt.legend(loc="upper center", ncol=2)
    plt.grid(axis="y", alpha=0.25)
    finish("robustness_variants.png")

# Figure 2: poisoning - attacks prevented by minimum count, per number of poisoned copies.
rows = read_csv("robustness_poisoning.csv")
if rows:
    plt.figure(figsize=(8, 4.5))
    for k in sorted({int(r["attack_repeats_in_learning"]) for r in rows}):
        sub = [r for r in rows if int(r["attack_repeats_in_learning"]) == k]
        plt.plot([int(r["min_count"]) for r in sub],
                 [int(r["prevented"]) for r in sub],
                 "o-", label=f"each attack {k}x in learn phase")
    plt.xlabel("MQM_MIN_COUNT")
    plt.ylabel("Attacks prevented (of %s)" % rows[0]["attacks"])
    plt.title("Learn-phase poisoning vs minimum count")
    plt.xticks(sorted({int(r["min_count"]) for r in rows}))
    plt.ylim(bottom=0)
    plt.legend()
    plt.grid(alpha=0.25)
    finish("robustness_poisoning.png")

# Figure 3: unseen shapes - blocked false positives and alerts, strict vs graded.
rows = read_csv("robustness_coverage.csv")
if rows:
    x = [int(r["coverage_pct"]) for r in rows]
    plt.figure(figsize=(8, 4.5))
    plt.plot(x, [float(r["strict_mean_fpr_pct"]) for r in rows], "o-", label="strict: blocked (FPR)")
    plt.plot(x, [float(r["graded_mean_fpr_pct"]) for r in rows], "s-", label="graded: blocked (FPR)")
    plt.plot(x, [float(r["graded_mean_alert_pct"]) for r in rows], "s--", label="graded: alerted, allowed")
    plt.xlabel("Training coverage (%)")
    plt.ylabel("% of independent benign requests")
    plt.title("Legitimate shapes missing from training: strict vs graded policy")
    plt.xticks(x)
    plt.ylim(bottom=0)
    plt.legend()
    plt.grid(alpha=0.25)
    finish("robustness_coverage.png")
