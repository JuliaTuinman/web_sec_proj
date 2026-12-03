# this is for the independent_payloads.js & extended_eval.js pipeline


import csv
from pathlib import Path
import matplotlib.pyplot as plt

results = Path(__file__).parent / "results"


def read_csv(filename):
    with open(
        results / filename,
        newline="",
        encoding="utf-8-sig"
    ) as file:
        return list(csv.DictReader(file))


# Figure 1: Independent benign false positives.
rows = read_csv("independent.csv")

defenses = [r["defense"] for r in rows]
rates = [float(r["fpr_pct"]) for r in rows]

plt.figure(figsize=(8, 5))
plt.bar(defenses, rates)
plt.ylabel("False positive rate (%)")
plt.title("False Positives on Independent Benign Traffic")
plt.ylim(0, 100)
plt.grid(axis="y", alpha=0.25)
plt.tight_layout()
plt.savefig(
    results / "independent_fpr.png",
    dpi=200
)
plt.close()


# Figure 2: Randomized coverage with variability.
rows = read_csv("randomized_coverage.csv")

coverage = [float(r["coverage_pct"]) for r in rows]
mean_fpr = [float(r["mean_fpr_pct"]) for r in rows]
std_fpr = [float(r["std_fpr_pct"]) for r in rows]

plt.figure(figsize=(8, 5))
plt.errorbar(
    coverage,
    mean_fpr,
    yerr=std_fpr,
    marker="o",
    capsize=4,
    label="Mean ± 1 SD"
)
plt.xlabel("Training coverage (%)")
plt.ylabel("False positive rate (%)")
plt.title("Randomized MQM Training Coverage")
plt.xticks(coverage)
plt.ylim(0, 100)
plt.grid(alpha=0.25)
plt.legend()
plt.tight_layout()
plt.savefig(
    results / "randomized_coverage.png",
    dpi=200
)
plt.close()


# Figure 3: Learned structures versus false positives.
rows = read_csv("randomized_trials.csv")

shapes = [float(r["learned_shapes"]) for r in rows]
rates = [float(r["fpr_pct"]) for r in rows]

plt.figure(figsize=(8, 5))
plt.scatter(shapes, rates, alpha=0.6)
plt.xlabel("Number of learned query structures")
plt.ylabel("False positive rate (%)")
plt.title("Learned Structures vs. False Positives")
plt.grid(alpha=0.25)
plt.tight_layout()
plt.savefig(
    results / "shapes_vs_fpr.png",
    dpi=200
)
plt.close()


# Figure 4: Attack-family breakdown.
rows = read_csv("attack_families.csv")

defenses = [
    "none",
    "sanitizer",
    "sanitizefilter",
    "regex",
    "mqm"
]

# every family in the file, in the order harness.js wrote them
families = list(dict.fromkeys(r["family"] for r in rows))

lookup = {
    (r["defense"], r["family"]):
        float(r["prevention_pct"])
    for r in rows
}

x = list(range(len(defenses)))
width = 0.8 / len(families)

plt.figure(figsize=(9, 5))

for i, family in enumerate(families):
    positions = [
        v + (i - (len(families) - 1) / 2) * width for v in x
    ]

    values = [
        lookup[(d, family)] for d in defenses
    ]

    plt.bar(
        positions,
        values,
        width,
        label=family
    )

plt.xticks(x, defenses)
plt.ylabel("Attack prevention rate (%)")
plt.title("Attack Prevention by Family")
plt.ylim(0, 110)
plt.legend()
plt.grid(axis="y", alpha=0.25)
plt.tight_layout()
plt.savefig(
    results / "attack_families.png",
    dpi=200
)
plt.close()

print("Generated four additional figures.")
