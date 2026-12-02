"""Create report figures from the evaluation CSV files"""
import csv
from pathlib import Path
import matplotlib.pyplot as plt

folder = Path(__file__).resolve().parent / 'results'

def read(name):
    with (folder / name).open(newline='') as f:
        return list(csv.DictReader(f))

def finish(name):
    plt.tight_layout()
    plt.savefig(folder / name, dpi=200)
    plt.close()

rows = read('comparison.csv')
names = [r['defense'] for r in rows]
for key, title, ylabel, filename in [
    ('prevention_pct', 'Attack prevention by defense', 'Prevention rate (%)', 'prevention.png'),
    ('fpr_pct', 'False positives by defense', 'False positive rate (%)', 'false_positives.png'),
    ('median_ms', 'Median benign request latency', 'Latency (ms)', 'latency.png'),
    ('p95_ms', '95th percentile benign request latency', 'Latency (ms)', 'latency_p95.png'),
]:
    plt.figure(figsize=(8, 4.5))
    bars = plt.bar(names, [float(r[key]) for r in rows])
    plt.bar_label(bars, fmt='%.2f', padding=3)
    plt.ylabel(ylabel)
    plt.title(title)
    plt.margins(y=0.15)
    finish(filename)

rows = read('coverage.csv')
x = [int(r['coverage_pct']) for r in rows]
plt.figure(figsize=(8, 4.5))
plt.plot(x, [float(r['fpr_pct']) for r in rows], 'o-', label='Full benign pool')
held = [r for r in rows if r['heldout_fpr_pct'] != '']
plt.plot([int(r['coverage_pct']) for r in held], [float(r['heldout_fpr_pct']) for r in held], 's--', label='Unseen suffix only')
plt.xlabel('Requested training coverage (%)')
plt.ylabel('False positive rate (%)')
plt.title('MQM false positives vs. training coverage')
plt.xticks(x)
plt.ylim(bottom=0)
plt.legend()
plt.grid(alpha=.25)
finish('coverage.png')
print('Figures saved to', folder)
