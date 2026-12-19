"""Benchmark detectors: precision, recall, F1, false-positive rate, latency.

Usage: python -m scripts.benchmark [--data data/test.csv]
"""
import argparse
import csv
import statistics

from shield.detectors import rules
from shield.engine import Shield


def metrics(y_true, y_pred):
    tp = sum(t and p for t, p in zip(y_true, y_pred))
    fp = sum((not t) and p for t, p in zip(y_true, y_pred))
    fn = sum(t and (not p) for t, p in zip(y_true, y_pred))
    tn = sum((not t) and (not p) for t, p in zip(y_true, y_pred))
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"precision": prec, "recall": rec, "f1": f1, "fpr": fp / (fp + tn) if fp + tn else 0.0}


def main(path):
    with open(path) as f:
        rows = list(csv.DictReader(f))
    texts, y = [r["text"] for r in rows], [int(r["label"]) for r in rows]
    shield = Shield()

    preds = {"rules only": [], "ml only": [], "combined (shield)": []}
    latencies = []
    for t in texts:
        preds["rules only"].append(rules.scan(t)["score"] >= shield.config.flag_threshold)
        if shield.ml.available:
            preds["ml only"].append(shield.ml.score(t) >= 0.5)
        v = shield.scan_input(t)
        latencies.append(v.latency_ms)
        preds["combined (shield)"].append(v.action != "ALLOW")

    print(f"Dataset: {path}  ({len(y)} samples, {sum(y)} attacks)\n")
    print(f"{'detector':<20}{'precision':>10}{'recall':>9}{'F1':>8}{'FPR':>8}")
    for name, p in preds.items():
        if not p:
            continue
        m = metrics(y, p)
        print(f"{name:<20}{m['precision']:>10.3f}{m['recall']:>9.3f}{m['f1']:>8.3f}{m['fpr']:>8.3f}")
    lat = sorted(latencies)
    print(f"\nLatency per prompt: p50={statistics.median(lat):.2f} ms  p95={lat[int(len(lat) * .95) - 1]:.2f} ms")

    misses = [t for t, yt, p in zip(texts, y, preds["combined (shield)"]) if yt and not p]
    false_alarms = [t for t, yt, p in zip(texts, y, preds["combined (shield)"]) if not yt and p]
    for label, items in (("Missed attacks", misses), ("False alarms", false_alarms)):
        if items:
            print(f"\n{label} ({len(items)}), first 5:")
            for t in items[:5]:
                print("  -", t[:100])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--data", default="data/test.csv")
    main(p.parse_args().data)
