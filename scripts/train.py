"""Train the ML detector. Usage: python -m scripts.train [--data data/train.csv]"""
import argparse
import csv

from shield.detectors.ml import DEFAULT_PATH, train


def load(path):
    with open(path) as f:
        rows = list(csv.DictReader(f))
    return [r["text"] for r in rows], [int(r["label"]) for r in rows]


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--data", nargs="+", default=["data/train.csv", "data/dev_hard.csv"])
    args = p.parse_args()
    texts, labels = [], []
    for path in args.data:
        t, l = load(path)
        texts += t
        labels += l
    train(texts, labels)
    print(f"Trained on {len(texts)} examples -> {DEFAULT_PATH}")
