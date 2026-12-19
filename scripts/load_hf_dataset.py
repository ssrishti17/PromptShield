"""Download a public prompt-injection dataset for realistic training/benchmarking.

Usage:
    pip install datasets
    python -m scripts.load_hf_dataset            # deepset/prompt-injections
Then:
    python -m scripts.train --data data/train.csv data/hf_train.csv
    python -m scripts.benchmark --data data/hf_test.csv
"""
import csv

from datasets import load_dataset

if __name__ == "__main__":
    ds = load_dataset("deepset/prompt-injections")
    for split, name in (("train", "hf_train.csv"), ("test", "hf_test.csv")):
        with open(f"data/{name}", "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["text", "label"])
            for row in ds[split]:
                w.writerow([row["text"], int(row["label"])])
        print(f"data/{name}: {len(ds[split])} rows")
