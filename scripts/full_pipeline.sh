#!/usr/bin/env bash
# One command: download public data, train on everything, benchmark on every held-out set.
set -euo pipefail
pip install -q -r requirements.txt datasets
python -m scripts.load_hf_dataset
python -m scripts.train --data data/train.csv data/dev_hard.csv data/hf_train.csv
for f in data/holdout_test.csv data/hf_test.csv data/test.csv; do
  echo; echo "=================== $f"
  python -m scripts.benchmark --data "$f"
done
