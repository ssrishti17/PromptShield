"""ML detector: TF-IDF (word + char n-grams) + logistic regression.

Lightweight and CPU-fast (<1 ms/prompt). Swap in a transformer later via the same
`predict_proba` interface if you need higher recall on paraphrased attacks.
"""
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from shield.normalize import normalize

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "models" / "classifier.joblib"


def build_pipeline() -> Pipeline:
    features = FeatureUnion([
        ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
    ])
    return Pipeline([("features", features),
                     ("clf", LogisticRegression(max_iter=2000, C=4.0, class_weight="balanced"))])


class MLDetector:
    def __init__(self, path: Path = DEFAULT_PATH):
        self.model = joblib.load(path) if Path(path).exists() else None

    @property
    def available(self) -> bool:
        return self.model is not None

    def score(self, text: str) -> float:
        if not self.model:
            return 0.0
        return float(self.model.predict_proba([normalize(text)])[0][1])


def train(texts, labels, path: Path = DEFAULT_PATH) -> Pipeline:
    model = build_pipeline().fit([normalize(t) for t in texts], labels)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path)
    return model
