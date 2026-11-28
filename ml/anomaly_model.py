import os
import joblib
import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    SKLEARN_AVAILABLE = True
except Exception:
    SKLEARN_AVAILABLE = False
    IsolationForest = None


MODEL_PATH = "ml/isolation_forest.joblib"


class AnomalyModel:

    def __init__(self):
        self.model = None

        if os.path.exists(MODEL_PATH) and SKLEARN_AVAILABLE:
            try:
                self.model = joblib.load(MODEL_PATH)
            except Exception:
                self.model = None

    def train(self, features):

        self.model = IsolationForest(
            n_estimators=150,
            contamination=0.05,
            random_state=42
        )

        self.model.fit(np.array(features))

        os.makedirs("ml", exist_ok=True)

        joblib.dump(
            self.model,
            MODEL_PATH
        )

        print(
            "Isolation Forest model saved successfully."
        )

    def predict(self, features):

        if self.model is None:

            return {
                "is_anomaly": False,
                "score": 0.0
            }

        # Convert features into a single-row NumPy array
        X = np.array(
            features
        ).reshape(1, -1)

        # Isolation Forest prediction
        prediction = self.model.predict(X)[0]

        # Anomaly decision score
        raw_score = self.model.decision_function(X)[0]

        # Convert anomaly score to 0–100
        anomaly_score = max(
            0,
            min(
                100,
                (0.5 - float(raw_score)) * 100
            )
        )

        return {
            # Convert NumPy bool -> Python bool
            "is_anomaly": bool(
                prediction == -1
            ),

            # Convert NumPy number -> Python float
            "score": round(
                float(anomaly_score),
                2
            )
        }