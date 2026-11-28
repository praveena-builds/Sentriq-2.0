from ml.anomaly_model import AnomalyModel
from ml.feature_extractor import extract_features


normal_events = [
    {
        "url": "/",
        "method": "GET",
        "user_agent": "Mozilla/5.0",
        "status": 200,
        "response_size": 1200
    },
    {
        "url": "/home",
        "method": "GET",
        "user_agent": "Mozilla/5.0",
        "status": 200,
        "response_size": 2400
    },
    {
        "url": "/login",
        "method": "POST",
        "user_agent": "Mozilla/5.0",
        "status": 200,
        "response_size": 1800
    },
    {
        "url": "/products",
        "method": "GET",
        "user_agent": "Chrome",
        "status": 200,
        "response_size": 3500
    }
]


features = [
    extract_features(event)
    for event in normal_events
]


model = AnomalyModel()
model.train(features)

print("Isolation Forest model trained successfully.")