import math
from collections import Counter
from urllib.parse import urlparse


def shannon_entropy(text):
    if not text:
        return 0.0

    counts = Counter(text)
    length = len(text)

    entropy = 0.0

    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)

    return entropy


def extract_features(event):
    url = event.get("url", "")
    method = event.get("method", "GET")
    user_agent = event.get("user_agent", "")
    status = int(event.get("status", 200))
    response_size = int(event.get("response_size", 0))

    parsed_url = urlparse(url)

    query = parsed_url.query

    return [
        len(url),
        len(query),
        len(user_agent),
        shannon_entropy(url),
        shannon_entropy(query),
        response_size,
        status,
        1 if method == "GET" else 0,
        1 if method == "POST" else 0,
        url.count("/"),
        url.count("?"),
        url.count("="),
        url.count("'"),
        url.count("<"),
        url.count(">"),
    ]