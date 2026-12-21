"""Turns three inputs into one level: low, medium, high or critical."""

IMPORTANCE_POINTS = {"low": 0, "medium": 10, "high": 20}


def compute_severity(*, ratio: float, confidence: float, importance: str) -> str:
    """ratio      = observed / threshold (a 45-port scan with threshold 15 is 3.0; 1.0 if there is no threshold)
    confidence = how sure the rule is, 0.0 to 1.0
    importance = value of the target: low, medium or high
    Score is out of 100: up to 50 from the ratio, up to 30 from confidence, up to 20 from importance."""
    score = (min(ratio, 4.0) / 4.0) * 50 + confidence * 30 + IMPORTANCE_POINTS.get(importance, 10)
    if score >= 90:
        return "critical"
    if score >= 55:
        return "high"
    if score >= 35:
        return "medium"
    return "low"