"""An illustrative patch-review policy. Thresholds are local design choices."""
ORDER = ("expedite", "investigate", "needs_context", "routine")


def priority(signals):
    if not isinstance(signals, dict):
        return "needs_context"
    if signals.get("kev") is True:
        return "expedite"
    scores = [signals.get("cvss"), signals.get("epss")]
    for value, limit in zip(scores, [10, 1]):
        if type(value) not in (int, float) or not 0 <= value <= limit:
            return "needs_context"
    if signals.get("kev") is not False:
        return "needs_context"
    severity, probability = scores
    if severity >= 9 or probability >= 0.5:
        return "investigate"
    return "routine"
