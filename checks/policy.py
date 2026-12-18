def check(actual, expected):
    if not expected:
        return "UNKNOWN: no approved baseline"
    if actual is None:
        return "UNKNOWN: assignment unavailable"
    if actual != expected:
        return f"FAIL: expected policy {expected}, assigned {actual or 'none'}"
    return "PASS"
