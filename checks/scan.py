from datetime import datetime, timedelta


def check(timestamp, now):
    if not timestamp:
        return "UNKNOWN: no successful scan timestamp"
    try:
        completed = datetime.fromisoformat(timestamp)
        if completed.tzinfo is None or completed > now:
            raise ValueError
    except ValueError:
        return "UNKNOWN: invalid or future scan timestamp"
    if now - completed > timedelta(days=7):
        return f"FAIL: last successful scan {timestamp}"
    return "PASS"
