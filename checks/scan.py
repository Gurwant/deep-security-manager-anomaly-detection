from datetime import datetime, timedelta, timezone


def check(module, now):
    stamps = []
    for field in ("lastManualScan", "lastScheduledScan"):
        value = (module or {}).get(field)
        if value is None or value == 0:
            continue
        if type(value) is not int or value < 0:
            return "UNKNOWN: invalid scan timestamp"
        stamps.append(value)
    if not stamps:
        return "UNKNOWN: no scan timestamp"
    try:
        latest = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=max(stamps))
    except OverflowError:
        return "UNKNOWN: invalid scan timestamp"
    if latest > now:
        return "UNKNOWN: future scan timestamp"
    if now - latest > timedelta(days=7):
        return f"FAIL: last recorded scan {latest.isoformat()}"
    return "PASS"
