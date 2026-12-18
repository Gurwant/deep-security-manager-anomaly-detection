def check(pid, actual, expected):
    """Compare effective setting values, reporting names only."""
    if pid == "0":
        return "FAIL: no policy assigned"
    if not actual or not expected:
        return "UNKNOWN: computer or policy settings unavailable"
    differences = []
    missing = []
    compared = 0
    for name in sorted(actual.keys() | expected.keys()):
        left, right = actual.get(name), expected.get(name)
        values = [item.get("value") if isinstance(item, dict) else None
                  for item in (left, right)]
        if values == [None, None]:
            continue
        if None in values:
            missing.append(name)
        else:
            compared += 1
            if values[0] != values[1]:
                differences.append(name)
    if differences:
        result = "FAIL: " + ", ".join(differences)
        if missing:
            result += f" ({len(missing)} additional settings unavailable)"
        return result
    if missing or not compared:
        return "UNKNOWN: incomplete setting comparison"
    return "PASS"
