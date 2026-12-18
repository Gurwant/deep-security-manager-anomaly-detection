def check(setting):
    if isinstance(setting, dict):
        setting = setting.get("value")
    value = str(setting).strip().lower()
    if value in ("true", "1", "on", "enabled"):
        return "PASS"
    if value in ("false", "0", "off", "disabled"):
        return "FAIL: policy self-protection disabled"
    return "UNKNOWN: policy setting unavailable"
