"""Local DSM audit reports. No remote assets or scripts."""
import csv
import json
from datetime import datetime
from html import escape
from pathlib import Path

LABELS = {"scan": "Malware scan", "self_protection": "Policy self-protection",
          "policy_drift": "Policy drift"}
FIELDS = ("id", "host", "policy_id", *LABELS)
METRICS = {"agents": "Audited", "excluded_unmanaged": "Unmanaged excluded",
           "compliant": "Compliant", "non_compliant": "Non-compliant",
           "unknown_only": "Incomplete without failures", "unknown_checks": "Unknown checks"}


def summary(data):
    lines = ["Deep Security Manager | " + data["checked_at"]]
    lines.extend(f"{label:<30} {data[key]}" for key, label in METRICS.items())
    lines.append("Failed checks")
    lines.extend(f"  {label:<28} {data['failures_by_check'][key]}" for key, label in LABELS.items())
    return "\n".join(lines)


def csv_cell(value):
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\r", "\n", "\t")):
        return "'" + text
    return text


def html_report(data):
    def cell(key, value):
        text = str(value) if value is not None else "—"
        kind = text.split(":", 1)[0] if key in LABELS else ""
        kind = kind if kind in ("PASS", "FAIL", "UNKNOWN") else ""
        return f'<td class="{kind}">{escape(text)}</td>'

    metrics = "".join(f"<div><strong>{data[k]}</strong>{label}</div>"
                      for k, label in METRICS.items())
    totals = " · ".join(f"{label} ({data['failures_by_check'][k]})"
                        for k, label in LABELS.items())
    rows = "".join("<tr>" + "".join(cell(k, row[k]) for k in FIELDS) + "</tr>"
                   for row in data["results"])
    scope = "All audited computers" if data["show_all"] else "Computers with failed checks"
    if not rows:
        rows = '<tr><td colspan="6">No computers match this view.</td></tr>'
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DSM audit | {escape(data['checked_at'])}</title>
<style>
body{{margin:4vw auto;padding:0 4vw;max-width:1300px;font:15px/1.5 system-ui;color:#172e42}}
header{{border-top:5px solid #007b78;padding-top:18px;color:#376176}}
h1,h2{{letter-spacing:-.03em;margin:.6em 0}}
section{{display:flex;flex-wrap:wrap;gap:18px;background:#eff5f7;padding:20px}}
section div{{flex:1 1 120px}}strong{{display:block;font-size:26px}}
article{{overflow:auto}}table{{border-collapse:collapse;width:100%;min-width:720px}}
th,td{{padding:12px;text-align:left;vertical-align:top;border-bottom:1px solid #ccdce2;
overflow-wrap:anywhere;max-width:340px}}th{{background:#173449;color:white}}
.FAIL{{color:#a12720;background:#fff2ef}}.UNKNOWN{{color:#805200;background:#fff8df}}
.PASS{{color:#046453}}@media print{{table{{min-width:0;font-size:10px}}td,th{{padding:5px}}}}
</style><header>DEEP SECURITY MANAGER &nbsp; / &nbsp; {escape(data['checked_at'])}</header>
<h1>Agent audit</h1><section>{metrics}</section>
<p>Failed checks by category &nbsp; {totals}</p>
<h2>{scope} ({len(data['results'])})</h2>
<article><table><thead><tr><th>ID</th><th>Host</th><th>Policy ID</th><th>Malware scan</th>
<th>Policy self-protection</th><th>Policy drift</th></tr></thead><tbody>{rows}</tbody></table></article>
<p>Unknown checks indicate insufficient data. Scan timestamps do not confirm successful completion.</p></html>"""


def save(data, directory=Path("reports")):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    stamp = datetime.fromisoformat(data["checked_at"]).strftime("%Y-%m-%d_%H%M%S_%fZ")
    base = directory / ("DSM_" + stamp)
    with base.with_suffix(".json").open("x", encoding="utf-8") as file:
        json.dump(data, file, indent=2)
    with base.with_suffix(".csv").open("x", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(FIELDS)
        for row in data["results"]:
            writer.writerow(csv_cell(row[key]) for key in FIELDS)
    with base.with_suffix(".html").open("x", encoding="utf-8") as file:
        file.write(html_report(data))
    return base.resolve()
