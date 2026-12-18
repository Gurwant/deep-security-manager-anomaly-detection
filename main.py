"""Deep Security Manager Anomaly Detection."""
import argparse
import json
import os
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, build_opener, HTTPRedirectHandler, Request

import reporting
from checks import policy, protection, scan

SETTING = "platformSettingAgentSelfProtectionEnabled"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # Never forward the DSM key to another location.


def api_key(origin):
    if sys.platform != "win32":
        return os.getenv("DSM_API_KEY")
    try:
        import win32cred
    except ImportError:
        raise ValueError("Install pywin32 with python -m pip install -r requirements.txt") from None
    target = "DSM-Audit:" + origin.lower()
    try:
        record = win32cred.CredRead(target, win32cred.CRED_TYPE_GENERIC, 0)
        blob = record["CredentialBlob"]
        return blob.decode("utf-16-le") if isinstance(blob, bytes) else blob
    except Exception:
        raise ValueError(f"Cannot read Windows generic credential {target}") from None


def tls_context(insecure=False):
    if not insecure:
        return ssl.create_default_context()
    print("WARNING: DSM certificate verification disabled. The API key could be intercepted.",
          file=sys.stderr)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


CHECKS = ("scan", "self_protection", "policy_drift")


def unmanaged(computer):
    status = computer.get("computerStatus") or {}
    labels = [status.get("agentStatus"), *(status.get("agentStatusMessages") or [])]
    return any(isinstance(label, str) and label.strip().casefold() == "unmanaged"
               for label in labels)


def collect(url, *, insecure=False):
    base = urlsplit(url)
    if (base.scheme != "https" or not base.hostname or base.username is not None
            or base.query or base.fragment or base.path.strip("/")):
        raise ValueError("Use an HTTPS DSM origin, e.g. https://manager.example:4119")
    key = api_key(base.netloc)
    if not key or not key.isascii() or not key.isprintable() or key.strip() != key:
        raise ValueError("Missing or invalid DSM API key")
    client = build_opener(NoRedirect(), HTTPSHandler(context=tls_context(insecure)))

    def get(path):
        req = Request(url.rstrip("/") + "/api/" + path,
                      headers={"api-secret-key": key, "api-version": "v1",
                               "Accept": "application/json"})
        try:
            with client.open(req, timeout=30) as response:
                return json.load(response)
        except HTTPError as error:
            with error:
                try:
                    body = json.loads(error.read(8192))
                except (ValueError, UnicodeError):
                    body = None
            message = body.get("message") if isinstance(body, dict) else None
            detail = f"GET /api/{path} returned HTTP {error.code}"
            if isinstance(message, str):
                clean = message.replace(key, "[redacted]")
                detail += ": " + " ".join(clean.split())[:300]
            raise ValueError(detail) from None

    computers = get("computers?expand=computerStatus&expand=antiMalware&expand=computerSettings&overrides=false")["computers"]
    settings = {}
    for computer in computers:
        if unmanaged(computer):
            continue
        pid = str(computer.get("policyID") or "")
        if pid.isdecimal() and pid not in settings:
            try:
                settings[pid] = get(f"policies/{pid}?overrides=false").get("policySettings")
            except (OSError, ValueError) as error:
                print(f"Policy {pid}: {error}", file=sys.stderr)
                settings[pid] = None
    return {"computers": computers, "settings": settings}


def audit(data, now):
    if not data["computers"]:
        raise ValueError("Empty inventory. Check API permissions and scope.")
    seen = set()
    for computer in data["computers"]:
        if unmanaged(computer):
            continue
        cid = str(computer["ID"] or "")
        if not cid or cid in seen:
            raise ValueError("Missing or duplicate computer ID")
        seen.add(cid)
        pid = str(computer["policyID"]) if computer.get("policyID") is not None else None
        baseline = data["settings"].get(pid) or {}
        yield {
            "id": cid, "host": computer.get("hostName"), "policy_id": pid,
            "scan": scan.check(computer.get("antiMalware"), now),
            "self_protection": protection.check(baseline.get(SETTING)),
            "policy_drift": policy.check(pid, computer.get("computerSettings"), baseline),
        }


def report(data, now, show_all=False):
    rows = list(audit(data, now))
    statuses = [row[k] for row in rows for k in CHECKS]
    failures = [row for row in rows if any(row[k].startswith("FAIL") for k in CHECKS)]
    compliant = sum(all(row[k] == "PASS" for k in CHECKS) for row in rows)
    return {"checked_at": now.isoformat(), "agents": len(rows),
            "excluded_unmanaged": len(data["computers"]) - len(rows),
            "failed_checks": sum(s.startswith("FAIL") for s in statuses),
            "unknown_checks": sum(s.startswith("UNKNOWN") for s in statuses),
            "compliant": compliant, "non_compliant": len(failures),
            "unknown_only": len(rows) - compliant - len(failures),
            "failures_by_check": {k: sum(row[k].startswith("FAIL") for row in rows)
                                  for k in CHECKS},
            "show_all": show_all, "results": rows if show_all else failures}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="DSM HTTPS origin")
    source.add_argument("--snapshot", type=Path, help="Offline inventory JSON")
    parser.add_argument("--insecure", action="store_true",
                        help="Skip DSM TLS certificate and hostname verification for this run")
    parser.add_argument("--all", action="store_true", help="Include passing and unknown-only computers")
    parser.add_argument("--json", action="store_true", help="Also print JSON instead of the summary")
    args = parser.parse_args()
    if args.snapshot and args.insecure:
        parser.error("--insecure requires --url")
    data = (json.loads(args.snapshot.read_text(encoding="utf8"))
            if args.snapshot else collect(args.url, insecure=args.insecure))
    output = report(data, datetime.now(timezone.utc), args.all)
    base = reporting.save(output)
    if args.json:
        print(json.dumps(output, indent=2))
    else:
        print(reporting.summary(output))
        print(f"Reports saved to {base}.{{html,csv,json}}")
    return 2 if output["unknown_checks"] else int(bool(output["failed_checks"]))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"Audit error: {error}", file=sys.stderr)
        sys.exit(2)
