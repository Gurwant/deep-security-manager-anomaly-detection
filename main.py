"""Deep Security Manager Anomaly Detection."""
import argparse
import csv
import json
import os
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, build_opener, HTTPRedirectHandler, Request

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
            if error.code == 400 and path == "computers?expand=computerProperties":
                print(detail + ". Retrying without expand.", file=sys.stderr)
                return get("computers")
            raise ValueError(detail) from None

    computers = get("computers?expand=computerProperties")["computers"]
    settings = {}
    for computer in computers:
        pid = str(computer.get("policyID") or "")
        if pid.isdecimal() and pid not in settings:
            try:
                settings[pid] = get(f"policies/{pid}/settings/{SETTING}?overrides=false")
            except (OSError, ValueError) as error:
                print(f"Policy {pid}: {error}", file=sys.stderr)
                settings[pid] = None
    return {"computers": computers, "settings": settings}


def read_csv(path, field):
    values = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = csv.DictReader(stream)
        if not {"computer_id", field}.issubset(rows.fieldnames or []):
            raise ValueError(f"{path}: expected computer_id,{field}")
        for row in rows:
            cid = (row["computer_id"] or "").strip()
            if not cid or cid in values:
                raise ValueError(f"{path}: missing or duplicate ID at line {rows.line_num}")
            values[cid] = (row[field] or "").strip()
    return values


def audit(data, scans, baseline, now):
    if not data["computers"]:
        raise ValueError("Empty inventory. Check API permissions and scope.")
    seen = set()
    for computer in data["computers"]:
        cid = str(computer["ID"] or "")
        if not cid or cid in seen:
            raise ValueError("Missing or duplicate computer ID")
        seen.add(cid)
        pid = str(computer.get("policyID") or "") if "policyID" in computer else None
        yield {
            "id": cid, "host": computer.get("hostName"), "policy_id": pid,
            "scan": scan.check(scans.get(cid), now),
            "self_protection": protection.check(data["settings"].get(pid)),
            "assignment": policy.check(pid, baseline.get(cid)),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--url", help="DSM HTTPS origin")
    source.add_argument("--snapshot", type=Path, help="Offline inventory JSON")
    parser.add_argument("--scans", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--insecure", action="store_true",
                        help="Skip DSM TLS certificate and hostname verification for this run")
    args = parser.parse_args()
    if args.snapshot and args.insecure:
        parser.error("--insecure requires --url")
    scans = read_csv(args.scans, "last_success_utc")
    baseline = read_csv(args.baseline, "policy_id")
    data = (json.loads(args.snapshot.read_text(encoding="utf8"))
            if args.snapshot else collect(args.url, insecure=args.insecure))
    now = datetime.now(timezone.utc)
    rows = list(audit(data, scans, baseline, now))
    statuses = [row[k] for row in rows for k in ("scan", "self_protection", "assignment")]
    failed = sum(s.startswith("FAIL") for s in statuses)
    unknown = sum(s.startswith("UNKNOWN") for s in statuses)
    print(json.dumps({"checked_at": now.isoformat(), "agents": len(rows),
                      "failed_checks": failed, "unknown_checks": unknown,
                      "results": rows}, indent=2))
    return 2 if unknown else int(bool(failed))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error) as error:
        print(f"Audit error: {error}", file=sys.stderr)
        sys.exit(2)
