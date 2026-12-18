# Deep Security Manager Anomaly Detection

Python 3.11+ with pywin32 for Windows live collection only. Run from this directory.

## Offline demo

    python3 main.py --snapshot demo/inventory.json --scans demo/scans.csv --baseline demo/baseline.csv
    python3 -m unittest -v

The deliberately incomplete demo returns exit code 2. See demo/ for exact input formats.

## Live DSM

Create a dedicated DSM API key assigned to a read-only role with access to computers and policies. Verify the role in DSM before use. The tool uses GET only and cannot verify the permissions granted to a key.

### Windows

1. Run `py -3 -m pip install -r requirements.txt`.
2. Under the account that will run the audit, open Control Panel → Credential Manager → Windows Credentials → Add a generic credential.
3. For the address enter `DSM-Audit:manager.example:4119`, replacing the host and port with the lowercase authority from your DSM URL. Omit the port if omitted in the URL. Use a descriptive username such as DSM-Audit and paste the read-only key into the password field.
4. Run the command below using `py -3` in place of `python3`. Scheduled tasks must have access to the same user's credential store. Windows never falls back to the environment.

### Other platforms

Set DSM_API_KEY through your environment or secret manager.

### Running the audit

TLS certificate and hostname verification are enabled by default. For a private CA, set SSL_CERT_FILE to a trusted CA bundle. Keep local inputs and reports outside Git.

    python3 main.py --url https://manager.example:4119 --scans scans.csv --baseline baseline.csv > report.json

Use fresh files for the same DSM tenant, one row per computer ID.

* scans.csv contains computer_id,last_success_utc. Supply the latest successful manual or scheduled malware scan completion from your event export or SIEM, e.g. 2026-12-10T09:00:00Z. Refresh before every run. An outdated export can cause false alarms. Only ages strictly greater than 168 hours fail. Missing or invalid times are unknown.
* baseline.csv contains computer_id,policy_id. Supply approved assignments independently of current DSM state. A missing baseline is unknown.
* Self-protection uses the assigned policy including inherited values. It does not evaluate computer overrides or verify enforcement on the endpoint.

The live adapter assumes DSM REST v1 GET /api/computers?expand=computerProperties and /api/policies/{id}/settings/platformSettingAgentSelfProtectionEnabled?overrides=false. It expects one complete inventory response and a setting value or a JSON object with a value field. Verify the count, IDs and a known policy against your console before relying on live results. Only returned computers are evaluated. This adapter has been tested with simulated responses only.

JSON goes to stdout and errors to stderr. Exit 0 means all passed, 1 means findings, 2 means incomplete results or an error. Check failed_checks even with code 2.

[Computer inventory](https://automation.trendmicro.com/deep-security/Guides/cb-list-computers/) · [Settings](https://automation.trendmicro.com/deep-security/Guides/settings-reference/) · [Inheritance](https://automation.trendmicro.com/deep-security/Guides/overrides-parameter/)

### Temporary TLS troubleshooting

    py -3 main.py --url https://manager.example:4119 --scans scans.csv --baseline baseline.csv --insecure

For this run only, `--insecure` disables certificate and hostname verification for DSM requests. HTTPS is still required. An impersonating server could capture the API key or provide false results. Omit this flag to restore verification.
