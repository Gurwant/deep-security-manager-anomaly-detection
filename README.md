# Deep Security Manager Anomaly Detection

Python 3.11+ with pywin32 for Windows live collection only. Run from this directory.

## Offline demo

    python3 main.py --snapshot demo/inventory.json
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

    python3 main.py --url https://manager.example:4119

No CSV files are required. The DSM v20 adapter requests computerStatus, antiMalware and computerSettings with overrides=false and reads each assigned policy once per run.

* Scan age uses the later of lastManualScan and lastScheduledScan (epoch milliseconds). More than 168 hours fails. These timestamps do not prove successful completion.
* Self-protection checks the effective policy, including inheritance.
* Policy drift compares effective computerSettings values against the current policySettings, listing differing names only. A reassignment changes the baseline immediately. This does not detect historical policy changes, separate module rule assignments or endpoint enforcement. Policy ID 0 fails. Missing settings can cause UNKNOWN.

Verify the inventory count and a known policy against your console. Only returned computers are evaluated. Tests use simulated responses.

By default, results lists only computers with at least one FAIL. Unknown checks still count in the summary and exit code. Use `--all` for all audited computers. An explicit Unmanaged agent status or agent status message (case-insensitive) excludes the computer from checks and policy lookups even with `--all`. Inactive alone is insufficient. The excluded_unmanaged count shows how many were skipped.

### Reports

Every completed audit writes three files in `./reports/` under the current working directory. Each set shares a UTC timestamp. Open HTML for a standalone overview, CSV for Excel or JSON for automation. CSV includes one row per displayed computer. HTML and JSON also include totals across all audited computers. Computers with both failures and unknowns count as non-compliant. Only computers passing every check count as compliant.

The console prints a short summary. Use `--json` to preserve JSON on stdout for existing scripts. Errors go to stderr. Keep the report folder private. It is ignored by Git and files remain until you remove them. For scheduled tasks, set a writable working directory.

 Exit 0 means all passed, 1 means findings, 2 means incomplete results or an error. Check failed_checks even with code 2.

[Computer inventory](https://automation.trendmicro.com/deep-security/Guides/cb-list-computers/) · [Settings](https://automation.trendmicro.com/deep-security/Guides/settings-reference/) · [Inheritance](https://automation.trendmicro.com/deep-security/Guides/overrides-parameter/)

### Temporary TLS troubleshooting

    py -3 main.py --url https://manager.example:4119 --insecure

For this run only, `--insecure` disables certificate and hostname verification for DSM requests. HTTPS is still required. An impersonating server could capture the API key or provide false results. Omit this flag to restore verification.
