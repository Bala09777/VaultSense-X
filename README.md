# VaultSense X

**Data protection and insider risk lab for Linux** · v2.3 · Python, FastAPI and SQLite

VaultSense X follows a file from its first observed change through investigation and recovery. An analyst can see why a rule fired, which process wrote the file when Linux supplies that evidence, and whether a restored copy matches the earlier version.

![Transfer protection in the VaultSense X risk center](docs/transfer-protection.png)

## Try a response drill

In the local console, open **My sandbox → Risk center → Response → Run response drill**. The drill uses synthetic files in a temporary project. It works with automatic pausing disabled in the main sandbox.

| Stage | Result from the included drill |
| --- | --- |
| Detect | A change in the byte distribution of three files triggers rule VS-15. |
| Pause | The app rejects one new transfer request and one pending approval. |
| Recover | Three earlier versions restore to separate copies. All three SHA-256 hashes match. |
| Release | A transfer succeeds after release and the audit chain verifies. |

[View the test result](docs/response-drill.png) · [Read the drill implementation](vaultsense_v23/response23.py) · [Inspect the tests](vaultsense_v23/tests/response23.py)

## Run locally

Use a fresh Linux checkout with Python 3.11 or newer, a virtual environment and a regular user account. Run these commands from the repository root.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -I -B run.py --app-only
```

Startup runs the isolated checks, creates the local database and sandbox on first use, then prints a loopback URL on port 8001, 8002 or 8003. Enter the one-time code only in that local browser tab. Press Enter in the terminal for a new code or Ctrl+C to stop.

The `--app-only` option keeps file monitoring and console receipts active while disabling Linux process and move collection. To try those additional features, start with `.venv/bin/python -I -B run.py` and check the evidence mode shown at startup. Availability depends on the kernel and account permissions.

### Verify the checkout

```bash
.venv/bin/python -I -B run.py --check
```

The v2.3 test suite runs **226 isolated checks** using disposable data. It covers classification, permissions, case review, transfer policy, evidence handling, encryption and recovery. The [verification guide](TESTS.md) describes what needs separate testing on a real endpoint.

## Investigate a file

- **Monitor.** File watches and periodic scans track changes in `sandbox/protected` and `sandbox/external`. A repeat scan can report zero events if the watcher already recorded the change.
- **Triage.** Sensitivity labels, content fingerprints, possible exposed secrets and unusual change patterns contribute to reviewable findings. Cases group related alerts and show how the review score was calculated.
- **Check attribution.** File journey separates Linux write evidence, paired moves, approved transfer receipts and weaker correlations. Matching hashes alone cannot establish who copied a file or in which direction.
- **Respond.** Manual review is the default. An administrator can enable a 15-minute pause for eligible VS-15 warnings. The pause covers requests and approvals made through VaultSense X. Other applications can still copy files.
- **Recover.** Eligible protected versions are encrypted locally with AES-GCM. Restore writes a new copy under `sandbox/restored` and compares it with the saved SHA-256 digest. The original file stays in place.

## Repository guide

| Location | Purpose |
| --- | --- |
| [run.py](run.py), [backend](backend/) and [database](database/) | First-run setup, SQLite schema and readiness checks |
| [vaultsense_v23](vaultsense_v23/) | Monitoring, detection, analysis, API, audit, response and recovery |
| [Web console](vaultsense_v23/web/) | Local HTML, CSS, JavaScript, fonts and media |
| [Tests](vaultsense_v23/tests/) | Automated checks and synthetic fixtures |
| [Operations](OPERATIONS.md) | Roles, scope, limits and recovery procedures |
| [Release manifest](manifest.json) | SHA-256 digests for the 84 v2.3 application files |
| [Legacy notes](docs/UPGRADE.md) | Separate upgrade path for an existing Kali ZIP installation |

## Scope and privacy

This is a defensive lab for authorized testing. Use synthetic files. A warning needs investigation, and the drill measures behavior in a controlled scenario. Local evidence depends on the integrity of the host and its keys. Keep the console bound to loopback.

Keep live databases, sign-in codes, encryption keys, reports, backup copies and the entire sandbox out of version control. Store recovery keys separately in a protected location. Use a new directory for this checkout so it cannot mix with an existing installation.

The embedded [PDF reader](PY-PDF-LICENSE.txt) and fonts ([DM Mono](dm-mono-OFL.txt), [Manrope](manrope-OFL.txt), [Space Grotesk](space-grotesk-OFL.txt)) retain their respective license notices.
