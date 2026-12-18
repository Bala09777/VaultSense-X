# Upgrading a legacy Kali installation

These are the original upgrade instructions for an existing v2.2 installation using a release ZIP. For a new source checkout use [the quick start](../README.md).

**Kali Linux · Transfer protection and recovery verification**

Start with an isolated drill. Then check copies you already restored, including eligible copies from v2.2. Automatic pauses start disabled. No extra packages are needed for these features.

## Legacy archive

These notes apply only if you already have the original release archive and an existing compatible installation. The source checkout has a separate launcher. Keep existing keys, database and backups private. Stop the old console before any migration. The archived [launcher source](legacy_launcher.py) is provided for reference.

Original v2.3 ZIP SHA-256

```text
9142b6dc83078e9bb33f87df8d40e1d66f3e1b9660e8d746f091c05e0791564c
```

## Review a file

| Evidence | Interpretation |
|---|---|
| Approved transfer | The console recorded the requester, approving account, source and output path. |
| Decoy created or Isolated file | A console account started this action. |
| Linux write | Linux reported a write by a process whose effective UID and executable name were captured. Shared accounts do not identify a person. |
| Possible writer or Writable close | A matching process held or closed a writable file. Review it as a lead. |
| Move | A paired move and the same file identity and digest link two monitored paths. |
| Audit lead | An imported record matched the host, time and supplied file identifiers. |
| Unknown | The evidence is insufficient. A file owner, similar name or logged-in user alone cannot establish a writer. |
| Integrity warning | The saved local evidence no longer matches its seal. Investigate before relying on it. |

The event card uses the policy time offset, initially UTC+05:30. Tables and journeys use UTC. Use **Activity** to find older file paths. A same-byte match alone cannot establish which copy came first.

## Scope and privacy

Use an authorized local lab. New Linux observations run while VaultSense is open. They cover supported files under `sandbox/protected` and `sandbox/external`. The process sensor attempts directory-scoped Linux notifications. If those are unavailable, a bounded check can compare a changed file with open file descriptors belonging to the service UID. It saves matching account names, numeric UID and PID, application basename and time. It does not collect command lines or environment variables. It installs no system services, packages or audit rules. This release needs no extra pip packages.

Run with `--app-only` to turn off both Linux process capture and move pairing. File scanning, console receipts and existing feed settings continue. Local user and path metadata may be sensitive. Use the administrator or analyst role for reviews and keep the database and backups private.

Programs can close a file or exit too fast to capture. Files already present, changes outside the two roots, unsupported operations and simultaneous edits can be incomplete. The console cannot identify a person behind a shared account, reconstruct missing history or track an unobserved USB or network destination. This is a local lab. Validate deployment security and recovery independently.

## Restart and rollback

After installation, stop any active VaultSense session and launch from Kali with the existing virtual environment.

```bash
/root/vaultsense-x/.venv/bin/python -I -B /root/vaultsense-x/VSX_Kali_v23.zip
```

Add `--check` for isolated preflight only. To return to the verified v2.2 ZIP in the same project, stop v2.3 and run the command below.

```bash
/root/vaultsense-x/.venv/bin/python -I -B /root/vaultsense-x/VSX_Kali_v23.zip --rollback
```

The first v2.3 upgrade installs `vaultsense_v23` and takes a verified `sandbox/backups/before-vsx23-*.db` snapshot before adding `v23_policy` and its revision marker. The launcher keeps older sources and existing tables. Restarting with matching code skips a second migration. Preserve a private independent backup of the database and matching master key.

Rollback checks the local v2.2 archive against SHA-256 `560410769e02a8c3ffcce8558b7dd83780fffce0fbc399e3cc6851f1263e6b54`. It runs that code with the same database. Active pauses still apply to VaultSense transfers. The older version does not create automatic pauses. The saved setting takes effect again on v2.3.

See [operational limits](../OPERATIONS.md) and [verification steps](../TESTS.md).
