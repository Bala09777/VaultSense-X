# VaultSense X 2.3 verification guide

## Check a source checkout

From the repository root, run the isolated checks with the project dependencies installed. This mode skips migration and HTTP startup.

```bash
.venv/bin/python -I -B run.py --check
```

An ordinary launch runs the same checks before setting up the local database. Keep sign-in codes and environment credentials out of shared logs. The ZIP migration instructions further down apply only to an existing legacy installation.

## Included checks

The suite uses your project's SQLAlchemy base table definitions to create disposable databases. No provider credentials, agent installation, company data or malware samples are required.

- The 100 checks inherited from v1.5 cover file safety and classification, permissions, scopes, case handling, recovery, encryption, login and MFA, audit records, endpoint data, reports, PDFs, excerpt and secret detection, and earlier upgrades.
- The 35 v2.0 checks in `vaultsense_v23/tests/center20.py` cover discovery categories, omission of matched values, exact-copy precedence, multiple document samples, account warm-up and unusual activity, distinct-actor separation, false-alarm controls, entropy, incomplete walks, cooldowns, restart behaviour, signed receipts, partial inventory, sequence checks, response authorization, changed data, concurrent decisions, in-app transfer checks, expiry and release, role access, calendar boundaries, distinct event counts, training isolation, schema guards and reclassification.

- 35 v2.1 tests check scan provenance, unknown history, repeated scans, matching content, transfer receipts, actor correlation, review scoping, popups, delivery retries, optional OCR and changes while reading, recovery scheduling, damaged copies, incomplete scans, access checks and migration. External providers and OCR responses are mocked in the automated release tests.

- The 31 v2.2 tests in `vaultsense_v23/tests/trace22.py` check console receipts and policy, process evidence, stale and ambiguous identities, file changes, kernel event parsing and descriptor cleanup, move-pair validation, identical copies, invalid evidence, role checks, optional capture, restart and upgrade safety. Kernel event fixtures exercise the parser without requiring elevated privileges. Passing these checks alone cannot establish kernel support on your VM.

- The 25 v2.3 checks in `vaultsense_v23/tests/response23.py` cover opt-in and administrator permissions, stale changes, manual review, rule and endpoint scope, expiry, release, policy tamper, upgrade and restart, missing and changed copies, linked files, audit and version damage, the eight-copy limit and end-to-end drill isolation.

The earlier four restore checks also assert the audit result, caller, detail and retained recovery state. The separate release validation uses a five-table test database with an explicit CHECK on audit_logs.result allowing only SUCCESS, FAILED and DENIED. No existing database restrictions are removed.

## Response and restore walkthrough

1. In My sandbox, select **Risk center → Response → Run response drill** as administrator. This works with automatic pausing turned off. Confirm three changed files, a blocked request, a blocked approval, three matching restored copies, a successful transfer after release and a verified audit.
2. Select **Save drill JSON**. Check the training label and that there are no operator, host or file identifiers. Confirm the original response preference is unchanged.
3. In a disposable project use **Recovery → Latest versions → Restore copy**. Compare the hashes in the receipt. Use **Check restored copies** to check that file again. Change only the original and recheck. The restored copy should match even when the live file differs. Change the disposable restored file and check for a review result.
4. Check role restrictions. An analyst can see the response setting. Only an administrator can run this drill, change the preference or inspect restored copies.

## File attribution walkthrough

1. In My sandbox, select **Live monitor → Attribution → Test attribution**. A full pass requires both a process match and an intact console transfer receipt. A console-only pass means that the Linux process check did not return a match.
2. Inspect the account and application. A held-open document may yield a **Possible writer** lead. Check the training approval, both paths and the detection time. This test leaves your main sandbox history unchanged.
3. Check an old observation in **Journey**. A missing host or missing evidence should stay unknown. The current login is never a default writer.
4. In a disposable project, monitor a new synthetic public file until it appears in Timeline. Move it between the two monitored folders on the same volume. Check the paired paths, then try an independent identical copy. A matching fingerprint alone must not generate a paired move.
5. In a disposable project request and approve a public training document. Check the matching receipt and both accounts in Journey. Deny another request and verify it has no copied destination.
6. Check as a Viewer that the review APIs are inaccessible. The Analyst role can inspect evidence but cannot run the isolated attribution test. A launch with `--app-only` should preserve file scanning and approved transfer receipts without Linux collection.

## Live monitor walkthrough

1. Run **Live monitor → Test monitor**. Check the file watch or timed poll source, both rules and zero changes on the repeat scan. This temporary test does not require OCR or provider credentials.
2. Check an existing sandbox record in **Journey**. Before v2.1 its source should be Unknown. Match only an authorized Endpoint audit record against a known observation. Test that a different host or timestamp does not identify an actor.
3. In a disposable project mark one finding as expected. Check that Alerts still lists it. Use Feedback to clear the decision.
4. If English Tesseract and Poppler are present, choose one trusted sample with a legible restricted label. Confirm the category in Image & PDF, inspect the timeline and check that the recognized text stays out of the API. Disabled or missing tools should leave the other screens available.
5. Check **Recovery tests → Test now**. Compare current protected digests and confirm that the drill did not create restored plaintext.
6. Test browser permission locally with an authorized user. Review the Delivery screen without configuring live providers unless you intend to send alerts.

## Additional release checks

To repeat the integration check, use a dedicated Linux test project with compatible five-table models, v2.2, its original ZIP and a synthetic restricted file. Do not use a working company folder for this test.

1. Record the key, encrypted version, source and synthetic file digests privately. Check the ZIP SHA-256 before execution.
2. Check the v2.3 upgrade created a verified database snapshot before migration. Compare the retained file, source, key and encrypted record. Check that a second instance is refused.
3. In Firefox and Chromium, verify local sign-in, one-use code rejection, Risk center and Security health. Exercise all five Risk center tabs at 360, 768, 1024 and 1366 pixels wide. Check the seven-day heatmap, document evidence, model and endpoint details. Run the demo approval test and return to My sandbox.
4. Run the existing exposure drill. Confirm VS-13 and VS-14 in the PDF without raw secret values. Check that My sandbox still separates lab findings. Run the earlier payroll exercise.
5. In the disposable project, copy the synthetic restricted file into the external sandbox. Check Response for a pending proposal after a scan. Approve with a reason, check the pause warning under Approvals, release the pause and compare the test file bytes.
6. Stop the app. Use `--rollback` to start v2.2 and then stop it. Relaunch v2.3. Compare previous file and key digests, encrypted record, rule counts, SQLite quick check, foreign keys and number of migration backups.

This test setup is separate from the operator's Kali VM. It cannot establish performance on that VM, production detection rates, real device coverage, remote transport, provider delivery or resistance to real attacks. Independent security testing is still required.

