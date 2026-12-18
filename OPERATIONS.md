# Operating VaultSense X 2.3

## Transfer protection

In **My sandbox → Risk center → Response**, an administrator can choose **Enable auto-pause → Enable for VS-15**. Manual approval is the default. The service saves a signed per-endpoint preference, requires the current revision for a change and records the decision. A damaged signature disables new automatic pauses and calls for administrator review. Keep the host, database and key private. A party with control of the host and key can alter evidence.

Only a newly observed eligible VS-15 warning can activate an automatic pause. The queue shows who initiated it and the end time. It applies to new in-app transfer requests and pending in-app approvals on that endpoint for 15 minutes. A second warning during an active all-file pause stays pending and does not extend it. Disabling auto-pause affects future warnings. **Release pause** with a reason ends the selected pause early.

**Run response drill** creates an isolated temporary project with three synthetic edits that raise byte entropy. It checks a new request, a pending approval, earlier encrypted versions, restored copies, early release, a transfer after release and audit integrity. It cleans up its temporary project on exit. **Save drill JSON** exports the test time in UTC, training label, rule, counts and verification results. The report omits the operator, host, file paths, source data and digests. The drill never changes the live pause setting. Its success only describes this synthetic exercise.

## Check restored copies

**Recovery → Check restored copies** and **Live monitor → Recovery tests → Check restored copies** open the same administrator action. For up to eight recent successful single-file restores the app checks the audit chain, authenticates the saved encrypted version, and compares its content hash with a fresh SHA-256 of the restored file. It also checks the current protected path separately. Each new single-file restore displays its own receipt. Expand **Compare SHA-256** to see both hashes.

| Result | Next step |
|---|---|
| Match | The bytes matched that saved version when checked. A subsequent change requires a new check. |
| Different | Inspect the specific path. A newer live file is compatible with a correct historical restore. A different restored copy needs review. |
| Missing | Confirm whether someone moved or removed the file. |
| Unavailable | Check file permissions, links, size and stability. The check skips unsupported entries. |
| Backup error | Preserve the original key and backup. Investigate before relying on that version. |
| No restore records | Use **Restore copy** on one version. In-memory recovery tests and set restores are separate. |

Checking copies records a local audit result. It never writes over a file. Empty or incomplete results cannot count as a passing check. Filenames and digests in the administrator view can identify sensitive files. Keep them private. A matching hash checks content, without asserting that the earlier content was safe or correct.


## File attribution

In **Live monitor → Attribution** choose All, Console, Linux, Imported, Moved or transferred, or Unknown. The upper card summarizes the latest matching observation. Use **Journey** on a particular row to inspect that observation in its file history. Times on the upper card use the current policy offset. The event time in UTC is the time of inventory observation. The timestamp on a process observation or a receipt is when VaultSense observed that evidence. A watcher can wake a scan that also discovers unrelated changes.

**Test attribution** is for administrators. A disposable copy of the local monitor detects a new synthetic document held open by a short-lived test process. The validation compares observed PID, effective UID and executable name with that child process. A training analyst then requests a public copy that a training administrator approves. The test checks the destination, source, fingerprint, both accounts and the local integrity seal. It uses its own database, encryption key and folders. The test does not deliver notifications. Simulated account labels apply only to this test. Passing this test does not establish coverage for fast programs or for any particular older event.

### Interpreting the evidence

- A **console receipt** links a new observation to an approved copy, decoy creation or manual isolation. The service requires a corresponding committed operation and the exact file revision. The transfer requester can differ from the approving administrator. Denied or blocked requests do not produce a successful copy receipt. Pending, blocked and historical decisions remain under the existing transfer history.
- **Linux write** means the local listener received a modification event and matched the process while it was still available. It checks a process descriptor and reads the effective UID and executable basename. The process can use an interpreter, a service account or a shared account. This does not identify the individual at the keyboard. A process closing a writable file is shown as **Writable close**. Closing a writable descriptor alone cannot establish a change.
- **Open file checks** is the fallback when direct Linux process events are unsupported or unavailable. After a scoped create or modification, a bounded check compares object identities for visible file descriptors of processes running under the same effective UID as the service. A matching writable handle is labelled **Possible writer**. Linux permissions, short process lifetimes, descriptor limits and sampling can hide relevant writers. Several simultaneous matches remain separate. The view shows up to five local candidates.
- A **paired move** links a previous observation to its new path through a Linux move cookie, the same filesystem and inode, an unchanged fingerprint, the absence of the old path and a matching new inventory stamp. It needs both paths inside the monitored scope. A move does not identify the user. A copy with identical bytes alone cannot determine the direction. The existing fingerprint-history view remains available for similar cases.
- **Imported** shows independent Endpoint audit leads. They do not replace local receipts. File ownership, active console sessions, machine names and scan triggers never establish the writer by themselves. **Unknown** includes legacy events, missed writers and activity without usable identity evidence. A later authorized audit import can provide additional leads for observations with a recorded host.
- Local facts are bound to the endpoint ID, event ID, file ID, path, inventory time, event type, fingerprints, classification, host and scan trigger using a purpose-specific HMAC key. The reviewer API checks this seal before showing facts. A mismatch hides the altered local facts. This check cannot prove that a record was never deleted, detect every database rollback or protect against a privileged administrator with the key. The existing audit chain and the new evidence seals use separate keys. Imported observations are shown separately and do not receive this local seal.

### Coverage, performance and privacy

Only the two sandbox trees are eligible. The listener marks up to 128 verified directories, with the roots first. The scanner retains its existing size, depth and link checks. A new subdirectory becomes eligible after a scan discovers it. Scanning and evidence collection are separate. A folder can remain covered by polling when process monitoring is unavailable. Directory changes may cause brief gaps while watches refresh. Quick writes, atomic saves, memory-mapped changes, deletions, process exits, concurrent edits and bursty workloads may remain unattributed. Scan-based history may coalesce several changes to the same file.

Temporary evidence is eligible for ten seconds and held in a bounded queue of up to 512 observations. The fallback runs only on change notifications, with a short time budget and limits of 24 changed files per batch, 384 visible candidate processes, 192 handles per process and 6,000 handles per pass. It records no unrelated process listings, command lines or environment variables. Account names, executable basenames and paths can still be sensitive. The local evidence table follows event history and should be covered by a retention policy. Console and process evidence stays in the local review APIs for administrators and analysts. Viewers cannot use those routes. Normal delivery settings still apply to non-test sandbox alerts.

To skip Linux process and move monitoring for a session, include `--app-only` at startup. The regular file scanner, console receipts and approved imports continue. Directory marks end when their descriptors close. The launcher does not set machine-wide rules, install daemons, request extra capabilities or change file access decisions.

Linux API references for maintainers include [fanotify](https://man7.org/linux/man-pages/man7/fanotify.7.html), [directory marks](https://man7.org/linux/man-pages/man2/fanotify_mark.2.html) and [descriptor information](https://man7.org/linux/man-pages/man5/proc_pid_fdinfo.5.html).

## Live monitor

**Timeline** shows the newest 60 events in My sandbox, including files later removed. Click **Journey** to see observations for the selected path, including previous hashes. The 20 most recent matches at other paths are evidence of identical bytes. They cannot establish the direction of a copy. VaultSense receipts identify requests and decisions made through this console only. History uses file path IDs, so a replacement at the same path can appear in the same journey.

The last 24 recorded scans are displayed. The database retains 200 scan summaries plus the originating scan type and observed hostname on each new sandbox event. Quiet background passes are omitted. The two folder counts include lab files. The alert count and main event count are for My sandbox. A dedicated column counts lab events. Manual scan messages cover changes across both folders. The automatic counter covers My sandbox events seen by watch or poll in the previous ten minutes.

| Source | Meaning |
|---|---|
| File watch | A filesystem notification woke the scanner. A pass can discover other changes, too. |
| Auto poll | A periodic check found changes. |
| Manual | Scan now recorded the event. |
| Startup | Launch inventory observed the file or a change. |
| App action | A console operation requested an inventory check. |
| OCR | A check followed an OCR classification. |
| Unknown | The stored event has no v2.1 scan record. This includes v2.0 history. |

**Test monitor** starts a disposable watcher with its own folders, database and keys. It writes one fake key, waits up to 11 seconds for VS-01 and VS-14, then runs a second scan. Passing requires automatic detection followed by zero new events. It does not scan the original workspace or deliver alerts. Check a real sandbox observation separately through My sandbox → Activity.

## Account evidence

Administrator-approved records can enter through Signals → Import events → Endpoint audit or the existing local feed `sandbox/feeds/audit.jsonl`. Provide the actual endpoint hostname, ISO 8601 timestamp, event_type, username and process. Use `relative_path` in the form `protected/subfolder/file.txt` or `external/file.txt` and/or a 64-character hexadecimal SHA-256 in `sha256`. A path ID can instead be the lowercase SHA-256 of the UTF-8 relative path. For ambiguous or inconsistent identifiers, correct the input and reimport. Avoid private details in free-text fields.

The importer hashes the supplied relative path before storing the signal. A journey compares the observed host, a ten-second window in either direction and the supplied file identifiers. It shows up to five candidate records per event, including conflicts. An account or program name reported by a feed is a lead for investigation. Treat the export source, timing and identity as independently verifiable. File ownership and the current login never substitute for this evidence. No OS-wide hook or collection service is installed.

## Feedback and delivery

**Feedback** saves the latest reviewer decision for the file ID, rule and exact digest. A changed fingerprint requires another review. Focus mode folds later matching expected or false-positive findings in this list. Critical events stay visible. Clear feedback to remove the grouping. Alert states, case scores, detection rules, response proposals and all notification channels are unchanged.

**Enable popups** requires permission in the signed-in browser. Keep that tab open. A six-second lightweight poll checks for new high or critical sandbox findings. Browser suspension and desktop settings can delay or prevent notifications. A popup contains no file name, user or matched text. Desktop opt-in ends on logout or page reload. In-app findings stay available even when permission is denied.

**Delivery** shows case and review-item requests and the last 30 provider attempts. Submitted means accepted by the provider. Check recipients independently. A connection loss can leave an ambiguous outcome. The administrator can retry a failed open item after checking the provider. A maximum of three v2.1 attempts per item and channel is enforced along with the existing rate limits. An abandoned Submitting status needs investigation. Never retry an uncertain request without checking for duplicate delivery or charges. External channels remain optional and retain their startup settings.

## Optional image and PDF OCR

Admin users can read one PNG, JPEG or PDF page via **Image & PDF**. Use trusted documents with the existing size limits. This release invokes the local English Tesseract engine and, for PDF, the Poppler page renderer. System packages are optional and never installed by the ZIP. PDF page selection is limited to 1–30. One worker runs at a time with CPU, memory, output and time limits. The child processes use a minimal environment, drop root privileges when applicable and exchange data through memory. Resource limits do not make them safe for hostile documents.

Only the page, file ID, digest, keyword policy fingerprint, timestamp, classification and redacted categories are kept in OCR history. No recognized text is stored there. The normal encrypted versions can still contain the original document. A matching result can raise the inventory label and trigger existing rules, including notifications if configured. A changed file or keyword list requires a new OCR check. Only the selected page is covered. Inspect originals before making decisions.

## Recovery tests

The console stores the full recovery state in v21_drills and shows it in the audit detail. A PASSED check records SUCCESS in the audit result. A failed, incomplete or empty check records FAILED because a complete restore could not be verified. EMPTY means there were no eligible files. INCOMPLETE means coverage needs attention. Neither condition alone establishes damage to a backup.

The default is a daily in-memory test of current protected sandbox versions while the monitor runs. A due check is attempted on startup. Choose **Weekly**, **Off** or **Test now** as needed. The next scheduled time is counted from the last test, including a manual run. Empty or incomplete inventory has its own status. A missing or invalid encrypted version raises a local review item. Up to 100 results are kept. Recovery tests do not write plaintext files or overwrite originals. They cannot establish the condition of external backups. Periodically rehearse a separate restore from independent storage.

The deployment remains a local lab. New scan and drill summaries are bounded. Event provenance, OCR records, audit signals, feedback and delivery attempts need disk monitoring and a retention policy.


## Risk center

**Summary** opens My sandbox. The Risk center badge shows pending proposals. Administrators and analysts can review evidence. Administrators can start an isolated demo or make response decisions. The demo builds synthetic accounts, protected files, an excerpt and signed endpoint inventories in a private temporary project. It runs the detection code on those examples and adds a labelled historical timeline. **Test approval in demo** repeats that exercise and checks that the transfer guard rejects a request during a pause and allows it after release. **Exit demo** returns to recorded observations. The regular monitor continues during training.

### Reading the exposure map

The green blocks group current and previous six calendar days by the fixed policy offset, initially UTC+05:30. Select one of the eight three-hour intervals per day to see the observed count, latest five observations and case references when available. The source is the local scan time. The map includes events matching VS-01, VS-08, VS-13 or VS-14. Each event contributes once, even with multiple findings. Resolved findings remain historical observations. Lab cases and signed inventories are excluded. A count represents events, which can include repeated changes to one document. It gives no estimate of bytes transferred. The pulse symbol on Ransomware watch is decorative.

### VS-15 early warning

The monitor compares successive complete scans of registered My sandbox protected files. It looks back 60 seconds, keeping up to 1,800 changes in memory. The initial inventory, incomplete scans and labelled examples do not trigger the detector. A restart clears this short history. The warning is limited to one per 60 seconds.

- Three distinct edits with a sharp rise in byte entropy qualify. The first 32 KiB of each eligible version are measured when at least 2 KiB are available. The threshold is 7.7 bits per byte and an increase of at least 1.5.
- Alternatively, at least five distinct protected paths must change or disappear, accompanied by at least two missing paths, two sharp entropy increases, or two new paths ending in `.locked`, `.encrypted` or `.crypt`.
- The detector creates a file finding and a response proposal. Investigate legitimate batch edits, backups, compression, file renames and sync jobs. Some unwanted changes can fall outside the window or coverage. An alert cannot confirm a cause. The system never launches a ransomware sample or automatically restores, removes or moves user files in response.

### Discovery and document evidence

**Discovery** lists current sensitive files and files with excerpt evidence. Filter by category and inspect the reasons. Added patterns recognize labelled government ID, birth date, bank reference, patient reference and telephone fields. The scanner checks the field format only. Keep private values out of filenames and notes. Text classification, excerpt matching, and exact SHA-256 matching provide different kinds of evidence. A match can occur on a common template. Discovery only shows the last known inventory when a scan is incomplete.

### Local account model

Use **Signals → Import events** with approved source records containing account, time, host and event kind. File ownership alone cannot attribute activity. The local model considers the latest 2,400 attributed events within 30 days, up to 40 groups by source, host and account. It excludes signed inventory and ignores future times. Each training point represents an active UTC hour. The most recent active hour is held out. A group with fewer than 24 earlier active hours stays in Learning.

The model fits up to 96 earlier active hours. It compares event volume, distinct object identifiers or hashes, denial indicators, current sensitive digest matches and distinct processes. Each dimension is scaled by its median absolute deviation with a floor. The score is the mean distance to five nearest hours. The cutoff uses 1.25 times the 95th percentile of leave-one-out training distances with a minimum of 3. A feature must also increase by at least two scaled units for an Unusual result. Recent outliers create local review items, deduplicated by group and hour. The model never approves a pause or decides intent.

Incomplete exports, missing fields, ongoing hours and changes in role or schedule can alter results. A group can remain in Learning despite many events in a small number of hours. The older Signals view retains its separate, simpler scores. Input records remain in the local Signals tables under the original retention behaviour. The 30-day lookback limits analysis only.

### Central view of paired endpoints

Follow the pairing steps under **Devices** below. Use a unique name for each monitored source folder and keep its key private. Use one authorized folder per name and media type for meaningful comparisons. An approved operator must configure how signed reports reach the console. Up to 32 enabled names are watched in `sandbox/feeds`. Manual imports remain available. A device entry does not imply a live connection.

**Endpoints → History** shows the last 12 reports across both media types for an enabled name. Up to 24 summary records per name and media type are retained. v2 keeps the most recent complete inventory of pseudonymous name identifiers and SHA-256 values for comparisons. An incomplete report cannot replace this reference. The first complete report establishes the reference, subsequent complete reports can show added, changed and absent names. A rename can appear as a removal and an addition. A missing reference or v1.5-only report may leave values blank. Matches compare current protected sensitive digests at import time. The console checks the report HMAC, sequence and item structure before recording the report. Key possession permits signing. Keep inventory metadata private and check device clocks.

### Response approval

A new My sandbox event with VS-08, VS-10, VS-13, VS-14 or VS-15 can generate one proposal. VS-15 has first priority when present, followed by the highest scoring eligible rule. Pre-upgrade history is not replayed. Account model outliers, simulated examples and heatmap cell selections cannot start a pause.

1. In **Response**, review the case, path and proposed scope. A VS-14 finding on a protected file proposes a pause for that file and digest only. Other eligible findings propose a pause for all local in-app transfers. The page shows up to 100 proposals, active and pending first.
2. Proposals expire after one hour. A closed finding or obsolete protected version can also invalidate a pending proposal. **Review pause** opens a separate confirmation. An active administrator enters a brief non-sensitive reason of 3–240 characters and chooses **Approve pause** or **Decline**. The decision is logged locally.
3. An approved pause blocks new matching requests and approvals of existing requests inside this console for 15 minutes. **Release pause** ends one pause early. Other pauses remain active. Allowing an action through the pause check still requires the ordinary transfer policy. Expiry uses UTC, so the host clock matters. Version 2.2 enforces existing active pauses but only creates new pauses by manual approval.
4. The OS, other apps, removable media, recovery copies, exports and unrelated transfers remain outside this control. The pause cannot reverse an earlier transfer or contain a process. Verify evidence and follow the organization's independent response procedure.

## Detective controls

My sandbox and Lab examples are separate views. The optional lab uses registered synthetic fingerprints. A modified example whose bytes no longer match a registered example can enter My sandbox. Use only test material. The controls run while the console process is alive.

| Rule | Observation | Weight |
|---|---|---|
| VS-01 | Sensitive content in the local external directory | 80 |
| VS-02 | A protected item classified Restricted | 75 |
| VS-03 | Previously sensitive content changed | 50 |
| VS-04 | A sensitive path disappeared during a complete scan | 55 |
| VS-05 | Removed sensitive bytes appeared again | 78 |
| VS-06 | Several protected paths changed or disappeared in 30 seconds | 85 |
| VS-07 | Permission bits were added | 60 |
| VS-08 | Matching sensitive bytes in the two folders | 85 |
| VS-09 | A protected filename matches a review suffix | 72 |
| VS-10 | A registered decoy changed or vanished | 95 |
| VS-11 | Sensitive content appeared or changed outside the selected hours | 52 |
| VS-12 | A new protected path matches a single disappeared fingerprint within one scan | 20 |
| VS-13 | A local external text sample shares enough phrases with a sensitive protected file | 82 |
| VS-14 | A possible credential assignment, bearer value or private key header | 88 |
| VS-15 | Several rapid protected-file changes consistent with possible destructive activity | 95 |

A missing path can mean a rename. A high rate of changes may be routine batch processing. No rule diagnoses ransomware. Rule weights express review priority. The case score adds five points per additional distinct rule, up to fifteen extra points, capped at 100. Open cases group by matching file record or bytes within a 30-minute window and one scope. Individual alert status and case status are synchronized. Case closure requires a reason in the case editor. Avoid confidential content in notes.

**Files → Check text** accepts a manually pasted sample. It returns the label and categories without storing the supplied text. The optional copy guard intercepts selected evidence in this browser view. It never reads the operating-system clipboard. Classifications use explicit labels, email, financial and HR terms, private-key headers, Luhn checks and configured literal keywords. Matched strings are excluded from file evidence. Filenames, imported metadata, configured keywords and notes can still disclose private information.

**Settings → Edit policy** controls a bounded list of suffixes and keywords, an optional workday window in a fixed UTC offset, burst thresholds, department eligibility for app requests, version capture, local sync and summary cadence. Defaults use UTC+05:30 and 09:00 to 18:00. After-hours checks start disabled. Clock time records when a scan observed the change. A policy change can cause reclassification.

## Excerpt and secret review

**Run lab → Run exposure drill** adds one protected memo and one external draft. The draft contains a changed passage and a nonfunctional test key. The app registers both hashes as lab examples before writing the files. The external case should include VS-13, VS-14 and the sensitive-location rule. A protected memo can have its own case. These files remain in their lab folders.

VS-13 reads supported extracted text in the two local folders. It compares protected files classified Confidential or Restricted with external files in the same scope. Exact sensitive copies use VS-08. The first pass samples up to 768 words in the first 64 KiB, using Unicode NFKC normalization and case folding. For longer documents without a first-pass match it also compares samples from an 8 KiB middle window and a 16 KiB end window, up to 768 words per window. Each distinct five-word group is hashed with a process-only random key. Each comparison needs at least eight distinct shared groups covering 40% of the smaller set. The evidence includes the strongest match within the selected pass, the smaller-set percentage and a short protected-file fingerprint. Additional window matches identify the contributing regions. Only the underlying content rules set the classification.

Matching language can come from common templates. Short extracts, reordered text, later pages, scans and unsupported formats may be missed. Review the underlying files privately. A match cannot establish an external transfer, its direction or a person's intent.

VS-14 looks for selected assignments and headers in supported text. It skips some common placeholders. The app never tests a credential against a service. Alert reasons record fixed categories, with no matching value. An original document in the source directory and an encrypted protected version can still contain the original bytes. Keep secrets out of filenames, notes, policy keywords and exports. If exposure is confirmed, use the issuing service to revoke or rotate the credential and review its usage.

## Security health and case PDFs

The administrator's **Security health** view runs ten checks. It shows local scan freshness, two types of active exposure findings, encrypted versions, sensitive file write permissions, text coverage, audit verification, account MFA, delivery errors and other file alerts. Pending checks indicate missing evidence. The count measures completed local checks. It cannot establish organization-wide coverage. Audit and notification status apply to the console. File alerts and file inventories exclude lab examples. Delivery errors cover the prior 24 hours. Zero errors can also mean no provider was configured.

**Cases → Download evidence PDF** is available to administrators and analysts. Each new or updated set of linked findings refreshes a one-page PDF in the database. The cache holds up to 200 case IDs. Older and pre-upgrade summaries can be rebuilt on demand from the retained findings. The export rechecks the snapshot against current records, including after a rollback. It includes scope, current state, rule weights, up to three reasons, the latest seven linked findings in chronological order, and review steps. The score indicates review priority. The PDF is a summary, without a digital signature or independent proof of custody. Downloads create a local PDF and an audit event. Filenames, hashes, matched strings, free-form descriptions and reviewer notes are excluded from this PDF.

## File handling

- **Files → Request transfer** queues a copy to the local external sandbox. Restricted requests default to blocked. Others require an administrator decision in Approvals. The digest and current policy are checked before copying. The destination is a fresh file. This is an in-app review exercise. An administrator can approve a request from the same account by default. Enable independent review under Coverage → Controls to reject self-approval and use an analyst to submit the request.
- **Files → Isolate file** requires a separate confirmation. The selected protected file is versioned and moved into a private holdings folder. Its original path disappears. A release creates a separate verified copy in the restored folder and retains the held file. Use this only on disposable lab files and pause concurrent edits first. It does not invalidate already open handles or isolate a process.
- **Recovery** distinguishes metadata baselines from encrypted content versions. A baseline stores hashes, mode, owner and group identifiers. It does not store ACLs or restore content. Versions are retained once per relative path and distinct fingerprint. The latest 200 versions are displayed. Recovery writes a fresh file with private permissions and verifies the hash. It does not overwrite the live file or reinstate metadata.
- Version history stops adding new versions at 128 MiB of encrypted content or 2,000 versions. A warning appears when capture fails. There is no automatic purge. The database, reports, isolated documents and audit history need disk and retention management. Turning off version capture does not erase existing versions.
- **Settings → Create decoy** adds one synthetic marker. Changing or removing it in My sandbox can trigger a critical notification if the operator explicitly configured a provider. Lab examples never submit alerts.

## Identities

The `local-admin` terminal code is valid once, for ten minutes. A successful sign-in consumes it after any required authenticator check. Press Enter on a blank line in the foreground Kali server terminal to replace the unused code or issue a fresh one. Existing sessions keep their original expiry. If terminal input was redirected, stop and relaunch in a private terminal. Do not send or record private codes. Analyst and viewer codes have their own lifetimes. Session tokens expire after one hour and remain in browser session storage. The sign-in limiter allows eight rejected attempts per minute across this console.

| Role | Permissions |
|---|---|
| Admin | Local configuration, accounts, transfers, recovery, imports, reports and review |
| Analyst | Review, case notes, report exports, audit and signal views, eligible transfer requests |
| Viewer | Read-only file and finding metadata, own authenticator setup and manual sample classification |

Admin creates analyst or viewer codes under Settings. The random account code is shown once. Disable an account to revoke sessions. A new account needs a fresh name. Department labels limit analyst transfer requests only. These labels do not partition all data. Everyone using the same OS account or private browser profile may have broader access.

To turn on MFA, open Settings, select **Set up authenticator**, save a private recovery copy of the seed, enroll the manual secret with a TOTP app using six digits and 30-second steps, then confirm. Keep the system clock synchronized. Use the next code when signing back in. There is no managed recovery service or reset backdoor.

## Local sources

**Signals → Edit policy → Sync TraceForge and Cyber Sentinel X local data read-only** enables the local bridge. Source files must be regular, owned by the current user and located within the project parent such as the parent of this checkout. Links are rejected. Discovery checks specific locations, with no host-wide search.

| Project | Locations or optional environment setting |
|---|---|
| TraceForge | Sibling directory TraceForge, traceforge, TraceForge-main or trace-forge. Looks for alerts.jsonl in the top level, output or reports. VSX_TRACE_PATH may specify its absolute file. |
| Cyber Sentinel X | Sibling cyber-sentinel/cyber-sentinel-x or cyber-sentinel-x, then data/cyber_sentinel_x.db. VSX_SENTINEL_DB may specify the absolute SQLite path. |

The bridge reads the last 256 KiB and up to 500 recent TraceForge alerts, or the latest 300 rows from the supported Cyber Sentinel X alerts table. The read-only SQLite query selects a limited field set. Changes are checked about every six seconds. Data is normalized and duplicates are suppressed. Historical records already imported stay in the database after sync is turned off. This is a recent-data adapter, so bursts larger than a batch may be missed.

Use **Signals → Import events** for JSON or JSON Lines up to 256 KiB and 500 rows. Alternatively, place an approved export in `sandbox/feeds/` named traceforge.jsonl, sentinel.jsonl, audit.jsonl or cloud.jsonl. Feed files are watched by the local service. The envelope can be a list, a single object or an object with alerts, incidents or events. Normalize endpoint or cloud audit records to the following structure using the real evidence available. Omit unknown fields.

```json
{"timestamp":"2026-12-12T12:00:00Z","event_type":"Access denied","severity":"MEDIUM","source_ip":"192.0.2.20","hostname":"training-host","username":"demo","process":"example","simulated":true}
```

Known simulated records are excluded. Use UTC timestamps. A valid SHA-256 may be supplied as sha256, and path_id can be a 12 to 64 digit hexadecimal pseudonym. Raw messages are discarded. Event kinds and titles remain visible, so sanitize exports. An unknown user is never inferred from file ownership.

**Cases** shows potential relationships through matching host or digest and time, with additional leads from a shared IP. **Signals** shows links within ten minutes and active-hour behaviour by reported host and user. The latest 1,200 events supply the model, up to 40 account groups. The statistical check needs six prior active hours. A small deterministic one-feature isolation forest uses 32 trees and requires 24 prior active hours with varying event counts. It is experimental. Anomaly and risk values are review signals and have no validated production accuracy. An ordinary authorization log explains more than a raw score.

## Removable devices and other computers

Linux block-device observations come from guest-visible sysfs entries. Guest visibility depends on the VM. A device may only be visible to the Windows host. Connections and disconnections are recorded without opening the device or mounting a filesystem.

1. Select **Devices → Pair endpoint** and create a unique name. Save the displayed secret privately. Select **Get exporter** to obtain the Python 3.10+ script. Move it to the authorized Windows or Linux test device.
2. Select a test folder. Run this example on that device using the matching name. The secret is entered at a private prompt.

```bash
python VaultSense_Endpoint.py --host lab01 --folder ./demo --output lab01.vsx.json
```

3. Manually import the snapshot, or deliver it to `sandbox/feeds/lab01.vsx.json` using an authorized transfer method under your control. For recurring checks, add `--watch 60` to the exporter command. The exporter updates its own new output while open. Ctrl+C stops the loop. Start with a fresh filename or archive the previous snapshot before restarting.
4. The exporter reads eligible top-level files only, up to 300 entries, 4 MiB per file and 64 MiB total. It exports signed hashes and pseudonymous names. A pairing secret grants the ability to sign snapshots. Store it securely. `--removable` is an operator-supplied source label for a selected removable test folder. The console checks the signature and increasing sequence numbers. New matches against current sensitive protected fingerprints appear under Signals. No direct network transport or remote execution is included.

## Optional outbound alerts

All channels are off by default. Only an authorized operator should enable them. Set the required environment variables privately before launching the server. Use approved test recipients. Do not include secrets in source, shell history, screenshots or chat. Provider charges can apply.

| Destination | Settings |
|---|---|
| Email | VSX_EMAIL=ON, VSX_SMTP_HOST, VSX_SMTP_USER, VSX_SMTP_PASSWORD, VSX_EMAIL_TO. Optional VSX_SMTP_FROM and VSX_SMTP_PORT. SMTP over TLS defaults to port 465. |
| Telegram | VSX_TELEGRAM=ON, VSX_BOT_TOKEN, VSX_CHAT_ID |
| Twilio voice | VSX_VOICE=ON, VSX_TWILIO_SID, VSX_TWILIO_TOKEN, VSX_CALL_FROM and VSX_CALL_TO in international format |

Notifications contain only a case or review item ID, a severity and a generic prompt. New review items also need the review notification control enabled. High or critical sandbox findings can queue email and Telegram. Voice is limited to critical findings. The queue suppresses duplicate case, channel and priority combinations. Each new review item has at most one notification per configured channel. Caps per ten minutes are one voice attempt and six per other channel. Closed or rate-limited items can be skipped. A submitted request does not prove delivery. Failures are recorded without provider secrets. Retry in Live monitor requires an explicit administrator decision.

## Scope, performance and reporting

The scanner walks eight nested levels, at most 900 entries, 300 eligible files, 4 MiB per file and 64 MiB combined. Symlinks, multiple hard links, special files and unstable entries are skipped. Partial coverage pauses deletion inference and baseline comparison. Watchdog triggers top-level checks where available. Polling runs roughly every four seconds, with a forced rehash about once a minute. Changes that happen between scans can be missed. File contents from PDFs are sampled from the first 30 pages using Poppler when available, with a bundled offline Python fallback. Scanned images, unsupported formats and unreadable documents receive hashes. OCR requires explicit page selection in Live monitor. Macro execution and generic archive extraction are excluded. Use trusted, non-malicious test files.

CSV and JSON include paths and fingerprints from the selected scope. Views cap the event and finding lists at 200 each. PDF summaries omit paths, identities, note contents and fingerprints. A daily, Monday or first-of-month selection generates the corresponding rolling 1, 7 or 30-day sandbox report in SQLite while the console runs on the due UTC day. There is no catch-up when the service was stopped for the entire day.

The audit HMAC covers console action records. Verify detects changed entries or mismatched row counts. It does not protect file content directly, prevent deletion of a matching tail of both tables, or resist rollback of the full local database. Independent off-host records and backup recovery testing are needed before a real deployment.


## Coverage and review controls

The **Coverage** page counts the latest version for each current file inventoried under `sandbox/protected` in My sandbox. External staging, the labelled payroll exercise and deleted versions do not enter this denominator. A partial scan can omit files. Investigate its warnings separately. With no eligible files the percentage is blank.

- **Saved** means the database has encrypted content for that path and SHA-256.
- **Verified** means that the stored version passed AES-GCM authentication and its size and SHA-256 matched in the last 24 hours. Startup checks the current set. While running, background checks process up to 12 due items per cycle. **Verify now** reruns the check immediately. The result is evidence of the last test.
- **Hash only** describes content inspection. Readable PDF text is sampled on the first 30 pages. Image-only scans, unsupported formats and some protected documents may only be hashed. A hash-only file can still have a verified version. Forced rescans rehash the file and reuse successful classifications only when path, digest and keyword policy agree.
- **Review queue** groups observations from version authentication failures, audit checks, signed device snapshots, supplied mail, removable media, imported endpoint or cloud evidence and behaviour scores of at least 50. Source-specific keys suppress duplicate observations. Repeated identical observations may remain associated with an earlier decision. Manually reopen the review when needed. Up to 100 recent items appear with active items first. Each item has its latest note and reviewer, with decision events in the audit log. The queue is separate from file cases.
- **Copy guard** limits ordinary copying from selected evidence tables and detail views in this interface. It starts enabled. It cannot control external applications, screenshots, report copies or other browsers.

### Mail and cloud evidence

Enable mail review in **Coverage → Controls**. Wait for the next background cycle to create the private folder `sandbox/feeds/mail`. Supply approved .eml samples there. Only attachments with a filename or attachment disposition are inspected. The original mail file remains where you placed it. The service records hashes, counts and redacted findings. It does not connect to a mailbox or keep a second copy of the mail body. Up to 60 directory entries, 3 changed messages per cycle, 4 MiB per message, 60 MIME parts and 8 attachments per message are examined. Identical messages are deduplicated by their bytes. Previously processed messages are not automatically reclassified after a policy change.

Cloud and endpoint observations come from supplied records in Signals or the local feeds folder. A review item for a matching fingerprint requires a current sensitive protected digest and a matching SHA-256 in a recent export. At most 200 recent events are considered for this comparison on a pass. There is no direct scan of online drives, provider accounts or network uploads.

### USB and endpoint reports

The Devices screen uses guest-visible Linux storage metadata. A per-installation HMAC of model and serial provides a local device ID when available. A device without a stable serial remains unidentified. Approve and revoke record an administrator's decision in this console. The OS keeps control of actual access. A device ID may be spoofed or reused.

Optional **Review files** checks only the direct contents of a directory named `VaultSense-Review` on already mounted, eligible removable volumes under `/media`, `/mnt` or `/run/media`. The app never mounts or writes to a USB volume. It compares SHA-256 against current sensitive sandbox fingerprints. The limits are 80 direct entries, 4 MiB per file and 16 MiB per folder. Hardware visibility, filesystem type and guest permissions affect results. A VirtualBox shared folder does not stand in for a physical USB device. An unavailable inventory is reported separately.

**Endpoint freshness** compares local receipt time and the signed snapshot time. The default age threshold is 15 minutes. A missing first receipt shows Waiting. An old report shows Stale. A clock over five minutes ahead shows Clock. A snapshot with skipped files shows Partial when otherwise current. A signed inventory is point-in-time evidence. It cannot identify a person who copied a file.

### PDF marking

In **Files**, select a protected PDF and choose **Watermark copy**. The task runs in a time-limited local process. It supports eligible unencrypted PDFs with up to 30 pages and a 4 MiB output limit. The app verifies that the generated ID can be extracted from every output page. Check the visual result before using the copy. Some annotations, forms and links may be removed and source signatures do not carry over. A watermark does not sanitize an untrusted document.

The new plaintext copy is stored in `sandbox/marked`. Use **Coverage → Look up ID** to retrieve the recorded source, issuing account and creation time. Observing an identical marked copy in `sandbox/external` opens a review. Editing or re-encoding that copy changes its digest. A visible ID alone does not prove authorship or who transmitted a copy.

### Group recovery and portable backup

1. Choose **Recovery → Current files** or use the selected saved baseline. A baseline can recover old bytes only if matching encrypted versions exist for every listed path. A scan gap, missing version or authentication error stops the operation. Limits are 300 files, 4 MiB per file and 64 MiB total.
2. **Test recovery** checks every selected version in memory. **Restore copies** writes plaintext into a new private directory under `sandbox/restored`. Names are indexed and flattened. The accompanying private `inventory.json` maps output names to original relative paths. Live files stay in place.
3. **Export bundle** uses a new 14–256 character passphrase and a fresh salt with scrypt and AES-GCM. It writes an encrypted manifest and file records, then reads the archive back to verify each digest. It does not save the passphrase. Keep the passphrase separately. Transfer the resulting `.vsxb` file to private independent storage. A bundle holds selected file contents and inventory only. Keep the project database and matching master key separately for full project recovery.
4. Recover on a trusted machine with Python 3.10 or later and the cryptography package. Copy `vaultsense_v23/rescue.py` from the verified release. The utility prompts for the passphrase privately. Substitute actual paths and an existing private destination directory.

```bash
python3 -I -B rescue.py /private/backup.vsxb --restore-to /private/recovery
```

Omit `--restore-to` to verify only. Full authentication precedes output. A successful restore creates a new uniquely named subdirectory. Check the manifest and restored files before returning any copy to use. No automatic replacement of live material occurs.

## Troubleshooting

| Observation | Next step |
|---|---|
| A VaultSense X session is already using this project | Stop the existing foreground process with Ctrl+C and wait for shutdown. Keep the lock mechanism in place. |
| ZIP verification failed | Check the download and exact filename against the release hash. Never run a different file under the expected name. |
| Existing extension differs | Preserve the installed directory and compare your changes with the package. A source mismatch stops installation. |
| Incorrect master key or failed verification | Retain the database, backups and key together. Investigate with a separate copy. Never delete or regenerate a key to dismiss the error. |
| Missing PDF text | Try a trusted text-based PDF. Check the file size, page count, encryption, scan warnings and parser support. For a trusted image-only page, use Live monitor → Image & PDF. |
| Removable inventory unavailable | Check guest visibility in Kali. The local file monitor can still run independently of that optional data source. |
