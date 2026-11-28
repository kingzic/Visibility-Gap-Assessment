# Wazuh SIEM Visibility Gap Assessment

### Consolidated Windows Sysmon and Kali Linux auditd Findings

**Assessment Date:** October 2026

---

## Assessment Purpose

This report consolidates two endpoint visibility tests. It distinguishes telemetry captured on an endpoint from events that generated actionable alerts in Wazuh. The findings and limitations are retained from the two original reports.

### Summary of Observed Outcomes

- **Windows:** Sysmon captured enriched `cipher.exe` process events locally, while a separate Sysmon event proved the Wazuh alerting pipeline worked. No `cipher.exe`-specific Wazuh alert was evidenced.
- **Linux:** auditd events reached Wazuh and confirmed ingestion, but evidence of a file-watch alert for the tested systemd service creation was not captured. Sudo and journald provided the clearest observed details of the initial action.

---

## 1. Windows Endpoint: Sysmon Visibility

**Scenario 1:** Suspicious PowerShell Usage (`cipher.exe`)

**Comparison:** Default Configuration vs. Sysmon Installed

### Objective

Determine how much visibility the Wazuh agent on the Windows endpoint provides into suspicious PowerShell usage (PowerShell launching `cipher.exe`), comparing results captured before Sysmon was installed against results captured after Sysmon was installed and correctly configured.

### Scope

- **Endpoint:** Windows (agent name: `Zic_windows`)
- **Test action:** PowerShell launching `cipher.exe`
- Evidence drawn from both the Wazuh dashboard and the host's local Sysmon event log, to separate "Sysmon captured it" from "Wazuh alerted on it."

### Part 1: Before Sysmon Installation

With only native Windows Security auditing active, PowerShell launching `cipher.exe` was detected, but with minimal detail.

#### Before-Sysmon Findings

- `cipher.exe` execution was captured via Event ID `4688` (native Windows Security auditing), decoded as a generic process-creation event.
- Fields present: command line, parent process name, subject user. No file hash, no process integrity level, no MITRE ATT&CK tagging.
- The alert gives no indication this specific action (`cipher.exe`, commonly associated with anti-forensic evidence wiping) is noteworthy; it looks identical to any other process launch.

### Part 2: After Sysmon Installation

Sysmon was installed, the `Microsoft-Windows-Sysmon/Operational` channel was added to the Wazuh agent configuration, and the agent was restarted.

#### Confirmed: Sysmon Captures Full Enrichment Locally

Querying the host's own Sysmon event log directly confirms Sysmon is logging `cipher.exe` with full detail, independent of Wazuh.

#### Confirmed: Sysmon-Enriched Alerts Do Reach Wazuh

Separate test processes that matched a named Sysmon detection rule confirm the full pipeline is functioning, with hashes and MITRE tagging intact.

**Telemetry pipeline:**

`Sysmon → Wazuh Agent → Wazuh Manager → Alert`

#### Important Distinction: cipher.exe Specifically Has Not Produced a Wazuh Alert

Despite Sysmon logging `cipher.exe` fully, no corresponding alert for it has appeared in the Wazuh dashboard under the Sysmon channel.

This is consistent with how Wazuh's Sysmon ruleset works: it fires on events matching specific, named detection patterns (e.g., Application Shimming, Lateral Tool Transfer), not on every process creation.

Plain `cipher.exe` execution does not currently match any such rule in the tested configuration, so while it is captured at the source, it does not surface as a distinct alert.

#### Secondary Finding: Sysmon Log Retention

A separate issue was identified during testing: the Sysmon Operational log's default maximum size caused an earlier `cipher.exe` event to be overwritten before it could be reviewed.

The log size was subsequently increased to **100 MB** to prevent recurrence. This is a retention gap distinct from the rule-coverage gap above.

### Visibility Gap Analysis

#### Comparison Table

| Item | Before Sysmon | After Sysmon | Gap |
| --- | --- | --- | --- |
| `cipher.exe` detection | Generic process-creation alert (rule `67027`); no hash, no MITRE tag. | Logged locally by Sysmon with full enrichment, but no matching Wazuh alert rule exists for it in the tested configuration. | No dedicated, MITRE-tagged alert for `cipher.exe` specifically. |
| Enrichment pipeline (general) | N/A; not installed. | Confirmed working end-to-end for processes matching a named rule (`sdbinst.exe`, rule `92058`). | Coverage is rule-dependent, not universal; uncommon or unflagged binaries pass through unalerted. |
| Log retention | N/A. | Default Sysmon log size caused an earlier event to be overwritten before review. | Required manual increase of Operational log size. |

#### Still Unseen, Even After Sysmon

- No Wazuh alert specific to `cipher.exe`, despite the binary being a known anti-forensic/evidence-wiping tool.
- No confirmation yet of whether unmatched Sysmon events (like `cipher.exe`) reach the manager's raw archive at all; this requires `logall_json` to be enabled and checked.
- Detection coverage depends on Wazuh's existing Sysmon ruleset; any technique or binary without a matching rule will be logged but not alerted, regardless of Sysmon being installed and working correctly.

### Conclusion

Sysmon installation measurably improved the depth of data available, confirmed via direct host-level evidence and via Wazuh-side alerts for other processes, including hashes, integrity levels, full parent-process chains, and MITRE ATT&CK tagging.

However, for the specific `cipher.exe` test case, this enrichment has not yet translated into a visible Wazuh alert, because no existing rule in the tested configuration targets that specific behavior.

This distinguishes two separate capabilities:

- **Sysmon's ability to capture rich data:** Proven.
- **Wazuh's rule coverage for turning that data into an alert:** Incomplete for this test case.

### Recommended Next Steps

- Write or enable a custom Wazuh rule that flags `cipher.exe` execution specifically, given its association with anti-forensic activity (`T1070`; Indicator Removal).
- Temporarily enable `logall_json` on the manager to confirm whether unmatched Sysmon events (like `cipher.exe`) are reaching the archive even without triggering an alert.
- Review the full Sysmon ruleset shipped with Wazuh to identify other common attacker techniques that may similarly be logged but not alerted.

---

## 2. Linux Endpoint: auditd Visibility

**Scenario 2:** Unauthorized Service Installation (Kali Linux)

**Comparison:** Default Configuration vs. auditd Installed

### Objective

Determine how much visibility the Wazuh agent on the Kali Linux endpoint provides into unauthorized service installation, comparing results captured before auditd was installed against results captured after auditd was installed, using the same test action: creating and enabling a suspicious systemd service (`labtest.service`).

### Scope

- **Endpoint:** Kali Linux.
- **Test action:** A service unit file written to `/etc/systemd/system/`, followed by `systemctl daemon-reload` and `systemctl enable --now`.
- **Important note on agent identity:** The Wazuh agent on this host was uninstalled and reinstalled between the "before" and "after" tests to resolve an unrelated configuration issue. This is the same physical Kali machine throughout; only the agent registration changed, from agent ID `002` (`kali`) in the before test, to agent ID `003` (`Zic_Linux`) in the after test.

### Part 1: Before auditd Installation

The test service was created, reloaded, and enabled using three separate sudo-invoked commands.

Default logging (PAM + sudo, read from journald) was the only source active at this point; auditd was not yet installed.

#### What Was Actually Visible: The Full Command, Including File Contents

Because the service file was created through a single sudo-wrapped command, Linux's own sudo logging, independent of auditd, captured the entire command line verbatim, including the full contents of the malicious unit file.

#### Before-auditd Findings

- All three actions (create file, daemon-reload, enable service) were captured, each as a generic "Successful sudo to ROOT executed" alert (rule `5402`).
- Full command content, including the entire service file body, was visible, but only because the action was run through a single sudo invocation. This is sudo's own logging behavior, not a Wazuh or auditd feature.
- No alert was specific to "a service was created" or "a persistence mechanism was installed"; all three actions use the same generic sudo rule.
- No confirmation that the file was actually written as intended (no hash, no file integrity check at that moment).
- No process lineage (parent process, PID chain) was captured.
- This visibility would not exist if the same actions were run without wrapping them in sudo (e.g., from an already-elevated shell, or via a script executed by another process); it is a fragile, incidental source of detail rather than a deliberate detection capability.

### Part 2: After auditd Installation

auditd was installed and configured with `execve` and file-watch rules, and its log (`/var/log/audit/audit.log`) was added to the Wazuh agent configuration.

The agent was reinstalled during this process, so this phase reports under agent ID `003` (`Zic_Linux`).

#### Important Distinction

The captured alert (type `CONFIG_CHANGE`, key `systemd_unit_write`) is auditd logging that a monitoring rule was loaded (via `auditctl`/`augenrules`); it is proof the pipeline works, not a detection of the suspicious service file itself.

No `PATH`/`SYSCALL`-type alert tied to the actual creation of a new file under `/etc/systemd/system/` appears in the evidence captured so far.

#### After-auditd Findings

- **Confirmed:** Wazuh can now decode native auditd log entries (`decoder.name: auditd`), which it could not do before installation.
- **Not yet confirmed:** An alert generated by the file-watch rule actually firing on a new service file being written. The only auditd-sourced alert captured relates to auditd's own rule configuration, not the target file-write event.
- The sudo-logged visibility from Part 1 (full command content) continues to exist in parallel and is not replaced by auditd; the two sources are complementary.

### Visibility Gap Analysis

#### Comparison Table

| Item | Before auditd | After auditd | Gap |
| --- | --- | --- | --- |
| Service file creation | Captured incidentally via sudo/journald (rule `5402`); full command and file content visible. | auditd pipeline confirmed working, but no file-watch alert captured for this specific action yet. | No dedicated, reliable "file written to systemd directory" alert in either phase. |
| Service enable / daemon-reload | Captured via sudo/journald, generic rule `5402`. | Not re-tested after auditd installation. | No service-specific or persistence-specific (MITRE-tagged) rule for these actions. |
| auditd telemetry | N/A; not installed. | Confirmed functional (rule `80705`, decoder: `auditd`) but only for its own configuration events. | The intended file-write detection event has not yet been evidenced. |

#### Still Unseen, Even After auditd

- No alert tied directly to the file-write itself (a `PATH`/`SYSCALL` record for the new service file); only auditd's own rule-loading activity has been captured so far.
- No File Integrity Monitoring (FIM) confirmation or hash of the written service file.
- No process lineage or parent-process chain, comparable to what Sysmon provides on Windows.
- No network-level confirmation of any listener the service might start (bind/connect evidence).
- No MITRE ATT&CK tagging on the auditd-sourced alerts, unlike the native sudo rule `5402`, which already carries `T1548.003`.

### Conclusion

auditd installation measurably improved Wazuh's ability to read native Linux audit data (confirmed via the auditd decoder and rule `80705`), but the specific evidence captured so far proves the pipeline works, not that it detects the intended unauthorized-service scenario.

The most complete evidence of the actual attack action (the full file-write command) still comes from sudo/journald logging, which exists independently of auditd and was present even before auditd was installed.

---

## 3. Challenges Faced

The main difficulties were in separating what a tool captured from what Wazuh alerted on, and in keeping the evidence consistent across the two endpoints.

### 3.1 Captured Versus Alerted

Sysmon recorded `cipher.exe` in full, but no Wazuh alert appeared for it.

The dashboard alone would have suggested nothing was seen, so the host's own Sysmon log had to be queried directly alongside Wazuh.

### 3.2 Rule Coverage

Wazuh's Sysmon rules fire on named patterns, so a plain `cipher.exe` launch produced no alert.

Whether unmatched Sysmon events reach the raw archive could not be checked because `logall_json` was not enabled.

### 3.3 Sysmon Log Overwritten

The default maximum size of the Sysmon Operational log caused an earlier `cipher.exe` event to be overwritten before it was reviewed.

The log size was raised to **100 MB**.

### 3.4 Agent Reinstall on Kali

The Wazuh agent was uninstalled and reinstalled to fix an unrelated configuration issue, so the before test is under agent `002` (`kali`) and the after test under agent `003` (`Zic_Linux`).

It is one machine with two agent identities, so evidence has to be searched under both.

### 3.5 auditd File-Watch Alert Not Captured

Only auditd configuration-change alerts (rule `80705`) were evidenced, not an alert for the service file being written.

The intended detection remains unproven, which is why the re-run is a priority action.

### 3.6 Sudo Logging Hid the Gap

Before auditd, the full command and unit file contents were visible only because the action was wrapped in a single sudo call.

That made it harder to judge what auditd itself added, and the same detail would not exist for an action run any other way.

### 3.7 Different Times in Different Places

Local logs, Wazuh's stored UTC timestamps and the dashboard's local time all differ, so events were matched using the Wazuh timestamps instead of local log times.

### 3.8 Separate Runs for Before and After

On Windows, the native event and the Sysmon event come from separate `cipher.exe` executions about 18 minutes apart, so the comparison is between equivalent actions and not one event seen two ways.

---

## 4. Consolidated Findings

Across both endpoints, installation of additional telemetry tools improved observable event detail or demonstrated successful ingestion.

Neither test established a dedicated Wazuh alert for its exact target behavior.

The Windows finding concerns alert rule coverage despite rich local events; the Linux finding concerns the absence of demonstrated file-write detection despite confirmed auditd ingestion.

---

## 5. Priority Validation Actions

### Windows Endpoint

- Validate receipt of unmatched Sysmon events in the raw Wazuh archive.
- Test a targeted `cipher.exe` detection rule.

### Linux Endpoint

- Repeat the systemd unit write with the auditd file watch active.
- Verify `PATH`/`SYSCALL` events.
- Add File Integrity Monitoring (FIM) for the unit directory.

### Both Endpoints

- Validate detection rules against the exact test actions.
- Document observed alert identifiers, event details, and any missing coverage.

---
