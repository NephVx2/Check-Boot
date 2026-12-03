# Check-Boot

🇫🇷 [Version française](README_FRENCH.md)

**Author:** Nephren ([github.com/NephVx2](https://github.com/NephVx2))
**Version:** 7.0.4
**Compatible:** Windows 10/11 — UEFI / Legacy BIOS — GPT / MBR — Windows PowerShell 5.1 and PowerShell 7
**Validated on:** Windows 11 (build 26200), UEFI + GPT, French-language install, with both Windows PowerShell 5.1 and PowerShell 7. Legacy BIOS, virtual machines, other Windows languages and Windows 10 are covered by the script's logic and its `-SelfTest`, but have not been run on real machines yet.

---

## Table of contents

- [Overview](#overview)
- [Screenshots](#screenshots)
- [What's new in v7](#whats-new-in-v7)
- [What it checks](#what-it-checks)
- [Requirements](#requirements)
- [First run (step by step)](#first-run-step-by-step)
- [Usage](#usage)
- [Understanding the results and the score](#understanding-the-results-and-the-score)
- [Reports generated](#reports-generated)
- [Known limits](#known-limits)
- [Why it's useful](#why-its-useful)

---

## Overview

Check-Boot is a read-only PowerShell diagnostic script that audits the entire Windows startup chain in one run: firmware, BCD, Secure Boot (including the 2023 certificate chain), TPM, the real EFI System Partition and its boot files, drivers loaded at boot, BitLocker, WinRE, the Recovery partition, disk health, system-image integrity, and the boot event log.

Boot problems are usually invisible until the day Windows won't start — by then it's too late to gather diagnostics. This script is meant to be run *before* that happens: on a healthy machine, it establishes a baseline (hashes of `winload.efi` and of the ESP's `bootmgfw.efi`, DBX size/hash/entry count, score history) and flags anything that looks abnormal, drifted, or misconfigured — so an actual boot failure later on is faster to diagnose, or never happens at all.

It never modifies the boot configuration, the firmware variables or any Windows setting. The only files it writes are its own reports and its baseline.

A core rule of v7: **an `OK` is only printed when the property was actually verified.** When a check cannot be performed, the row says `Not verified - <reason>` (status `INFO`) and is counted separately in the summary.

---

## Screenshots

<p align="center">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Boot/main/screenshots/01-banner-sysinfo.png" width="49%">
  <img src="https://raw.githubusercontent.com/NephVx2/Check-Boot/main/screenshots/04-banner-html.png" width="49%">
</p>

More screenshots (Secure Boot section, the final "Audit Complete" summary, the detailed HTML results table, a flagged Boot Log warning) are in the [screenshots folder](https://github.com/NephVx2/Check-Boot/tree/main/screenshots).

---

## What's new in v7

v7 comes from an evidence-based audit of v6.1 (every item was proven from the code and from real reports). The full list is in the script header; the main changes:

- **The real ESP is checked.** `bootmgfw.efi` is read on the EFI System Partition itself (through its volume path, no mounting). v6.x hashed the copy in `C:\Windows\Boot\EFI`, which is a different file once the 2023-signed boot manager is deployed.
- **2023 Secure Boot chain.** Windows UEFI CA 2023 in DB, KEK 2K CA 2023, the servicing status, and the certificate embedded in the ESP boot manager. The old "BlackLotus protection: OK" (which only meant "Secure Boot on and DBX present") is gone; the revocation of the 2011 CA is explicitly reported as *not verified*.
- **Honest scoring.** Blocking findings cap the score at 49 (CRITICAL), any error caps it at 79, and a single cause no longer costs several penalties. The unused "weight" column is removed. **Scores from v6.x are not comparable**; the trend restarts at the second complete run.
- **Language-tolerant parsing.** `sfc`/`dism` output is matched after removing accents and typographic apostrophes, with `CBS.log` as a language-independent second source. WinRE is read from `ReAgent.xml`, the boot order from `bcdedit` GUIDs and literal paths.
- **Fewer false alarms.** Unknown disk health is `INFO` (not an error), an unreadable ESP volume is `INFO` (not "0 MB"), hash drift is a warning only when nothing explains it, an unencrypted drive is `INFO`, fast startup is `INFO`, a stale Linux firmware entry is not reported as a Linux installation.
- **Safer baseline.** Atomic write, `.bak` copy, corruption reported, previous values kept when a check could not run, history extended only by complete runs.
- **Unattended-friendly.** Non-interactive runs never wait on a prompt, `-Silent` shows no toast, and `-Category` really skips the slow checks it does not need.

---

## What it checks

| Category | What it looks at |
|---|---|
| System | Windows version/build, last boot time and uptime, baseline status |
| Firmware | UEFI vs Legacy BIOS (via `GetFirmwareType`) |
| Disk | System partition style (GPT/MBR) |
| BCD | `bcdedit` accessibility, Boot Manager presence, loader type consistent with the firmware, number of loader entries and BCD objects (heuristic thresholds) |
| Secure Boot | Enabled / disabled / Setup Mode / not supported |
| TPM | Presence, specification version (from `Win32_Tpm`), enabled and activated state |
| EFI | ESP of the system disk and its free space; `bootmgfw.efi` on the ESP (SHA256, signature, embedded signer) compared with the Windows source copy; `winload.efi` (SHA256, signature); drift against the baseline |
| Legacy BIOS | `winload.exe` presence (non-UEFI systems) |
| Secure Boot Keys | PK, DB, KEK, DBX (size, SHA256, parsed entry count, regression detection), presence of the 2023 certificates |
| Security | 2023 Secure Boot certificate chain, PCA 2011 revocation (reported as not verified), VBS, HVCI |
| Boot Drivers | Signatures of boot-start and system-start drivers, with coverage (checked / unresolved) and classes (unsigned, modified, untrusted chain, not verifiable) |
| Fast Boot | Fast startup state (informational) |
| BitLocker | Protection on the system drive: on / not enabled / suspended |
| WinRE | Recovery environment state, read from `ReAgent.xml` |
| Recovery | Recovery partition referenced by WinRE (matched by GUID or by disk + offset) |
| SMART | Health of every physical disk, plus wear / temperature / uncorrected errors for the boot disk |
| System Integrity | `SFC /verifyonly` and `DISM CheckHealth`; `DISM ScanHealth` with `-DeepScan` or when SFC reports corruption |
| Boot Order | Windows Boot Manager position in the firmware boot order, `{bootmgr}` path |
| Dual Boot | Linux firmware entries (and whether their files exist on the ESP) and Linux partitions on internal disks |
| Hackintosh | OpenCore / Clover firmware entries |
| Win11 Compatibility | Whether the boot layout is UEFI + GPT (TPM and Secure Boot are reported in their own categories) |
| Boot Log | Recent Kernel-Boot errors (7 days), unplanned shutdowns (Event ID 41, 30 days), bugchecks (Event ID 1001, 30 days) |

Every check has a status: `OK`, `WARNING`, `ERROR`, or `INFO` (informational, or *not verified*).

---

## Requirements

- Windows 10 or 11
- Administrator rights. The script relaunches itself through a UAC prompt, with the same PowerShell engine, if started from a non-elevated session. It must be run from a saved `.ps1` file for this to work.

---

## First run (step by step)

1. Copy `Check-Boot.ps1` to the target machine.

2. Open PowerShell (elevation isn't required to launch it — the script self-elevates via a UAC prompt on its own). Go to the folder that contains the script (adjust the path; keep the quotes if it contains spaces):

   ```powershell
   cd "$HOME\Downloads"
   ```

3. **Unblock the script** if you downloaded it from the Internet. Windows flags downloaded files, and PowerShell's execution policy (`RemoteSigned`, for example) refuses to run a flagged script. From the script's folder:

   ```powershell
   Unblock-File .\Check-Boot.ps1
   ```

   If PowerShell says instead that running scripts is disabled on this system (the Windows default policy is `Restricted`), allow scripts for the current account first (the change applies to this account only, not to the whole machine):

   ```powershell
   Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
   ```

   Still blocked? See the [step-by-step guide](https://github.com/NephVx2/Script-blocked-Look-at-this).

4. First run the self-test — it needs no elevation, writes no report and changes nothing on the system (it only uses a temporary folder that it deletes):

   ```powershell
   .\Check-Boot.ps1 -SelfTest
   ```

   Runs 100 internal assertions on the parsing and decision functions (scoring and caps, SFC/DISM verdicts in English, French and German, driver path resolution, firmware entries, Secure Boot states and 2023 chain, EFI signature lists, WinRE matching, BitLocker and disk verdicts, atomic baseline handling…). Exit code 0 = everything passes, 1 = at least one failure.

5. Run the full analysis:

   ```powershell
   .\Check-Boot.ps1
   ```

   Expect roughly 2 to 3 minutes: `SFC /verifyonly` takes most of that time (skip it with `-SkipSlowChecks` for a quick pass of about 20 seconds). `-DeepScan` adds about a minute and a half for `DISM /ScanHealth`. The console shows a live, color-coded line per check as each section completes.

6. When it finishes, the console prints a `SUMMARY` box (totals, score, evolution vs the previous complete run) followed by an `AUDIT COMPLETE` box with a text score bar and the paths to the generated reports.

7. Open the generated HTML report (the script offers to do this automatically unless `-Silent` is used or the session is non-interactive) — check the critical-findings links at the top first if any check failed, then use the search box and status filters for everything else.

8. On the **second and subsequent complete runs**, the boxes also show the score trend, and the report flags any drift of the `winload.efi` / `bootmgfw.efi` hashes that nothing explains (no Windows update since the previous run), or a DBX that shrank.

---

## Usage

```powershell
.\Check-Boot.ps1
```

### Parameters

| Parameter | Description |
|---|---|
| `-Silent` | No console output, no desktop toast, no prompt — for scheduled tasks. Reports are still generated; export or baseline failures are written to the warning stream. |
| `-SelfTest` | Runs the 100 internal assertions and exits (no system check is performed, no elevation needed). |
| `-SkipSlowChecks` | Skips `SFC /verifyonly` and `DISM`, the slowest checks. The run is then *partial* (see below). |
| `-DeepScan` | Adds `DISM /ScanHealth` (read-only, slow). It also runs automatically when SFC reports corruption. |
| `-CreateRestorePoint` | **Ignored.** Kept so that existing shortcuts and scheduled tasks do not break: Check-Boot modifies nothing, so a restore point protects nothing. |
| `-Category <name(s)>` | Runs only the given categories plus the always-shown Summary. The slow checks (driver signatures, SFC/DISM, event logs) are skipped for categories you did not request. Valid names: `System`, `Firmware`, `Disk`, `BCD`, `Secure Boot`, `TPM`, `EFI`, `Legacy BIOS`, `Secure Boot Keys`, `Security`, `Boot Drivers`, `Fast Boot`, `BitLocker`, `WinRE`, `Recovery`, `SMART`, `System Integrity`, `Boot Order`, `Dual Boot`, `Hackintosh`, `Win11 Compatibility`, `Boot Log`, `Summary`. |

A run with `-Category` or `-SkipSlowChecks` is **partial**: its score line says so, and it does not extend the score history (it only refreshes the baseline values it actually measured).

### Examples

```powershell
# Full run
.\Check-Boot.ps1

# Full run with a complete component-store scan
.\Check-Boot.ps1 -DeepScan

# Quick run, skipping SFC/DISM, no console output
.\Check-Boot.ps1 -Silent -SkipSlowChecks

# Only check Secure Boot and TPM
.\Check-Boot.ps1 -Category "Secure Boot","TPM"

# Only the BCD and the EFI files
.\Check-Boot.ps1 -Category BCD,EFI

# Verify the script's own logic
.\Check-Boot.ps1 -SelfTest
```

---

## Understanding the results and the score

**Overall health score** (100 → 0): `-15` per error, `-5` per warning, `INFO` costs nothing, with two caps:

- any finding flagged as **blocking** (BCD unreadable, Boot Manager or `winload` missing, no ESP, a boot binary whose signature no longer matches…) caps the score at **49** and the state at CRITICAL;
- any other **error** caps the score at **79**, so a machine with an error is never EXCELLENT.

| Score | State |
|---|---|
| ≥ 90 | EXCELLENT |
| ≥ 75 | GOOD |
| ≥ 50 | FAIR |
| < 50 (or any blocking finding) | CRITICAL |

**Per-category score**: each category starts at 100 and is deducted independently (`-30` per error, `-10` per warning in that category), so one weak category doesn't get lost in the overall average. There are no category weights.

**One cause, one penalty.** A disabled Secure Boot, for instance, is penalized once; the keys and the 2023-chain rows then report facts without adding penalties.

**`Not verified` rows** are `INFO` and are counted in the summary. A high count means the script could not check much on that machine (restricted environment, missing cmdlet, unreadable log…), not that the machine is healthy.

Scores from v6.x used another model and are **not comparable**; the trend restarts at the second complete run of v7.

---

## Reports generated

Each run writes timestamped reports to `%USERPROFILE%\Desktop\Maintenance_Reports\Check-Boot\`:

- `Rapport_Boot_<timestamp>.csv`
- `Rapport_Boot_<timestamp>.json`
- `Rapport_Boot_<timestamp>.html` — a dark-theme dashboard with a score gauge, trend vs the previous run, a sparkline of score history, per-category tiles, a critical-findings section, and a filterable results table. The counters count real checks only (the Summary rows are not counted).
- `Baseline_Boot.json` — persisted between runs to detect drift (hashes of `winload.efi` and of the ESP and Windows-copy `bootmgfw.efi`, DBX size / SHA256 / entry count, score history of the last 20 complete runs). It is written atomically and a `Baseline_Boot.json.bak` copy of the last good file is kept; a corrupted baseline is reported and recovered from the `.bak` when possible. A baseline written by v6.x is read without loss.

The script only announces a report file if it really exists, and lists any export failure.

---

## Known limits

- **PCA 2011 revocation** in the DBX is not checked (the exact DBX entry is not verified); the row says so explicitly.
- **`winre.wim`** is not checked: the recovery partition is hidden and the script does not mount anything.
- **Certificate names are informational.** Microsoft advises deciding trust from the Windows verdict rather than from a CA name, so the script reports the issuers it reads but only relies on `Valid` / `HashMismatch` / `NotSigned`. `Get-AuthenticodeSignature` may return the Windows *catalog* signer for a boot file (seen on Windows PowerShell 5.1, while PowerShell 7 returned the embedded one); the certificate *embedded* in `bootmgfw.efi` (the one the firmware verifies) is therefore shown on its own row, with the same answer on both hosts.
- **Thresholds** for the ESP free space (15 / 5 MB), the number of BCD loader entries (more than 6) and BCD objects (more than 40) are heuristics, not Microsoft values.
- **Languages:** the `sfc`/`dism` matching is validated in English and French; German, Spanish, Italian and Portuguese phrasing is best effort, with `CBS.log` as a fallback. When the output is not recognized, the row says `Not verified` instead of guessing.
- **Event ID 124** (Kernel-Boot) is reported with a neutral hint only; the cause is hardware/firmware specific and is not diagnosed.
- If the ESP cannot be read without mounting it, the files on it are reported as `Not verified`; the script never mounts it.

---

## Why it's useful

- Catches a silently degraded boot chain (a modified `bootmgfw.efi` on the ESP, disabled Secure Boot or Setup Mode, a 2023 certificate chain that is not deployed yet, a DBX that has shrunk, an unsigned boot driver) long before it turns into a machine that won't start.
- Tells you what is *verified* and what is not, instead of showing green for checks that could not run.
- Gives dual-boot and Hackintosh users visibility into how their setup interacts with the native Windows boot chain, and tells a real Linux installation apart from a stale firmware entry left behind after an uninstall.
- Language-tolerant: the detections that matter rely on literal file paths, GUIDs and structured sources (`ReAgent.xml`, `GetFirmwareType`, event IDs) rather than on translated Windows messages.
- `-SelfTest` and `-Category` make it easy to fold into a larger maintenance suite or a scheduled task without re-running the entire (slower) check set every time.

---
*Part of Nephren's Windows 11 maintenance/security script suite.*
