# =====================================================================================
# ADVANCED WINDOWS BOOT / BCD / SECURE BOOT / UEFI CHECK
# VERSION 7.0.4 - EVIDENCE-BASED CHECKS, HONEST SCORING, 2023 SECURE BOOT CHAIN
# Compatible Windows 10/11 - Legacy BIOS / UEFI - GPT / MBR - PowerShell 5.1 / 7
# =====================================================================================
# History:
#   v7.0.3 -> v7.0.4 (cause of the 137 s DISM step on PowerShell 7, measured by the author):
#     [FIX] On PowerShell 7, "Repair-WindowsImage -Online -CheckHealth" fails with "Class not registered"
#           (COM class of the Dism module) after ~135 s; "dism /Online /Cleanup-Image /CheckHealth" takes
#           ~1 s. The cmdlet is now run in a Windows PowerShell 5.1 child process when the host is
#           PowerShell 7 (language-independent enum result), with dism.exe as the fallback.
#   v7.0.2 -> v7.0.3 (first run on PowerShell 7, 2026-12-02; the previous runs were on Windows PowerShell 5.1):
#     [FIX] PowerShell 7 printed "-NoTypeInformation is obsolete" on every run: the CSV export is now
#           host-aware (no -NoTypeInformation on PowerShell 7, utf8BOM to keep the 5.1 file format).
#     [NEW] The SFC and DISM rows show how long they took, and the DISM row says whether the verdict came
#           from Repair-WindowsImage or from dism.exe: on PowerShell 7 the DISM CheckHealth step took
#           137 s instead of 1 s on 5.1 and the cause (cmdlet via the Windows PowerShell compatibility
#           layer, or the dism.exe fallback) could not be told from the report.
#     [NOTE] Get-AuthenticodeSignature returned the catalog signer (PCA 2026) on Windows PowerShell 5.1
#           and the embedded signer (Windows UEFI CA 2023) on PowerShell 7 for the same bootmgfw.efi: the
#           separate "embedded signer" row stays, as it gives the same answer on both hosts.
#   v7.0.1 -> v7.0.2 (second real run, 2026-12-02):
#     [FIX] "Microsoft Windows Production PCA 2026" is the in-Windows signing CA Microsoft switched to
#           after the PCA 2011 expired (KB 5132953): expected for winload.efi, not an anomaly. Microsoft
#           also advises deciding trust from the Windows verdict, not from a CA name: issuer names are
#           informational only, "Valid" is the Windows verdict.
#     [NEW] bootmgfw.efi: the certificate EMBEDDED in the file (what the firmware verifies) is read
#           separately (X509Certificate.CreateFromSignedFile); Get-AuthenticodeSignature may return the
#           catalog signer instead. The 2023 chain row uses it to say "signed by the 2023 CA" only when
#           that embedded certificate says so.
#     [FIX] Console numbering: the Boot Log section ran before Boot Order but was numbered 22; it now runs
#           last, in numbering order.
#   v7.0 -> v7.0.1 (first real runs on NEPH-DESKTOP, 2026-12-02):
#     [FIX] Signature rows now show the real certificate issuer (was "signer chain: Other" for both
#           bootmgfw.efi and winload.efi: the issuer name patterns did not match what Windows returns).
#     [FIX] The 2023 chain row no longer states "2023-signed boot manager in use" unless the ESP file
#           signature confirms it; otherwise it says it comes from Windows servicing (Capable = 2) and
#           shows the issuer read on the ESP.
#     [FIX] WinRE <-> recovery partition: matched by GUID OR disk + byte offset (the ReAgent.xml GUID
#           did not match Get-Partition's Guid on the real machine, so a valid WinRE was reported as
#           "none referenced"); when nothing matches, the report prints both sides for diagnosis.
#   v6.1 -> v7.0 (expert audit; every item below was proven from the code and the 2026-11-22 reports):
#     [FIX A1] bootmgfw.efi is now read from the real ESP (\\?\Volume{GUID}\ path, no mount);
#              the C:\Windows\Boot\EFI source copy is compared separately, never reported as the ESP.
#     [FIX A2] Only the ESP of the system disk is measured; other ESPs are listed as INFO.
#     [FIX A3] Unreadable ESP volume is INFO (was ERROR "0 MB"); free-space thresholds documented.
#     [FIX A4] Hash drift is WARNING only when unexplained (no update since the last run) or when
#              the signature is invalid; signer chain (2011/2023) is reported.
#     [FIX A5] bcdedit/reagentc/sfc/dism captured on stdout only, exit code kept, timeout enforced;
#              the former "Bootloader" pseudo-category is merged into BCD (it had no weight/score).
#     [FIX A6] Boot Order: Windows Boot Manager position in the firmware display order and the
#              {bootmgr} path are checked ("Accessible" only meant exit code 0).
#     [NEW B1/B2] 2023 Secure Boot chain: Windows UEFI CA 2023 in DB, KEK 2023, UEFICA2023Status,
#              signer of the ESP boot manager. "BlackLotus protection: OK" no longer derives from
#              "DBX present"; revocation of the 2011 CA is explicitly reported as not verified.
#     [FIX B3] One Secure Boot state for the whole run (was 3 WARNINGs = -15 for one cause).
#     [FIX B4] DBX: size + SHA256 + parsed entry count; a 0/unreadable DBX is never written to the baseline.
#     [NEW B5] PK presence and Setup Mode are read.
#     [FIX B6] TPM spec version from Win32_Tpm (Get-Tpm has no SpecVersion property: the row was
#              "Not reported by the driver" on every machine); TPM enabled/activated state added.
#     [FIX B8] BitLocker: Off + decrypted volume = INFO (choice); suspended = WARNING; unknown = not verified.
#     [FIX B9] "Win11 Compatibility" renamed to what it checks (UEFI + GPT layout).
#     [FIX C1-C4] SFC/DISM verdict is language-tolerant (accents/apostrophes normalized, CBS.log
#              [SR] lines as a second source), exit code logged, 10/15 min timeouts, -DeepScan option.
#     [FIX D1/D2] Boot drivers: every PathName format is resolved; coverage (verified/unresolved) is
#              reported; signature classes (unsigned / tampered / untrusted / unverifiable) are split.
#     [FIX E1] Storage health: Unknown is INFO, ERROR only for an Unhealthy boot disk; reliability
#              counters (wear, temperature, uncorrected errors) added for boot disks.
#     [FIX E2/E3] WinRE read from ReAgent.xml (language-independent) and cross-checked with the
#              recovery partition GUID.
#     [FIX F1/F2] Firmware type via GetFirmwareType/PEFirmwareType (the old test for "Legacy" could
#              never be true: BiosFirmwareType is Bios/Uefi). Values are now UEFI / Legacy / Unknown.
#     [FIX F3] Fast startup is informational (user choice), hibernation state considered.
#     [FIX F4] Linux/alt-bootloader detection uses real firmware entries and checks the files on the
#              ESP ("stale firmware entry" is distinguished from an installed Linux).
#     [FIX G1-G3] Event log: no hard-coded machine-specific diagnosis; "no events" (OK) is distinguished
#              from "log unreadable" (INFO, not verified); bugchecks added.
#     [FIX H1] Score: blocking findings cap the score at 49 (CRITICAL), any ERROR caps it at 79; the
#              "weighted" wording and the unused Weight column are removed.
#     [FIX H2/H3/H4] Baseline: atomic write + .bak, corruption reported, previous values kept when a
#              check could not run, history only appended on complete runs; export failures reported.
#     [FIX H6] Summary rows are no longer counted as checks (HTML said 62 checks, 40 are real).
#     [FIX I1-I7] Relaunch with the current engine and -Command (arrays propagate), non-interactive
#              runs never block on Read-Host, toast skipped with -Silent, -Category really skips
#              heavy checks, SelfTest needs no elevation and has no side effects.
#     [NEW] Rows starting with "Not verified" are INFO and counted in the summary: an OK is only
#           emitted when the property was actually verified.
#     [NEW] Score model changed: scores before v7.0 are not comparable (history marks the change).
#     [DROP] -CreateRestorePoint is kept for compatibility but ignored: this script modifies nothing.
#   -----------------------------------------------------------------------------
#   Earlier history (unchanged)
#   -----------------------------------------------------------------------------
#   v2 -> v3:
#     [FIX 1] $PartitionStyle initialized to $null in INITIALIZATION
#     [FIX 2] $DBXPresent initialized to $false in INITIALIZATION
#     [FIX 3] SMART: dynamic status based on HealthStatus
#     [FIX 4] HACKINTOSH: uses $BCDEntries instead of $BCD
#   v3 -> v4:
#     [NEW 1]  Timestamped report files (CSV / HTML / JSON)
#     [NEW 2]  Windows version and build number
#     [NEW 3]  bootmgfw.efi check (first link in the UEFI boot chain)
#     [NEW 4]  EFI partition free space check
#     [NEW 5]  Detection of unsigned boot drivers
#     [NEW 6]  Fast Boot detection (HiberbootEnabled)
#     [NEW 7]  System file integrity check (SFC /verifyonly)
#     [NEW 8]  Windows image check (DISM CheckHealth)
#     [NEW 9]  JSON export in addition to CSV and HTML
#     [NEW 10] Status coloring in the HTML report
#     [NEW 11] Colored console summary (ERRORS and WARNINGS only)
#   v4 -> v5:
#     [NEW 12] -Silent / -SelfTest / -Category / -SkipSlowChecks / -CreateRestorePoint parameters
#     [NEW 13] Weighted scoring PER CATEGORY in addition to the overall score (see Check-Security_Win11)
#     [NEW 14] "Critical findings" block at the top of the HTML report
#     [NEW 15] Persistent JSON baseline + comparison with the previous run
#     [NEW 16] SHA256 hash of bootmgfw.efi / winload.efi, drift tracking between runs
#     [NEW 17] DBX entry count (UEFI revocation list) + regression detection
#     [NEW 18] Detection of recent boot failures in the Kernel-Boot log
#     [NEW 19] VBS / HVCI check (Memory Integrity)
#     [NEW 20] Detection of orphaned BCD entries / abnormally large BCD store
#     [NEW 21] Last boot time (LastBootUpTime) + effective boot time
#     [NEW 22] Optional -CreateRestorePoint before DISM checks
#     [NEW 23] Migration Get-WmiObject -> Get-CimInstance (boot drivers)
#     [NEW 24] Consolidated bcdedit call (a single script-scope call)
#     [NEW 25] SVG sparkline of score history in the HTML report
#     [NEW 26] Desktop toast notification at the end of the run
#     [NEW 27] -SelfTest: 12 assertions on the critical functions
#     [NEW 28] -Silent mode: no console output, useful for scheduled tasks
#   v5 -> v5.2 (feedback from the first real run):
#     [FIX v5.2-1] BCD entry count: "Windows Boot Loader"/"identifier" are labels
#                  LOCALIZED by bcdedit (French: "Chargeur de démarrage Windows",
#                  "identificateur"...), which skewed the count to 0 on French Windows. Replaced
#                  with a GUID count (never translated), independent of the system language.
#     [FIX v5.2-2] BCD file size: the path "$env:SystemDrive\Boot\BCD" does not exist on most
#                  modern UEFI installs (the BCD lives on the EFI partition); the metric was
#                  silently disappearing. Added candidate paths + explicit INFO status if not
#                  found, instead of a silent skip.
#     [FIX v5.2-3] TPM SpecVersion could come back empty (blank report line); added an INFO fallback.
#     [FIX v5.2-4] Kernel-Boot errors: the raw counter wasn't usable for diagnosis; added the
#                  breakdown by Event ID (top 3) to the result.
#   v5.2 -> v5.3 (feedback from the second real run):
#     [FIX v5.3-1] Raw GUID count (v5.2): counted EVERY GUID in the bcdedit output (bootmgr,
#                  device options, resume objects, ramdisk, partition GUIDs referenced in
#                  "device" lines...), not specifically Windows boot entries -> false positive
#                  (10 GUIDs flagged as "orphaned" on a perfectly normal Linux + recovery
#                  dual-boot setup). Replaced with a count of "winload.efi"/"winload.exe"
#                  occurrences (a literal file path, therefore never translated, appearing once
#                  per real Windows boot entry).
#     [FIX v5.3-2] BCD file size: on most modern UEFI installs the ESP is NOT mounted under a
#                  drive letter (Windows best practice), so no candidate file path could ever
#                  find it. Replaced with a read of the object count via the live
#                  "HKLM:\BCD00000000\Objects" registry hive, always accessible regardless of
#                  the physical location of the file.
#   v5.3 -> v5.4:
#     [NEW v5.4] Kernel-Boot ID 124 errors (VBS phase verification failure): cross-diagnosis with
#                msinfo32 on this hardware confirmed an OEM firmware limitation (PCR 7 "Binding
#                not possible" + DMA protection disabled, pre-Win11-2019 GL753VD). Automatic
#                annotation added to the report to document the likely cause without having to
#                re-diagnose it on every run - the WARNING status is still shown (a known and
#                accepted hardware limitation, not hidden, same logic as the BitLocker FAIL).
#   v5.4 -> v5.5 (feedback from a real run on a BIOS/MBR machine):
#     [FIX v5.5] Recovery partition reported as "Missing" as a false positive on BIOS/MBR even
#                after a full fix (type 0x27, no drive letter, recognized by reagentc and Disk
#                Management). Cause: the test relied solely on Get-Partition.Type, which
#                translates the raw type into a readable label but does not do so reliably for
#                MBR codes (0x27 sometimes stays "Unknown"/"IFS"). Replaced with a direct test on
#                the source values .MbrType (0x27) and .GptType (Recovery GUID), which do not
#                depend on any translation. [NEW v5.5] Added an "exposed Recovery partition"
#                check (drive letter assigned = Hidden attribute likely missing), a real case
#                encountered where a restore/diskpart operation had left the partition visible
#                and mounted as D:. [NEW v5.5] Matching logic extracted into
#                Test-IsRecoveryPartition (same approach as Safe-CommandExists/Get-FileSha256),
#                covered by 3 new -SelfTest assertions (MBR 0x27, GPT GUID, negative case) to
#                catch a regression without depending on the architecture of the machine the
#                SelfTest is run on.
#   v5.5 -> v5.6 (HTML report only, no check logic changed):
#     [NEW v5.6] HTML report fully rebuilt on the visual template of Dashboard-Global_Win11 /
#                Check-Drivers_Win11 v2.0.3 (dark background, radial gradients, circular gauge
#                for the overall score, trend vs previous run, vector sparkline, weighted
#                per-category tiles with color badges and a "+N more" collapse, "Critical
#                findings" section as cards instead of a raw table, final table with status
#                pills) - visual consistency with the rest of the suite instead of the original
#                light HTML template (which, unlike Check-Drivers/Check-Network, didn't even have
#                a filter field).
#     [NEW v5.6] Filter bar + "Issues only" checkbox added (absent from the original report),
#                applied both to the category tiles and to the results table (same generic JS
#                script as the Dashboard).
#   v5.6 -> v6.0 (English localization + Check-Security visual template, console and HTML):
#     [NEW v6.0] Full script translated to English: every comment, console message, HTML label,
#                and category name (ValidateSet / CategoryWeights / CategoryOrder / report
#                columns), keeping bilingual FR/EN regex only where genuinely locale-dependent
#                (the sfc/dism raw-text fallback parsing) so the script still runs correctly,
#                unmodified, on a French-language Windows.
#     [NEW v6.0] Script self-identity renamed Check-Boot_Win11 -> Check-Boot wherever the script
#                names itself (SelfTest banner, restore point description, HTML title/H1/footer,
#                toast notification); OS-behavior mentions of "Win11"/"Windows 11" (category name,
#                compatibility check) left unchanged since they describe Windows, not the script.
#     [NEW v6.0] HTML report rebuilt on Check-Security_Win11's visual template instead of the
#                v5.6 Dashboard-style template: dark navy banner with the Windows logo and a
#                cyan/purple radial glow extended across the whole page (not just the header),
#                score shown as a horizontal bar instead of a circular gauge, and the v5.6
#                per-category tile grid replaced by an inline "Score by category" table (progress
#                bar in the row itself) - easier to scan, and consistent with the rest of the
#                suite's reports.
#     [NEW v6.0] Console output rebuilt on Check-Security's aesthetic: a framed Unicode-box
#                section banner the first time a category is hit (Show-SectionBanner), then one
#                timestamped/colored line per check (Show-CheckLine) - Add-Result now drives both
#                live instead of a single Format-Table dump and an "ITEMS NEEDING ATTENTION" list
#                at the very end. Finishes with a boxed "SUMMARY" block (totals, weighted score,
#                trend vs previous run) and a boxed "AUDIT COMPLETE" block with a text score bar
#                and the generated report paths under ">>". The old ASCII "=====" banners at
#                startup/shutdown were dropped as redundant with the new framed sections.
#     [FIX v6.0] File re-saved with a UTF-8 BOM: without it, Windows PowerShell 5.1's console
#                misreads the Unicode box-drawing/status-icon characters used by the new console
#                rendering (garbled into "â”Œ"-style mojibake) and fails to parse the script - same
#                fix already applied to Harden-TLS/Check-Security/Windows-Preflight-Cleaner for
#                the same reason.
#     [NEW v6.0] Report folder aligned with the rest of the suite: reports now go to
#                Desktop\Maintenance_Reports\Check-Boot instead of Desktop\Rapports_Maintenance\Boot
#                (same convention already adopted by Harden-TLS/Windows-Preflight-Cleaner). File
#                names inside that folder (Rapport_Boot_*.csv/json/html, Baseline_Boot.json) are
#                unchanged.
#   v6.0 -> v6.1 (critical launch fix, found via real testing):
#     [FIX v6.1] `#Requires -RunAsAdministrator` at the top of the file made PowerShell refuse to
#                even start the script in a non-elevated session (error before any script code
#                runs), which made the built-in auto-elevation block (WindowsPrincipal +
#                Start-Process -Verb RunAs, right below it) completely unreachable - the script
#                only ever ran via right-click "Run as administrator", never a plain
#                `.\Check-Boot.ps1` from a non-elevated prompt or a double-click shortcut, despite
#                the README documenting auto-elevation. Directive removed; the auto-elevation
#                block now handles the UAC prompt on its own, as originally intended. Same root
#                cause already hit and fixed the same way on Windows-Preflight-Cleaner (v5.3.1).
# =====================================================================================

[CmdletBinding()]
param(
    [switch]$Silent,
    [switch]$SelfTest,
    [switch]$SkipSlowChecks,
    [switch]$CreateRestorePoint,
    [switch]$DeepScan,
    [ValidateSet(
        "System","Firmware","Disk","BCD","Secure Boot","TPM","EFI","Legacy BIOS",
        "Secure Boot Keys","Security","Boot Drivers","Fast Boot","BitLocker","WinRE",
        "Recovery","SMART","System Integrity","Boot Order","Dual Boot","Hackintosh",
        "Win11 Compatibility","Boot Log","Summary"
    )]
    [string[]]$Category
)

#region CONSTANTS

$script:ScriptVersion = "7.0.4"

# Console rendering (Check-Security-style framed section banners + live check lines):
# fixed display order used both for banner numbering and for the category column width.
# [FIX v7.0] The former "Bootloader" pseudo-category is merged into "BCD" (it was missing from
# the score tables, the weights and the HTML summary).
$script:CategoryDisplayOrder = @(
    "System", "Firmware", "Disk", "BCD", "Secure Boot", "TPM", "EFI", "Legacy BIOS",
    "Secure Boot Keys", "Security", "Boot Drivers", "Fast Boot", "BitLocker", "WinRE",
    "Recovery", "SMART", "System Integrity", "Boot Order", "Dual Boot", "Hackintosh",
    "Win11 Compatibility", "Boot Log"
)
$script:CategoryBannerNumber = @{}
for ($i = 0; $i -lt $script:CategoryDisplayOrder.Count; $i++) {
    $script:CategoryBannerNumber[$script:CategoryDisplayOrder[$i]] = $i + 1
}
$script:CategoryPadWidth = ($script:CategoryDisplayOrder | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum
$script:BannerShown = @{}

#endregion

#region FUNCTIONS

# [NEW v7.0] Score model state lives in one place so SelfTest and the real run share it.
function Initialize-ScoreState {

    $script:Results          = @()
    $script:HealthScore      = 100
    $script:ErrorCount       = 0
    $script:BlockingCount    = 0
    $script:NotVerifiedCount = 0
    $script:CategoryScores   = @{}
    foreach ($Cat in $script:CategoryDisplayOrder) { $script:CategoryScores[$Cat] = 100 }
}

# [NEW v7.0] Cheap shared prerequisites are always gathered, but heavy checks only run for the
# requested categories (previously -Category only hid rows: SFC/DISM/hashes still ran).
function Test-Wanted {

    param([string[]]$Names)

    if (-not $script:Category) { return $true }
    foreach ($N in $Names) { if ($N -in $script:Category) { return $true } }
    return $false
}

function Add-Result {

    param(
        [string]$Categorie,
        [string]$Element,
        [string]$Valeur,
        [string]$Statut,
        # [NEW v7.0] -Blocking: the finding means the machine may not boot (caps the score, CRITICAL)
        [switch]$Blocking
    )

    # If -Category is used, skip categories that were not requested (except "Summary", always shown)
    if ($script:Category -and $Categorie -ne "Summary" -and ($Categorie -notin $script:Category)) {
        return
    }

    $script:Results += [PSCustomObject]@{
        Categorie = $Categorie
        Element   = $Element
        Valeur    = $Valeur
        Statut    = $Statut
    }

    if ($Categorie -ne "Summary" -and $Valeur -like "Not verified*") { $script:NotVerifiedCount++ }

    switch ($Statut) {

        "ERROR" {
            $script:HealthScore -= 15
            $script:ErrorCount++
            if ($Blocking) { $script:BlockingCount++ }
            if ($script:CategoryScores.ContainsKey($Categorie)) {
                $script:CategoryScores[$Categorie] -= 30
            }
        }

        "WARNING" {
            $script:HealthScore -= 5
            if ($script:CategoryScores.ContainsKey($Categorie)) {
                $script:CategoryScores[$Categorie] -= 10
            }
        }
    }

    if ($Categorie -ne "Summary") {
        Show-SectionBanner -Categorie $Categorie
        Show-CheckLine -Categorie $Categorie -Element $Element -Valeur $Valeur -Statut $Statut
    }
}

# [NEW v7.0] Honest score: fixed penalties (ERROR -15, WARNING -5) but blocking findings cap the
# score at 49 (CRITICAL) and any ERROR caps it at 79 (never EXCELLENT).
function Get-BootScoreState {

    param([int]$RawScore, [int]$ErrorCount, [int]$BlockingCount)

    $S = [Math]::Max(0, $RawScore)
    if ($BlockingCount -gt 0)  { $S = [Math]::Min($S, 49) }
    elseif ($ErrorCount -gt 0) { $S = [Math]::Min($S, 79) }

    $State = if ($BlockingCount -gt 0) { "CRITICAL" }
             elseif ($S -ge 90) { "EXCELLENT" }
             elseif ($S -ge 75) { "GOOD" }
             elseif ($S -ge 50) { "FAIR" }
             else { "CRITICAL" }

    return [PSCustomObject]@{ Score = $S; State = $State }
}

function Show-SectionBanner {

    param([string]$Categorie)

    if ($script:Silent -or $script:SelfTest) { return }
    if ($script:BannerShown.ContainsKey($Categorie)) { return }
    $script:BannerShown[$Categorie] = $true

    $Number = if ($script:CategoryBannerNumber.ContainsKey($Categorie)) { $script:CategoryBannerNumber[$Categorie] } else { "" }
    $Title  = "$Number. $($Categorie.ToUpper())"
    $Inner  = $Title.Length + 2

    Write-Host ""
    Write-Host ("┌" + ("─" * $Inner) + "┐") -ForegroundColor Cyan
    Write-Host ("│ $Title │") -ForegroundColor Cyan
    Write-Host ("└" + ("─" * $Inner) + "┘") -ForegroundColor Cyan
    Write-Host ""
}

function Show-CheckLine {

    param(
        [string]$Categorie,
        [string]$Element,
        [string]$Valeur,
        [string]$Statut
    )

    if ($script:Silent -or $script:SelfTest) { return }

    $Icon  = switch ($Statut) { "OK" { "✓" } "WARNING" { "!" } "ERROR" { "X" } default { "·" } }
    $Color = switch ($Statut) { "OK" { "Green" } "WARNING" { "Yellow" } "ERROR" { "Red" } default { "Gray" } }

    $Time      = Get-Date -Format "HH:mm:ss"
    $CatPadded = $Categorie.PadRight($script:CategoryPadWidth)

    Write-Host "$Time  " -NoNewline -ForegroundColor DarkGray
    Write-Host "$Icon  " -NoNewline -ForegroundColor $Color
    Write-Host "$CatPadded" -NoNewline -ForegroundColor Cyan
    Write-Host "  | " -NoNewline -ForegroundColor DarkGray
    Write-Host "$Element" -NoNewline -ForegroundColor White
    Write-Host " : " -NoNewline -ForegroundColor DarkGray
    Write-Host "$Valeur" -ForegroundColor $Color
}

function Show-Step {

    param(
        [string]$Text,
        [int]$Percent
    )

    if (-not $script:Silent) {
        Write-Progress `
            -Activity "Windows boot health analysis" `
            -Status $Text `
            -PercentComplete $Percent
    }
}

function Write-Info {
    param([string]$Text, [string]$Color = "White")
    if (-not $script:Silent) {
        Write-Host $Text -ForegroundColor $Color
    }
}


function Test-IsInteractive {

    # [NEW v7.0] Read-Host / Clear-Host / browser launch are skipped for scheduled or redirected runs.
    if ($script:Silent) { return $false }
    if (-not [Environment]::UserInteractive) { return $false }
    $ArgsLine = [Environment]::GetCommandLineArgs() -join " "
    if ($ArgsLine -match "(?i)-NonInteractive") { return $false }
    return $true
}

function Test-IsRecoveryPartition {

    # Extracted into its own function so it can be tested with -SelfTest on both architectures.
    param($Partition)

    return (
        $Partition.Type -eq "Recovery" -or
        $Partition.MbrType -eq 0x27 -or
        ($Partition.GptType -match "(?i)de94bba4-06d1-4d40-a16a-bfd50179d6ac")
    )
}

function Get-FileSha256 {

    param([string]$Path)

    try {
        if (Test-Path -LiteralPath $Path) {
            return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
        }
    }
    catch {}

    return $null
}

# ---------- Text normalization and native command capture ----------

function ConvertTo-MatchText {

    # Lower-case, typographic apostrophes folded to ', accents removed: pattern matching must not
    # depend on the Windows display language or on U+2019 vs ASCII apostrophes.
    param([string]$Text)

    if (-not $Text) { return "" }
    $T  = $Text -replace "[\u2018\u2019\u02BC]", "'"
    $T  = $T.Normalize([Text.NormalizationForm]::FormD)
    $SB = New-Object System.Text.StringBuilder
    foreach ($Ch in $T.ToCharArray()) {
        if ([Globalization.CharUnicodeInfo]::GetUnicodeCategory($Ch) -ne [Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$SB.Append($Ch)
        }
    }
    return (($SB.ToString().ToLowerInvariant()) -replace "\s+", " ").Trim()
}

function ConvertFrom-NativeBytes {

    # sfc.exe writes UTF-16LE to a pipe; dism/bcdedit/reagentc write the OEM code page.
    param([byte[]]$Bytes, [int]$OemCodePage = 437)

    if (-not $Bytes -or $Bytes.Length -eq 0) { return "" }

    $N = [Math]::Min($Bytes.Length, 4096)
    $Zeros = 0
    for ($i = 0; $i -lt $N; $i++) { if ($Bytes[$i] -eq 0) { $Zeros++ } }

    $IsUtf16 = ($Bytes.Length -ge 2 -and $Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) -or ($Zeros -gt ($N * 0.2))

    if ($IsUtf16) {
        $T = [Text.Encoding]::Unicode.GetString($Bytes)
    }
    else {
        try   { $Enc = [Text.Encoding]::GetEncoding($OemCodePage) }
        catch { $Enc = [Text.Encoding]::UTF8 }
        $T = $Enc.GetString($Bytes)
    }

    return (($T -replace "`0", "").TrimStart([char]0xFEFF))
}

function Get-SystemExe {

    param([string]$Name)

    $Root = $env:windir
    if (-not $Root) { $Root = "C:\Windows" }
    $Dir = "System32"
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $Dir = "Sysnative" }
    $P = "$Root\$Dir\$Name"
    if (Test-Path -LiteralPath $P) { return $P }
    return $null
}

function Invoke-NativeCapture {

    # [NEW v7.0] stdout/stderr captured separately (no 2>&1 mixing), exit code kept, timeout enforced.
    param([string]$FilePath, [string[]]$Arguments = @(), [int]$TimeoutSec = 120)

    $R = [PSCustomObject]@{ Started = $false; TimedOut = $false; ExitCode = $null; Text = ""; ErrorText = ""; Error = $null }

    if (-not $FilePath) { $R.Error = "executable not found"; return $R }

    $Proc = $null
    try {
        $Psi = New-Object System.Diagnostics.ProcessStartInfo
        $Psi.FileName               = $FilePath
        $Psi.Arguments              = (($Arguments | ForEach-Object { if ($_ -match "\s") { '"' + $_ + '"' } else { $_ } }) -join " ")
        $Psi.UseShellExecute        = $false
        $Psi.RedirectStandardOutput = $true
        $Psi.RedirectStandardError  = $true
        $Psi.CreateNoWindow         = $true

        $Proc = [System.Diagnostics.Process]::Start($Psi)
        $R.Started = $true

        $MsOut = New-Object System.IO.MemoryStream
        $MsErr = New-Object System.IO.MemoryStream
        $TOut  = $Proc.StandardOutput.BaseStream.CopyToAsync($MsOut)
        $TErr  = $Proc.StandardError.BaseStream.CopyToAsync($MsErr)

        if (-not $Proc.WaitForExit($TimeoutSec * 1000)) {
            $R.TimedOut = $true
            try { & taskkill.exe /PID $Proc.Id /T /F 2>&1 | Out-Null } catch {}
            try { $Proc.Kill() } catch {}
        }
        else {
            $Proc.WaitForExit()
            $R.ExitCode = $Proc.ExitCode
        }

        try { [void]$TOut.Wait(5000) } catch {}
        try { [void]$TErr.Wait(5000) } catch {}

        $Cp = 437
        try { $Cp = [Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage } catch {}
        $R.Text      = ConvertFrom-NativeBytes -Bytes $MsOut.ToArray() -OemCodePage $Cp
        $R.ErrorText = ConvertFrom-NativeBytes -Bytes $MsErr.ToArray() -OemCodePage $Cp
    }
    catch {
        $R.Error = $_.Exception.Message
    }
    finally {
        if ($Proc) { try { $Proc.Dispose() } catch {} }
    }

    return $R
}

# ---------- BCD text parsing (element names such as path/description/displayorder are not localized) ----------

function Split-BcdBlocks {

    param([string]$Text)

    if (-not $Text) { return @() }
    return @([regex]::Split($Text.Trim(), "(?:\r?\n){2,}") | Where-Object { $_ -match "\S" })
}

function Get-BcdElement {

    param([string]$Block, [string]$Name)

    foreach ($Line in ($Block -split "\r?\n")) {
        if ($Line -match ("^\s*" + [regex]::Escape($Name) + "\s+(.*\S)\s*$")) { return $Matches[1] }
    }
    return $null
}

function Get-BcdDisplayOrder {

    # First {id} of "displayorder" and the continuation lines that follow it.
    param([string]$Text)

    $Ids = @()
    $In  = $false
    foreach ($Line in ($Text -split "\r?\n")) {
        if (-not $In) {
            if ($Line -match "^\s*displayorder\s+(\S.*)$") {
                $In = $true
                foreach ($M in [regex]::Matches($Matches[1], "\{[^}]+\}")) { $Ids += $M.Value }
            }
        }
        else {
            if ($Line -match "^\s+(\{[^}]+\})\s*$") { $Ids += $Matches[1] } else { break }
        }
    }
    return @($Ids)
}

function Get-FirmwareEntries {

    param([string]$FwText)

    $Out = @()
    foreach ($B in (Split-BcdBlocks $FwText)) {
        $P = Get-BcdElement -Block $B -Name "path"
        $D = Get-BcdElement -Block $B -Name "description"
        if ($P -or $D) { $Out += [PSCustomObject]@{ Path = $P; Description = $D } }
    }
    return @($Out)
}

function Test-LinuxEntry {

    param($Entry)

    $Id = "$($Entry.Path) $($Entry.Description)"
    return [bool](
        $Id -match "(?i)\\EFI\\(ubuntu|debian|fedora|opensuse|suse|centos|redhat|rocky|almalinux|arch|manjaro|linuxmint|mint|pop_os|zorin|kali|endeavouros|elementary|gentoo|grub)\\" -or
        $Entry.Path -match "(?i)(shim|grub)[a-z0-9_]*\.efi$" -or
        $Entry.Description -match "(?i)^(ubuntu|debian|fedora|opensuse|linux|arch linux|manjaro|linux mint|pop!?_os)\b"
    )
}

function Test-AltBootloaderEntry {

    param($Entry)

    return [bool]("$($Entry.Path) $($Entry.Description)" -match "(?i)\\EFI\\(OC|OpenCore|CLOVER)\\|opencore|clover")
}

function Get-BcdLoaderCount {

    param([string]$Text)

    if (-not $Text) { return 0 }
    return ([regex]::Matches($Text, "(?i)\\winload\.(efi|exe)\b")).Count
}

# ---------- Firmware, ESP, TPM, VM ----------

function ConvertTo-FirmwareKind {

    # Maps GetFirmwareType (1 = BIOS, 2 = UEFI), PEFirmwareType, or a BiosFirmwareType string.
    param($Raw)

    if ($null -eq $Raw) { return "Unknown" }
    $S = "$Raw".Trim()
    if ($S -match "^(2|uefi)$")          { return "UEFI" }
    if ($S -match "^(1|bios|legacy)$")   { return "Legacy" }
    return "Unknown"
}

function Get-FirmwareKind {

    # [FIX v7.0] No dependency on Get-ComputerInfo (slow) or on SecureBoot\State (absent on UEFI
    # firmware without Secure Boot support): GetFirmwareType first, then PEFirmwareType.
    try {
        if (-not ("CheckBoot.NativeFw" -as [type])) {
            Add-Type -Namespace "CheckBoot" -Name "NativeFw" -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool GetFirmwareType(ref uint FirmwareType);
"@ -ErrorAction Stop
        }
        [uint32]$Ft = 0
        if ([CheckBoot.NativeFw]::GetFirmwareType([ref]$Ft)) {
            $K = ConvertTo-FirmwareKind $Ft
            if ($K -ne "Unknown") { return $K }
        }
    }
    catch {}

    try {
        $Pe = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control" -Name PEFirmwareType -ErrorAction Stop).PEFirmwareType
        $K  = ConvertTo-FirmwareKind $Pe
        if ($K -ne "Unknown") { return $K }
    }
    catch {}

    return "Unknown"
}

function Select-ActiveEsp {

    # The active ESP is the one on the system disk. Other ESPs (USB sticks, second OS disk) are
    # reported separately instead of being mixed into the free-space/hash checks.
    param($Esps, $SystemDisk)

    $All = @($Esps | Where-Object { $_ })
    $Res = [PSCustomObject]@{ Candidates = @(); Others = @(); OnSystemDisk = $false }
    if ($All.Count -eq 0) { return $Res }

    if ($null -ne $SystemDisk) {
        $Same = @($All | Where-Object { $_.DiskNumber -eq $SystemDisk })
        if ($Same.Count -ge 1) {
            $Res.Candidates   = $Same
            $Res.Others       = @($All | Where-Object { $_.DiskNumber -ne $SystemDisk })
            $Res.OnSystemDisk = $true
            return $Res
        }
    }

    $Res.Candidates = $All
    return $Res
}

function Get-EspFreeStatus {

    # Thresholds are heuristics (not a Microsoft-documented minimum): a 100 MB ESP normally keeps
    # 25-70 MB free; below 15 MB boot-file updates start to be at risk, below 5 MB they are not safe.
    param($FreeMB, $SizeMB)

    if ($null -eq $FreeMB -or $null -eq $SizeMB -or [double]$SizeMB -le 0) {
        return [PSCustomObject]@{ Status = "INFO"; Text = "Not verified - ESP volume size could not be read" }
    }

    $F = [Math]::Round([double]$FreeMB, 1)
    if ($F -ge 15) { return [PSCustomObject]@{ Status = "OK";      Text = "$F MB available" } }
    if ($F -ge 5)  { return [PSCustomObject]@{ Status = "WARNING"; Text = "$F MB available (low; heuristic threshold 15 MB)" } }
    return [PSCustomObject]@{ Status = "ERROR"; Text = "$F MB available (critical; heuristic threshold 5 MB)" }
}

function Get-TpmSpecMajor {

    param([string]$SpecVersion)

    if ($SpecVersion -match "^\s*(\d+(?:\.\d+)?)") { return $Matches[1] }
    return $null
}

function Test-IsVirtualMachine {

    param([string]$Model, [string]$Manufacturer)

    return [bool]("$Model $Manufacturer" -match "(?i)virtual machine|vmware|virtualbox|innotek|qemu|kvm|xen|bochs|parallels|hyper-v")
}

# ---------- Secure Boot / certificates ----------

function Resolve-SecureBootState {

    # One state for the whole run (used by Secure Boot, Keys and Security) instead of three
    # independent WARNINGs for the same cause.
    param($ConfirmResult, [string]$ErrorKind, $SetupModeByte, $PkPresent)

    if ($ErrorKind -eq "NotSupported") { return "NotSupported" }
    if ($ErrorKind) { return "Unreadable" }
    if ($SetupModeByte -eq 1 -or ($PkPresent -eq $false)) { return "SetupMode" }
    if ($ConfirmResult -eq $true)  { return "Enabled" }
    if ($ConfirmResult -eq $false) { return "Disabled" }
    return "Unreadable"
}

function Test-BytesContainText {

    param([byte[]]$Bytes, [string]$Text)

    if (-not $Bytes -or -not $Text) { return $false }
    return ([Text.Encoding]::ASCII.GetString($Bytes).IndexOf($Text, [StringComparison]::Ordinal) -ge 0)
}

function Get-EfiSignatureCount {

    # Counts the signatures in an EFI_SIGNATURE_LIST sequence (db/dbx). -1 = not parseable.
    param([byte[]]$Bytes)

    if (-not $Bytes -or $Bytes.Length -lt 28) { return -1 }

    $Off = [int64]0
    $Count = 0
    while ($Off + 28 -le $Bytes.Length) {
        $ListSize = [int64][BitConverter]::ToUInt32($Bytes, [int]($Off + 16))
        $HdrSize  = [int64][BitConverter]::ToUInt32($Bytes, [int]($Off + 20))
        $SigSize  = [int64][BitConverter]::ToUInt32($Bytes, [int]($Off + 24))
        if ($ListSize -lt 28 -or $SigSize -le 0 -or ($Off + $ListSize) -gt $Bytes.Length) { return -1 }
        $Payload = $ListSize - 28 - $HdrSize
        if ($Payload -lt 0) { return -1 }
        $Count += [int][Math]::Floor($Payload / $SigSize)
        $Off   += $ListSize
    }
    return $Count
}

function Get-BootMgrSigner {

    # Classifies the signing chain of a boot manager from the signer certificate issuer text.
    param([string]$Issuer, [string]$Subject)

    $T = "$Issuer $Subject"
    if ($T -match "Windows UEFI CA 2023")                          { return "2023" }
    if ($T -match "Windows Production PCA 2011")                   { return "2011" }
    if ($T)                                                        { return "Other" }
    return $null
}

function Get-CertName {

    # Common name of a certificate DN ("CN=Windows UEFI CA 2023, O=..." -> "Windows UEFI CA 2023").
    param([string]$Dn)

    if ($Dn -match "CN=([^,]+)") { return $Matches[1].Trim() }
    return $Dn
}

function Get-EmbeddedSigner {

    # [NEW v7.0.2] Certificate embedded in the PE file (what the firmware / bootmgr actually carry),
    # read WITHOUT any trust evaluation. Get-AuthenticodeSignature can report the Windows catalog
    # signer instead (Microsoft Windows Production PCA 2026 on the 2026-12-02 run).
    param([string]$Path)

    try {
        $C = [System.Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($Path)
        if ($C) {
            return [PSCustomObject]@{
                Issuer      = $C.Issuer
                Subject     = $C.Subject
                IssuerName  = (Get-CertName $C.Issuer)
                SubjectName = (Get-CertName $C.Subject)
            }
        }
    }
    catch {}
    return $null
}

function Get-BootChainTrustState {

    # [NEW v7.0] Replaces "DBX present = BlackLotus mitigation present". Reports what is actually
    # verifiable: Windows UEFI CA 2023 in DB, KEK 2023, servicing status, signer of the ESP boot
    # manager. Revocation of the 2011 CA in DBX is NOT verified and is reported as such.
    param([string]$SecureBootState, $Db2023, $Kek2023, [string]$ServicingStatus, $Capable, [string]$BootMgrSigner, [string]$SignerName = "")

    if ($SecureBootState -ne "Enabled") {
        return [PSCustomObject]@{ State = "NotApplicable"; Status = "INFO"; Text = "Not applicable (Secure Boot state: $SecureBootState)" }
    }
    if ($null -eq $Db2023) {
        return [PSCustomObject]@{ State = "Indeterminate"; Status = "INFO"; Text = "Not verified - Secure Boot DB could not be read" }
    }
    if (-not $Db2023) {
        return [PSCustomObject]@{ State = "NotMitigated"; Status = "WARNING"; Text = "Windows UEFI CA 2023 is absent from the Secure Boot DB (servicing status: $(if ($ServicingStatus) { $ServicingStatus } else { 'unknown' }))" }
    }

    $Mgr2023 = ($BootMgrSigner -eq "2023") -or ($Capable -eq 2)
    $KekOk   = ($Kek2023 -ne $false)

    if ($Mgr2023 -and $KekOk -and (-not $ServicingStatus -or $ServicingStatus -eq "Updated")) {
        $Who = if ($SignerName) { $SignerName } else { "not read" }
        if ($BootMgrSigner -eq "2023") {
            $T = "2023 certificate chain deployed (DB + KEK) and the ESP boot manager is signed by the 2023 CA (issuer: $Who); revocation of the 2011 CA in DBX not verified"
        }
        else {
            # Capable = 2 is Windows' own statement (2023 CA in DB + boot manager from the 2023-signed copy);
            # the signer read from the ESP file did not match the expected CA name, so it is shown as is.
            $T = "2023 certificate chain deployed (DB + KEK); Windows servicing reports the 2023-signed boot manager (WindowsUEFICA2023Capable = 2; ESP boot manager issuer: $Who); revocation of the 2011 CA in DBX not verified"
        }
        return [PSCustomObject]@{ State = "Updated"; Status = "OK"; Text = $T }
    }

    $Why = @()
    if (-not $Mgr2023)       { $Why += "2023-signed boot manager not confirmed" }
    if (-not $KekOk)         { $Why += "KEK 2023 missing" }
    if ($ServicingStatus -and $ServicingStatus -ne "Updated") { $Why += "servicing status: $ServicingStatus" }
    return [PSCustomObject]@{ State = "InProgress"; Status = "WARNING"; Text = "Windows UEFI CA 2023 in DB but update incomplete (" + ($Why -join "; ") + ")" }
}

function Get-DriftVerdict {

    # [FIX v7.0] A changed hash is only a WARNING when nothing explains it.
    param([string]$PrevHash, [string]$CurHash, [string]$SignatureStatus, [bool]$UpdateSinceLastRun)

    if (-not $CurHash)  { return "NoCurrent" }
    if (-not $PrevHash) { return "NoBaseline" }
    if ($PrevHash -eq $CurHash) { return "None" }
    if ($SignatureStatus -eq "HashMismatch") { return "Tampered" }
    if ($SignatureStatus -eq "NotSigned")    { return "Tampered" }
    if ($UpdateSinceLastRun) { return "Explained" }
    return "Unexplained"
}

# ---------- Drivers ----------

function Resolve-DriverPath {

    # [FIX v7.0] Win32_SystemDriver.PathName comes in several shapes; all are resolved or reported.
    param([string]$PathName, [string]$WinDir = "C:\Windows")

    if ([string]::IsNullOrWhiteSpace($PathName)) { return $null }

    $P = $PathName.Trim()
    $WinDir = $WinDir.TrimEnd("\")

    if ($P.StartsWith('"')) {
        $End = $P.IndexOf('"', 1)
        if ($End -gt 0) { $P = $P.Substring(1, $End - 1) } else { $P = $P.Trim('"') }
    }
    else {
        $M = [regex]::Match($P, "^(.*?\.(?:sys|exe|dll))(?:\s|$)", "IgnoreCase")
        if ($M.Success) { $P = $M.Groups[1].Value }
    }

    $P = $P -replace "^\\\?\?\\", ""
    $P = $P -replace "^\\\\\?\\", ""
    $P = $P -replace "(?i)^%SystemRoot%", $WinDir
    $P = $P -replace "(?i)^%windir%", $WinDir

    if ($P -match "^\\SystemRoot\\(.*)$")          { return ($WinDir + "\" + $Matches[1]) }
    if ($P -match "^[A-Za-z]:\\")                  { return $P }
    if ($P -match "^(system32|syswow64|drivers)\\") { return ($WinDir + "\" + $P) }
    if ($P -match "^[^\\/:]+\\")                   { return ($WinDir + "\" + $P) }
    return $null
}

function Get-SignatureClass {

    param([string]$Status)

    switch ($Status) {
        "Valid"        { return "Valid" }
        "NotSigned"    { return "Unsigned" }
        "HashMismatch" { return "Tampered" }
        "NotTrusted"   { return "Untrusted" }
        default        { return "Unverifiable" }
    }
}

# ---------- Storage health, BitLocker, WinRE ----------

function Get-DiskHealthVerdict {

    # [FIX v7.0] "Unknown"/empty is not an ERROR; ERROR is reserved for Unhealthy on a boot disk.
    param([string]$Health, [bool]$IsBootDisk)

    switch -Regex ($Health) {
        "^Healthy$"   { return [PSCustomObject]@{ Status = "OK"; Text = "Healthy" } }
        "^Warning$"   { return [PSCustomObject]@{ Status = "WARNING"; Text = "Warning (storage subsystem reports degraded health)" } }
        "^Unhealthy$" {
            if ($IsBootDisk) { return [PSCustomObject]@{ Status = "ERROR"; Text = "Unhealthy (boot disk)" } }
            return [PSCustomObject]@{ Status = "WARNING"; Text = "Unhealthy (non-boot disk)" }
        }
        default       { return [PSCustomObject]@{ Status = "INFO"; Text = "Not verified - health status '$Health' is not reported by the driver" } }
    }
}

function Get-BitLockerVerdict {

    # [FIX v7.0] Off + FullyDecrypted is a choice (INFO); Off + encrypted volume is a suspended
    # protection (WARNING); unknown is "not verified".
    param($Protection, [string]$VolumeStatus)

    $P = $null
    try { $P = [int]$Protection } catch {}

    if ($P -eq 1) { return [PSCustomObject]@{ Status = "OK"; Text = "Enabled" } }

    if ($VolumeStatus -match "InProgress") {
        return [PSCustomObject]@{ Status = "INFO"; Text = "Encryption/decryption in progress ($VolumeStatus)" }
    }

    if ($P -eq 0 -and $VolumeStatus -match "FullyEncrypted|Used.?Space.?Only") {
        return [PSCustomObject]@{ Status = "WARNING"; Text = "Suspended (volume encrypted, protection off)" }
    }

    if ($P -eq 0) { return [PSCustomObject]@{ Status = "INFO"; Text = "Not enabled (volume not encrypted)" } }

    return [PSCustomObject]@{ Status = "INFO"; Text = "Not verified - protection status unknown" }
}

function Get-WinReState {

    # [NEW v7.0] ReAgent.xml is language-independent (reagentc output is localized).
    param([string]$XmlText)

    $R = [PSCustomObject]@{ State = "Unknown"; Path = $null; Guid = $null; Offset = $null; DiskId = $null }
    try {
        $X = [xml]$XmlText
        $Bcd = $X.SelectSingleNode("//WinreBCD")
        $Loc = $X.SelectSingleNode("//WinreLocation")
        if ($Loc) {
            $R.Path = $Loc.GetAttribute("path")
            $R.Guid = $Loc.GetAttribute("guid")
            [int64]$Off = 0
            if ([int64]::TryParse($Loc.GetAttribute("offset"), [ref]$Off)) { $R.Offset = $Off }
            [int]$DiskIdVal = 0
            if ([int]::TryParse($Loc.GetAttribute("id"), [ref]$DiskIdVal)) { $R.DiskId = $DiskIdVal }
        }
        if ($Bcd) {
            $BcdId = $Bcd.GetAttribute("id")
            if ($BcdId -and $BcdId -notmatch "^\{?0{8}-0{4}-0{4}-0{4}-0{12}\}?$") { $R.State = "Enabled" } else { $R.State = "Disabled" }
        }
    }
    catch {}
    return $R
}

function Find-WinRePartition {

    # [FIX v7.0.1] On the real machine the ReAgent.xml GUID did not match Get-Partition's Guid:
    # the partition is now matched by GUID (braces/case ignored) OR by disk number + byte offset,
    # which ReAgent.xml also records.
    param($Partitions, $WinRe)

    if (-not $WinRe) { return $null }

    $Norm = { param($G) ("$G" -replace "[{}]", "").ToLowerInvariant() }

    if ($WinRe.Guid) {
        foreach ($P in @($Partitions)) {
            if ((& $Norm $P.Guid) -eq (& $Norm $WinRe.Guid)) { return $P }
        }
    }
    if ($null -ne $WinRe.Offset) {
        foreach ($P in @($Partitions)) {
            if ($null -eq $P.Offset) { continue }
            $DiskOk = ($null -eq $WinRe.DiskId) -or ($P.DiskNumber -eq $WinRe.DiskId)
            if ($DiskOk -and ([int64]$P.Offset -eq [int64]$WinRe.Offset)) { return $P }
        }
    }
    return $null
}

# ---------- Event log, SFC, DISM ----------

function Get-EventsSafe {

    # [FIX v7.0] "no events" (a valid, good result) is distinguished from "log unreadable".
    param([hashtable]$Filter)

    $R = [PSCustomObject]@{ Status = "OK"; Events = @(); Error = $null }
    try {
        $R.Events = @(Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") { $R.Events = @() }
        else { $R.Status = "Error"; $R.Error = $_.Exception.GetType().Name + ": " + $_.Exception.Message }
    }
    return $R
}

function Get-CbsSrLines {

    # Reads the tail of CBS.log (shared read) and returns [SR] lines timestamped after $Since.
    param([datetime]$Since, [string]$Path = "$env:windir\Logs\CBS\CBS.log", [int]$TailBytes = 8388608)

    $Out = @()
    try {
        $Fs = New-Object System.IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $Start = [Math]::Max(0, $Fs.Length - $TailBytes)
            [void]$Fs.Seek($Start, [IO.SeekOrigin]::Begin)
            $Sr = New-Object System.IO.StreamReader($Fs, [Text.Encoding]::UTF8)
            $Txt = $Sr.ReadToEnd()
        }
        finally { $Fs.Dispose() }

        foreach ($L in ($Txt -split "\r?\n")) {
            if ($L -notmatch "\[SR\]") { continue }
            if ($L -match "^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})") {
                $Ts = [datetime]::ParseExact($Matches[1], "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)
                if ($Ts -ge $Since.AddSeconds(-2)) { $Out += $L }
            }
        }
    }
    catch {}
    return @($Out)
}

function Get-SfcVerdict {

    # Language-tolerant: console text (accents/apostrophes normalized) first, CBS.log [SR] lines as
    # a language-independent second source. The DE/ES/IT/PT phrases are best effort.
    param([string]$Text, [string[]]$SrLines = @())

    $T = ConvertTo-MatchText $Text

    $Ok  = @("did not find any integrity violation", "no integrity violation", "n'a trouve aucune violation", "aucune violation d'integrite",
             "keine integritatsverletzung", "no encontro ninguna infraccion", "non ha rilevato alcuna violazione", "nao encontrou nenhuma violacao")
    $Bad = @("found integrity violation", "found corrupt file", "a trouve des violations d'integrite", "a trouve des fichiers endommages",
             "integritatsverletzungen gefunden", "encontro infracciones de integridad", "ha rilevato violazioni", "encontrou violacoes")
    $Pend = @("repair pending", "en attente", "ausstehend", "pendiente")

    $TextBad  = [bool]($Bad  | Where-Object { $T.Contains($_) })
    $TextOk   = [bool]($Ok   | Where-Object { $T.Contains($_) })
    $TextPend = [bool]($Pend | Where-Object { $T.Contains($_) })

    $CbsBad  = [bool]($SrLines | Where-Object { $_ -match "Cannot repair member file|Repairing corrupted file|Hashes for file member .* do not match" })
    $CbsDone = [bool]($SrLines | Where-Object { $_ -match "\[SR\] Verify complete" })

    # "Clean" first: the German sentence "keine Integritaetsverletzungen gefunden" also contains the
    # corruption root, and no corruption sentence contains a negation pattern.
    if ($TextOk)   { return [PSCustomObject]@{ Verdict = "Clean";   Source = "console text" } }
    if ($TextBad)  { return [PSCustomObject]@{ Verdict = "Corrupt"; Source = "console text" } }
    if ($CbsBad)   { return [PSCustomObject]@{ Verdict = "Corrupt"; Source = "CBS.log" } }
    if ($TextPend) { return [PSCustomObject]@{ Verdict = "Pending"; Source = "console text" } }
    if ($CbsDone)  { return [PSCustomObject]@{ Verdict = "Clean";   Source = "CBS.log" } }
    return [PSCustomObject]@{ Verdict = "Unknown"; Source = "" }
}

function Test-IsPowerShellCore {

    # PowerShell 6+ (the Dism module cmdlets are not usable there, see the DISM CheckHealth step).
    return ($PSVersionTable.PSVersion.Major -ge 6)
}

function Get-DismStateFromCmdletOutput {

    # Output of "(Repair-WindowsImage -Online -CheckHealth).ImageHealthState.ToString()" run in
    # Windows PowerShell 5.1: an enum name, independent of the Windows language.
    param([string]$Text)

    $T = ("$Text" -replace "\s+", " ").Trim()
    if ($T -match "^(Healthy|Repairable|NonRepairable)$") { return $Matches[1] }
    return "Unknown"
}

function Get-DismVerdict {

    param([string]$Text)

    $T = ConvertTo-MatchText $Text

    if ($T -match "not repairable|n'est pas reparable|nicht reparierbar")                                      { return "NonRepairable" }
    if ($T -match "is repairable|est reparable|reparierbar|reparable")                                          { return "Repairable" }
    if ($T -match "no component store corruption|aucune alteration du magasin|aucune corruption du magasin|aucun endommagement|keine beschadigung des komponentenspeichers") { return "Healthy" }
    return "Unknown"
}

# ---------- Baseline ----------

function Read-BaselineSafe {

    param([string]$Path)

    $Out = [PSCustomObject]@{ Data = $null; Status = "Missing"; Message = "" }

    foreach ($Cand in @($Path, "$Path.bak")) {
        if (-not (Test-Path -LiteralPath $Cand)) { continue }
        try {
            $D = Get-Content -LiteralPath $Cand -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($null -eq $D) { throw "empty baseline" }
            $Out.Data   = $D
            $Out.Status = if ($Cand -eq $Path) { "Ok" } else { "Recovered" }
            return $Out
        }
        catch {
            $Out.Status  = "Corrupt"
            $Out.Message = $_.Exception.Message
        }
    }
    return $Out
}

function Write-BaselineSafe {

    # Atomic: write .tmp, validate, keep a .bak of the last good file, then move into place.
    param([string]$Path, $Object)

    try {
        $Tmp = "$Path.tmp"
        $Object | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $Tmp -Encoding UTF8 -ErrorAction Stop
        $null = Get-Content -LiteralPath $Tmp -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop

        if (Test-Path -LiteralPath $Path) {
            try {
                $null = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                Copy-Item -LiteralPath $Path -Destination "$Path.bak" -Force -ErrorAction Stop
            }
            catch {}
        }

        Move-Item -LiteralPath $Tmp -Destination $Path -Force -ErrorAction Stop
        return $null
    }
    catch {
        return $_.Exception.Message
    }
}

#endregion


#region SELFTEST

# [FIX v7.0] SelfTest runs before elevation and without side effects (no report folder, no UAC):
# it only exercises the pure parsing/decision functions plus the scoring and baseline helpers.
# The scenarios cover EN/FR/DE message variants, typographic apostrophes, odd driver paths,
# multi-ESP layouts, a stale Linux firmware entry, and a corrupted baseline.
if ($SelfTest) {

    $script:SelfPass = 0
    $script:SelfFail = 0

    function Assert-True {
        param([bool]$Condition, [string]$Name)
        if ($Condition) { $script:SelfPass++; Write-Host "  PASS  $Name" -ForegroundColor Green }
        else            { $script:SelfFail++; Write-Host "  FAIL  $Name" -ForegroundColor Red }
    }

    Write-Host ""
    Write-Host "Check-Boot v$script:ScriptVersion - SelfTest" -ForegroundColor Cyan
    Write-Host ""

    # The -Category ValidateSet attribute would reject $null in these tests
    try { (Get-Variable -Name Category -Scope Script).Attributes.Clear() } catch {}

    $Apos = [string][char]0x2019   # typographic apostrophe as found in French Windows messages

    # --- Recovery partition detection (MBR and GPT) ---
    Assert-True (Test-IsRecoveryPartition ([PSCustomObject]@{ Type = "Recovery"; MbrType = $null; GptType = $null })) "Recovery: Type = Recovery"
    Assert-True (Test-IsRecoveryPartition ([PSCustomObject]@{ Type = "IFS"; MbrType = 0x27; GptType = $null })) "Recovery: MBR type 0x27"
    Assert-True (Test-IsRecoveryPartition ([PSCustomObject]@{ Type = "Basic"; MbrType = $null; GptType = "{de94bba4-06d1-4d40-a16a-bfd50179d6ac}" })) "Recovery: GPT GUID with braces"
    Assert-True (Test-IsRecoveryPartition ([PSCustomObject]@{ Type = "Basic"; MbrType = $null; GptType = "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" })) "Recovery: GPT GUID upper case, no braces"
    Assert-True (-not (Test-IsRecoveryPartition ([PSCustomObject]@{ Type = "System"; MbrType = $null; GptType = "{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}" }))) "Recovery: ESP is not recovery"

    # --- Scoring ---
    $script:CategoryDisplayOrder = @("System", "BCD", "BitLocker")
    $SavedCategory = $script:Category
    $script:Category = $null
    Initialize-ScoreState
    Add-Result "BCD" "t1" "x" "ERROR"
    Add-Result "BCD" "t2" "x" "WARNING"
    Add-Result "BCD" "t3" "x" "INFO"
    Add-Result "BCD" "t4" "Not verified - test" "INFO"
    Assert-True ($script:HealthScore -eq 80) "Score: ERROR -15, WARNING -5, INFO 0"
    Assert-True ($script:CategoryScores["BCD"] -eq 60) "Category score: ERROR -30, WARNING -10"
    Assert-True ($script:NotVerifiedCount -eq 1) "Score: 'Not verified' rows are counted"
    Assert-True ($script:ErrorCount -eq 1 -and $script:BlockingCount -eq 0) "Score: error counters"
    Add-Result "BCD" "t5" "x" "ERROR" -Blocking
    Assert-True ($script:BlockingCount -eq 1) "Score: blocking counter"
    Assert-True ((Get-BootScoreState -RawScore 90 -ErrorCount 0 -BlockingCount 0).State -eq "EXCELLENT") "State: 90 clean = EXCELLENT"
    Assert-True ((Get-BootScoreState -RawScore 95 -ErrorCount 1 -BlockingCount 0).Score -eq 79) "State: any ERROR caps at 79"
    $Crit = Get-BootScoreState -RawScore 85 -ErrorCount 1 -BlockingCount 1
    Assert-True ($Crit.Score -eq 49 -and $Crit.State -eq "CRITICAL") "State: blocking caps at 49 / CRITICAL"
    $Bad = Get-BootScoreState -RawScore 55 -ErrorCount 3 -BlockingCount 3
    Assert-True ($Bad.State -eq "CRITICAL") "State: unbootable machine is never FAIR"
    $script:Category = @("BitLocker")
    Initialize-ScoreState
    Add-Result "BCD" "filtered" "x" "ERROR"
    Assert-True ($script:HealthScore -eq 100 -and @($script:Results).Count -eq 0) "-Category filter hides non-requested rows"
    Assert-True ((Test-Wanted @("BitLocker")) -and -not (Test-Wanted @("BCD"))) "-Category: Test-Wanted gates heavy checks"
    $script:Category = $SavedCategory

    # --- Text normalization ---
    Assert-True ((ConvertTo-MatchText "N${Apos}a trouv$([char]0xE9)  AUCUNE") -eq "n'a trouve aucune") "Normalize: accents, apostrophe, case, spaces"

    # --- SFC verdicts ---
    Assert-True ((Get-SfcVerdict "Windows Resource Protection did not find any integrity violations.").Verdict -eq "Clean") "SFC EN: clean"
    Assert-True ((Get-SfcVerdict "La protection des ressources Windows n${Apos}a trouv$([char]0xE9) aucune violation d${Apos}int$([char]0xE9)grit$([char]0xE9).").Verdict -eq "Clean") "SFC FR (typographic apostrophe): clean"
    Assert-True ((Get-SfcVerdict "La protection des ressources Windows a trouv$([char]0xE9) des violations d${Apos}int$([char]0xE9)grit$([char]0xE9).").Verdict -eq "Corrupt") "SFC FR: violations = Corrupt (was INFO in v6.1)"
    Assert-True ((Get-SfcVerdict "Windows Resource Protection found corrupt files and successfully repaired them.").Verdict -eq "Corrupt") "SFC EN: corrupt"
    Assert-True ((Get-SfcVerdict "Der Windows-Ressourcenschutz hat keine Integrit$([char]0xE4)tsverletzungen gefunden.").Verdict -eq "Clean") "SFC DE: clean"
    Assert-True ((Get-SfcVerdict "Der Windows-Ressourcenschutz hat Integrit$([char]0xE4)tsverletzungen gefunden.").Verdict -eq "Corrupt") "SFC DE: corrupt"
    Assert-True ((Get-SfcVerdict "There is a system repair pending which requires reboot to complete.").Verdict -eq "Pending") "SFC: repair pending"
    Assert-True ((Get-SfcVerdict "texte inconnu" @("2026-12-01 13:00:00, Info CBS [SR] Verify complete")).Verdict -eq "Clean") "SFC: CBS.log 'Verify complete' as language-independent source"
    Assert-True ((Get-SfcVerdict "texte inconnu" @("2026-12-01 13:00:00, Info CBS [SR] Cannot repair member file [l:10]'x.dll'")).Verdict -eq "Corrupt") "SFC: CBS.log corruption line"
    Assert-True ((Get-SfcVerdict "texte inconnu").Verdict -eq "Unknown") "SFC: unrecognized output is Unknown (never OK)"

    # --- DISM verdicts ---
    Assert-True ((Get-DismVerdict "No component store corruption detected.") -eq "Healthy") "DISM EN: healthy"
    Assert-True ((Get-DismVerdict "Aucune alt$([char]0xE9)ration du magasin de composants n${Apos}a $([char]0xE9)t$([char]0xE9) d$([char]0xE9)tect$([char]0xE9)e.") -eq "Healthy") "DISM FR (typographic apostrophe): healthy"
    Assert-True ((Get-DismVerdict "The component store is repairable.") -eq "Repairable") "DISM EN: repairable"
    Assert-True ((Get-DismVerdict "The component store is not repairable.") -eq "NonRepairable") "DISM EN: not repairable"
    Assert-True ((Get-DismVerdict "???") -eq "Unknown") "DISM: unknown"
    Assert-True ((Get-DismStateFromCmdletOutput "Healthy`r`n") -eq "Healthy" -and (Get-DismStateFromCmdletOutput "NonRepairable") -eq "NonRepairable" -and (Get-DismStateFromCmdletOutput "Repairable") -eq "Repairable") "DISM via Windows PowerShell 5.1: enum output parsed"
    Assert-True ((Get-DismStateFromCmdletOutput "Repair-WindowsImage: Class not registered") -eq "Unknown" -and (Get-DismStateFromCmdletOutput "Healthy but extra") -eq "Unknown" -and (Get-DismStateFromCmdletOutput "") -eq "Unknown") "DISM via Windows PowerShell 5.1: anything else is Unknown (falls back to dism.exe)"

    # --- Driver path resolution ---
    $W = "C:\Windows"
    Assert-True ((Resolve-DriverPath "C:\Windows\system32\drivers\acpi.sys" $W) -eq "C:\Windows\system32\drivers\acpi.sys") "Driver path: absolute"
    Assert-True ((Resolve-DriverPath "\SystemRoot\System32\drivers\x.sys" $W) -eq "C:\Windows\System32\drivers\x.sys") "Driver path: \SystemRoot\"
    Assert-True ((Resolve-DriverPath "System32\drivers\x.sys" $W) -eq "C:\Windows\System32\drivers\x.sys") "Driver path: relative System32\"
    Assert-True ((Resolve-DriverPath '"C:\Windows\System32\drivers\y.sys" -arg' $W) -eq "C:\Windows\System32\drivers\y.sys") "Driver path: quoted with arguments"
    Assert-True ((Resolve-DriverPath "\??\C:\Windows\system32\drivers\z.sys" $W) -eq "C:\Windows\system32\drivers\z.sys") "Driver path: \??\ prefix"
    Assert-True ((Resolve-DriverPath "C:\Windows\system32\drivers\w.sys /flag" $W) -eq "C:\Windows\system32\drivers\w.sys") "Driver path: trailing arguments"
    Assert-True ($null -eq (Resolve-DriverPath "" $W)) "Driver path: empty is unresolved"
    Assert-True ((Get-SignatureClass "HashMismatch") -eq "Tampered" -and (Get-SignatureClass "NotSigned") -eq "Unsigned" -and (Get-SignatureClass "UnknownError") -eq "Unverifiable") "Signature classes"

    # --- BCD / firmware text parsing (layout taken from a real 'bcdedit /enum firmware' output) ---
    $FwSample = @'
Firmware Boot Manager
---------------------
identifier              {fwbootmgr}
displayorder            {bootmgr}
                        {11111111-1111-1111-1111-111111111111}
timeout                 1

Firmware Application (101fffff)
-------------------------------
identifier              {11111111-1111-1111-1111-111111111111}
description             Ubuntu
path                    \EFI\UBUNTU\SHIMX64.EFI

Windows Boot Manager
--------------------
identifier              {bootmgr}
description             Windows Boot Manager
path                    \EFI\Microsoft\Boot\bootmgfw.efi
'@
    $Order = @(Get-BcdDisplayOrder $FwSample)
    Assert-True ($Order.Count -eq 2 -and $Order[0] -eq "{bootmgr}") "Boot order: first entry is {bootmgr}"
    $Entries = @(Get-FirmwareEntries $FwSample)
    Assert-True (@($Entries | Where-Object { Test-LinuxEntry $_ }).Count -eq 1) "Firmware entries: Ubuntu detected, Windows Boot Manager is not Linux"
    Assert-True (@($Entries | Where-Object { Test-AltBootloaderEntry $_ }).Count -eq 0) "Firmware entries: no OpenCore/Clover"
    Assert-True ((Get-BcdLoaderCount "path \windows\system32\winload.efi`npath \WINDOWS\system32\WINLOAD.EXE") -eq 2) "BCD: loader count"

    # --- Firmware / ESP / TPM / VM ---
    Assert-True ((ConvertTo-FirmwareKind 2) -eq "UEFI" -and (ConvertTo-FirmwareKind "Uefi") -eq "UEFI" -and (ConvertTo-FirmwareKind 1) -eq "Legacy" -and (ConvertTo-FirmwareKind "Bios") -eq "Legacy" -and (ConvertTo-FirmwareKind $null) -eq "Unknown") "Firmware kind mapping (Bios is Legacy)"
    $Sel = Select-ActiveEsp @([PSCustomObject]@{ DiskNumber = 0; PartitionNumber = 1 }, [PSCustomObject]@{ DiskNumber = 2; PartitionNumber = 1 }) 0
    Assert-True ($Sel.OnSystemDisk -and @($Sel.Candidates).Count -eq 1 -and @($Sel.Others).Count -eq 1) "ESP: system-disk ESP selected, USB ESP kept apart"
    Assert-True ((Get-EspFreeStatus 61.3 100).Status -eq "OK" -and (Get-EspFreeStatus 10 100).Status -eq "WARNING" -and (Get-EspFreeStatus 2 100).Status -eq "ERROR") "ESP free space thresholds"
    Assert-True ((Get-EspFreeStatus $null 100).Status -eq "INFO") "ESP free space: unreadable is INFO (was ERROR 0 MB)"
    Assert-True ((Get-TpmSpecMajor "2.0, 0, 1.16") -eq "2.0" -and (Get-TpmSpecMajor "1.2, 2, 3") -eq "1.2" -and $null -eq (Get-TpmSpecMajor "")) "TPM spec parsing"
    Assert-True ((Test-IsVirtualMachine "Virtual Machine" "Microsoft Corporation") -and -not (Test-IsVirtualMachine "GL753VD" "ASUSTeK COMPUTER INC.")) "VM detection"

    # --- Secure Boot / certificates ---
    Assert-True ((Resolve-SecureBootState $true "" 0 $true) -eq "Enabled") "Secure Boot state: enabled"
    Assert-True ((Resolve-SecureBootState $false "" 0 $true) -eq "Disabled") "Secure Boot state: disabled"
    Assert-True ((Resolve-SecureBootState $true "" 1 $true) -eq "SetupMode") "Secure Boot state: setup mode"
    Assert-True ((Resolve-SecureBootState $null "NotSupported" $null $null) -eq "NotSupported") "Secure Boot state: not supported"
    Assert-True ((Resolve-SecureBootState $null "Other" $null $null) -eq "Unreadable") "Secure Boot state: unreadable is not 'disabled'"

    $Esl = New-Object byte[] (28 + 48)
    [BitConverter]::GetBytes([uint32]76).CopyTo($Esl, 16)
    [BitConverter]::GetBytes([uint32]0).CopyTo($Esl, 20)
    [BitConverter]::GetBytes([uint32]48).CopyTo($Esl, 24)
    Assert-True ((Get-EfiSignatureCount $Esl) -eq 1) "EFI signature list: one 48-byte signature"
    $Two = $Esl + $Esl
    Assert-True ((Get-EfiSignatureCount $Two) -eq 2) "EFI signature list: two lists"
    Assert-True ((Get-EfiSignatureCount ([byte[]](1..10))) -eq -1) "EFI signature list: malformed = -1"
    $Cert = [Text.Encoding]::ASCII.GetBytes("xx Windows UEFI CA 2023 yy")
    Assert-True ((Test-BytesContainText $Cert "Windows UEFI CA 2023") -and -not (Test-BytesContainText $Cert "KEK 2K CA 2023")) "Certificate text search in DB/KEK bytes"
    Assert-True ((Get-BootMgrSigner "CN=Windows UEFI CA 2023, O=Microsoft Corporation" "") -eq "2023" -and (Get-BootMgrSigner "CN=Microsoft Windows Production PCA 2011" "") -eq "2011") "Boot manager signer classification"

    $T1 = Get-BootChainTrustState "Enabled" $true $true "Updated" 2 "2023"
    Assert-True ($T1.State -eq "Updated" -and $T1.Status -eq "OK") "Trust chain: 2023 deployed = OK (scope stated, revocation not claimed)"
    Assert-True ($T1.Text -match "not verified") "Trust chain: states that DBX revocation is not verified"
    Assert-True ((Get-BootChainTrustState "Disabled" $true $true "Updated" 2 "2023").State -eq "NotApplicable") "Trust chain: Secure Boot off = not applicable (no double penalty)"
    Assert-True ((Get-BootChainTrustState "Enabled" $false $false "NotStarted" 0 "2011").Status -eq "WARNING") "Trust chain: 2023 CA absent = WARNING"
    Assert-True ((Get-BootChainTrustState "Enabled" $true $true "InProgress" 1 "2011").State -eq "InProgress") "Trust chain: in progress"
    Assert-True ((Get-BootChainTrustState "Enabled" $null $null $null $null $null).Status -eq "INFO") "Trust chain: unreadable DB = not verified"

    Assert-True ((Get-DriftVerdict "A" "A" "Valid" $false) -eq "None") "Drift: unchanged"
    Assert-True ((Get-DriftVerdict "A" "B" "Valid" $true) -eq "Explained") "Drift: changed after an update = explained"
    Assert-True ((Get-DriftVerdict "A" "B" "Valid" $false) -eq "Unexplained") "Drift: changed with no update = unexplained"
    Assert-True ((Get-DriftVerdict "A" "B" "HashMismatch" $true) -eq "Tampered") "Drift: invalid signature = tampered"
    Assert-True ((Get-DriftVerdict $null "B" "Valid" $false) -eq "NoBaseline") "Drift: no baseline"

    # --- Storage, BitLocker, WinRE ---
    Assert-True ((Get-DiskHealthVerdict "Healthy" $true).Status -eq "OK") "Disk: Healthy"
    Assert-True ((Get-DiskHealthVerdict "Unknown" $true).Status -eq "INFO") "Disk: Unknown is INFO (was ERROR in v6.1)"
    Assert-True ((Get-DiskHealthVerdict "Unhealthy" $true).Status -eq "ERROR" -and (Get-DiskHealthVerdict "Unhealthy" $false).Status -eq "WARNING") "Disk: Unhealthy ERROR only on the boot disk"
    Assert-True ((Get-BitLockerVerdict 1 "FullyEncrypted").Status -eq "OK") "BitLocker: on"
    Assert-True ((Get-BitLockerVerdict 0 "FullyDecrypted").Status -eq "INFO") "BitLocker: decrypted volume = choice (INFO)"
    Assert-True ((Get-BitLockerVerdict 0 "FullyEncrypted").Status -eq "WARNING") "BitLocker: suspended = WARNING"
    Assert-True ((Get-BitLockerVerdict 2 "Unknown").Status -eq "INFO") "BitLocker: unknown = INFO"

    $ReXml = '<?xml version="1.0" encoding="utf-8"?><WindowsRE version="2.0"><WinreBCD id="{00f1874c-bc94-11f0-85d5-aca20997588a}"/><WinreLocation path="\Recovery\WindowsRE" id="0" offset="255080792064" guid="{3d80e1fc-e6b7-430e-be7e-6895be9d18ff}"/></WindowsRE>'
    $Re = Get-WinReState $ReXml
    Assert-True ($Re.State -eq "Enabled" -and $Re.Guid -eq "{3d80e1fc-e6b7-430e-be7e-6895be9d18ff}") "WinRE: enabled, location GUID read from ReAgent.xml"
    $ReOff = Get-WinReState '<WindowsRE><WinreBCD id="{00000000-0000-0000-0000-000000000000}"/></WindowsRE>'
    Assert-True ($ReOff.State -eq "Disabled") "WinRE: zero GUID = disabled"
    Assert-True ((Get-WinReState "not xml").State -eq "Unknown") "WinRE: unparseable = Unknown"
    Assert-True ($Re.Offset -eq 255080792064 -and $Re.DiskId -eq 0) "WinRE: disk id and byte offset read from ReAgent.xml"

    # --- v7.0.1: WinRE <-> partition matching (GUID did not match on the real machine) ---
    $PartsW = @(
        [PSCustomObject]@{ DiskNumber = 0; PartitionNumber = 4; Guid = "{AAAAAAAA-0000-0000-0000-000000000004}"; Offset = 255080792064 },
        [PSCustomObject]@{ DiskNumber = 1; PartitionNumber = 2; Guid = "{BBBBBBBB-0000-0000-0000-000000000002}"; Offset = 255080792064 })
    $ByGuid = Find-WinRePartition $PartsW ([PSCustomObject]@{ Guid = "{aaaaaaaa-0000-0000-0000-000000000004}"; Offset = $null; DiskId = $null })
    Assert-True ($ByGuid -and $ByGuid.PartitionNumber -eq 4) "WinRE match: by GUID (braces and case ignored)"
    $ByOff = Find-WinRePartition $PartsW ([PSCustomObject]@{ Guid = "{3d80e1fc-e6b7-430e-be7e-6895be9d18ff}"; Offset = 255080792064; DiskId = 0 })
    Assert-True ($ByOff -and $ByOff.DiskNumber -eq 0) "WinRE match: GUID differs, disk + offset match"
    Assert-True ($null -eq (Find-WinRePartition $PartsW ([PSCustomObject]@{ Guid = "{x}"; Offset = 123; DiskId = 0 }))) "WinRE match: nothing matches = null"
    Assert-True ($null -eq (Find-WinRePartition $PartsW $null)) "WinRE match: no WinRE state = null"

    Assert-True ($null -eq (Get-EmbeddedSigner "/nonexistent/file.efi")) "Embedded signer: unreadable file = null (no exception)"

    # --- v7.0.1: certificate names and trust-row wording ---
    Assert-True ((Get-CertName "CN=Windows UEFI CA 2023, O=Microsoft Corporation, C=US") -eq "Windows UEFI CA 2023") "Cert name: CN extracted"
    $TrOther = Get-BootChainTrustState "Enabled" $true $true "Updated" 2 "Other" "Some Issuer CA"
    Assert-True ($TrOther.Status -eq "OK" -and $TrOther.Text -match "WindowsUEFICA2023Capable = 2" -and $TrOther.Text -match "issuer: Some Issuer CA" -and $TrOther.Text -notmatch "signed by the 2023 CA") "Trust: Capable=2 with another issuer is not presented as signature-confirmed"
    $Tr23 = Get-BootChainTrustState "Enabled" $true $true "Updated" 2 "2023" "Windows UEFI CA 2023"
    Assert-True ($Tr23.Text -match "signed by the 2023 CA \(issuer: Windows UEFI CA 2023\)") "Trust: signature-confirmed wording"

    # --- Native output decoding ---
    $Utf16 = [Text.Encoding]::Unicode.GetBytes("No integrity violations")
    Assert-True ((ConvertFrom-NativeBytes $Utf16 850) -eq "No integrity violations") "Native output: UTF-16LE (sfc) decoded"
    $Oem = [Text.Encoding]::GetEncoding(850).GetBytes("magasin de composants d$([char]0xE9)tect$([char]0xE9)")
    Assert-True ((ConvertFrom-NativeBytes $Oem 850) -eq "magasin de composants d$([char]0xE9)tect$([char]0xE9)") "Native output: OEM code page (dism) decoded"

    # --- Baseline: atomic write, corruption, recovery ---
    $TmpDir = Join-Path ([IO.Path]::GetTempPath()) ("CheckBootSelfTest_" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null
    $Bp = Join-Path $TmpDir "Baseline_Boot.json"
    Assert-True ((Read-BaselineSafe $Bp).Status -eq "Missing") "Baseline: missing"
    $Err1 = Write-BaselineSafe $Bp ([PSCustomObject]@{ LastScore = 90; ScoreHistory = @([PSCustomObject]@{ Date = "d"; Score = 90 }) })
    Assert-True ($null -eq $Err1 -and (Read-BaselineSafe $Bp).Status -eq "Ok") "Baseline: written and read"
    $Err2 = Write-BaselineSafe $Bp ([PSCustomObject]@{ LastScore = 85; ScoreHistory = @() })
    Assert-True ($null -eq $Err2 -and (Test-Path "$Bp.bak")) "Baseline: previous good file kept as .bak"
    Set-Content -LiteralPath $Bp -Value "{ not json" -Encoding UTF8
    $Rec = Read-BaselineSafe $Bp
    Assert-True ($Rec.Status -eq "Recovered" -and $Rec.Data.LastScore -eq 90) "Baseline: corrupted file recovered from .bak"
    Set-Content -LiteralPath "$Bp.bak" -Value "{ not json" -Encoding UTF8
    Assert-True ((Read-BaselineSafe $Bp).Status -eq "Corrupt") "Baseline: both corrupted is reported (not silent)"
    $Err3 = Write-BaselineSafe $Bp ([PSCustomObject]@{ LastScore = 70; ScoreHistory = @() })
    Assert-True ($null -eq $Err3 -and (Read-BaselineSafe $Bp).Data.LastScore -eq 70) "Baseline: corrupted file replaced by a valid one"
    Remove-Item -LiteralPath $TmpDir -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host ""
    $Color = if ($script:SelfFail -eq 0) { "Green" } else { "Red" }
    Write-Host "SelfTest: $script:SelfPass passed, $script:SelfFail failed." -ForegroundColor $Color
    if ($script:SelfFail -gt 0) { exit 1 }
    exit 0
}

#endregion

#region AUTO-ELEVATION

$currentPrincipal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)

if (-not $currentPrincipal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {

    if (-not $PSCommandPath) {
        Write-Host "Administrator rights are required and the script cannot relaunch itself (no script path). Run the saved .ps1 file as Administrator." -ForegroundColor Red
        exit 1
    }

    # [FIX v7.0] Relaunch with the same engine (powershell.exe or pwsh.exe) and -Command, so that
    # -Category "A","B" reaches the elevated instance as a real array (-File passed one string).
    $Engine = $null
    try { $Engine = (Get-Process -Id $PID).Path } catch {}
    if (-not $Engine) { $Engine = "powershell.exe" }

    $Q = { param($S) "'" + ($S -replace "'", "''") + "'" }
    $Cmd = "& " + (& $Q $PSCommandPath)
    if ($Silent)         { $Cmd += " -Silent" }
    if ($SkipSlowChecks) { $Cmd += " -SkipSlowChecks" }
    if ($DeepScan)       { $Cmd += " -DeepScan" }
    if ($Category)       { $Cmd += " -Category " + (($Category | ForEach-Object { & $Q $_ }) -join ",") }

    try {
        Start-Process -FilePath $Engine -Verb RunAs -ArgumentList ("-NoProfile -ExecutionPolicy Bypass -Command " + $Cmd) -ErrorAction Stop
    }
    catch {
        Write-Host "Elevation was cancelled or failed: $($_.Exception.Message)" -ForegroundColor Yellow
        exit 1
    }
    exit
}

try { Set-ExecutionPolicy Bypass -Scope Process -Force -ErrorAction Stop } catch {}

#endregion

#region INITIALIZATION

Initialize-ScoreState

# Shared state filled by the regions below
$PartitionStyle      = $null
$FirmwareType        = "Unknown"
$SecureBootState     = "Unreadable"
$BCDText             = ""
$WinVersion          = $null
$IsVM                = $false
$SystemPartition     = $null
$SystemDisk          = $null
$Esp                 = $null
$EspVolPath          = $null
$EspBootMgrPath      = $null
$EspReadable         = $false
$BootMgrSigner       = $null
$BootMgrIssuer       = $null
$ServicingStatus     = $null
$ServicingCapable    = $null
$Db2023              = $null
$Kek2023             = $null
$WinloadHash         = $null
$BootmgfwHash        = $null
$BootmgfwWindowsHash = $null
$DBXSize             = $null
$DBXHash             = $null
$DBXEntries          = $null
$RecoveryPartitions  = @()
$WinReGuid           = $null
$FwText              = ""
$FwEntries           = @()
$ExportErrors        = @()

# A run is "complete" (allowed to extend the score history) only without -Category / -SkipSlowChecks
$IsCompleteRun = (-not $Category) -and (-not $SkipSlowChecks)

$Timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm"

$ReportDir = "$env:USERPROFILE\Desktop\Maintenance_Reports\Check-Boot"
if (-not (Test-Path $ReportDir)) {
    New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
}

$CsvPath      = "$ReportDir\Rapport_Boot_$Timestamp.csv"
$HtmlPath     = "$ReportDir\Rapport_Boot_$Timestamp.html"
$JsonPath     = "$ReportDir\Rapport_Boot_$Timestamp.json"
$BaselinePath = "$ReportDir\Baseline_Boot.json"

# [FIX v7.0] Baseline loaded once, safely (falls back to .bak, reports corruption)
$BaselineRead = Read-BaselineSafe $BaselinePath
$PrevBaseline = $BaselineRead.Data

#endregion

#region STARTUP

if (Test-IsInteractive) { Clear-Host }

Write-Info ""
Write-Info "Check-Boot v$script:ScriptVersion — advanced Windows boot health analysis" "Cyan"

#endregion

#region RESTORE POINT

# [CHANGED v7.0] This script modifies nothing: a restore point protects against nothing here, and
# Enable-ComputerRestore silently turned System Protection on. The parameter is kept so existing
# shortcuts/tasks do not break.
if ($CreateRestorePoint) {
    Add-Result "System" "Restore point" "Not created - Check-Boot is read-only (parameter kept for compatibility)" "INFO"
}

#endregion

#region WINDOWS VERSION

Show-Step "Detecting Windows version..." 3

try {

    $OSInfo     = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $WinCaption = $OSInfo.Caption
    $WinBuild   = $OSInfo.BuildNumber
    $WinVersion = "$WinCaption (Build $WinBuild)"

    Add-Result "System" "Windows version" $WinVersion "OK"

    $LastBoot = $OSInfo.LastBootUpTime
    $Uptime   = (Get-Date) - $LastBoot
    $Inv      = [Globalization.CultureInfo]::InvariantCulture

    Add-Result "System" "Last boot" "$($LastBoot.ToString('dd/MM/yyyy HH:mm', $Inv)) (uptime: $([Math]::Round($Uptime.TotalHours,1))h)" "OK"
}
catch {

    Add-Result "System" "Windows version" "Not verified - $($_.Exception.Message)" "INFO"
}

try {
    $CsInfo = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $IsVM   = Test-IsVirtualMachine -Model $CsInfo.Model -Manufacturer $CsInfo.Manufacturer
}
catch {}

switch ($BaselineRead.Status) {
    "Recovered" { Add-Result "System" "Baseline" "Main baseline unreadable ($($BaselineRead.Message)); restored from the .bak copy" "INFO" }
    "Corrupt"   { Add-Result "System" "Baseline" "Baseline unreadable ($($BaselineRead.Message)); a new baseline will be created at the end of a complete run" "INFO" }
}

#endregion

#region FIRMWARE

Show-Step "Detecting firmware type..." 6

$FirmwareType = Get-FirmwareKind

switch ($FirmwareType) {
    "UEFI"   { Add-Result "Firmware" "Firmware type" "UEFI" "OK" }
    "Legacy" { Add-Result "Firmware" "Firmware type" "Legacy BIOS" "OK" }
    default  { Add-Result "Firmware" "Firmware type" "Not verified - firmware type could not be determined (GetFirmwareType and PEFirmwareType failed)" "INFO" }
}

#endregion

#region SYSTEM PARTITION

Show-Step "Analyzing the system disk..." 9

try {

    $SystemLetter    = $env:SystemDrive.TrimEnd(":")
    $SystemPartition = Get-Partition -DriveLetter $SystemLetter -ErrorAction Stop | Select-Object -First 1
    $SystemDisk      = $SystemPartition.DiskNumber
    $PartitionStyle  = (Get-Disk -Number $SystemDisk -ErrorAction Stop).PartitionStyle.ToString()

    if ($PartitionStyle -in @("GPT", "MBR")) { Add-Result "Disk" "Partition type" $PartitionStyle "OK" }
    else { Add-Result "Disk" "Partition type" "Not verified - unexpected partition style '$PartitionStyle'" "INFO" }
}
catch {

    # Dynamic disks / Storage Spaces are not listed by Get-Partition: not a boot failure.
    Add-Result "Disk" "Partition type" "Not verified - system partition not found by Get-Partition ($($_.Exception.GetType().Name))" "INFO"
}

#endregion

#region BCD

Show-Step "Reading the BCD..." 14

$BcdExe = Get-SystemExe "bcdedit.exe"
$BcdRes = Invoke-NativeCapture -FilePath $BcdExe -Arguments @("/enum", "all") -TimeoutSec 60
$BCDText = $BcdRes.Text

if (-not $BcdExe -or $BcdRes.Error) {

    Add-Result "BCD" "BCD access" "Not verified - bcdedit could not be run ($(if ($BcdRes.Error) { $BcdRes.Error } else { 'not found' }))" "INFO"
}
elseif ($BcdRes.ExitCode -ne 0 -or -not $BCDText) {

    Add-Result "BCD" "BCD access" "Not accessible (bcdedit exit code $($BcdRes.ExitCode))" "ERROR" -Blocking
}
else {

    Add-Result "BCD" "BCD access" "Accessible" "OK"

    if ($BCDText -match "\{bootmgr\}") { Add-Result "BCD" "Boot Manager" "Present" "OK" }
    else { Add-Result "BCD" "Boot Manager" "Missing from the BCD store" "ERROR" -Blocking }

    $EfiLoaders = ([regex]::Matches($BCDText, "(?i)\\winload\.efi\b")).Count
    $ExeLoaders = ([regex]::Matches($BCDText, "(?i)\\winload\.exe\b")).Count

    if ($FirmwareType -eq "UEFI" -and $EfiLoaders -eq 0 -and $ExeLoaders -gt 0) {
        Add-Result "BCD" "Bootloader type" "winload.exe only, but the firmware is UEFI" "WARNING"
    }
    elseif ($FirmwareType -eq "Legacy" -and $ExeLoaders -eq 0 -and $EfiLoaders -gt 0) {
        Add-Result "BCD" "Bootloader type" "winload.efi only, but the firmware is Legacy BIOS" "WARNING"
    }
    elseif ($EfiLoaders + $ExeLoaders -eq 0) {
        Add-Result "BCD" "Bootloader type" "No winload entry found in the BCD" "ERROR" -Blocking
    }
    else {
        $LoaderName = if ($EfiLoaders -gt 0) { "winload.efi" } else { "winload.exe" }
        Add-Result "BCD" "Bootloader type" $LoaderName "OK"
    }

    # Heuristic thresholds (not Microsoft values): current OS + WinRE loader + a few leftovers.
    $LoaderCount = Get-BcdLoaderCount $BCDText
    if ($LoaderCount -gt 6) { Add-Result "BCD" "Windows boot entries (winload)" "$LoaderCount loader entries (heuristic: more than 6, review with bcdedit /enum all)" "WARNING" }
    else { Add-Result "BCD" "Windows boot entries (winload)" "$LoaderCount entry/entries (includes the recovery loader)" "OK" }

    try {
        $BcdObjects = @(Get-ChildItem "HKLM:\BCD00000000\Objects" -ErrorAction Stop).Count
        if ($BcdObjects -gt 40) { Add-Result "BCD" "BCD objects (live registry)" "$BcdObjects objects (heuristic: more than 40)" "WARNING" }
        else { Add-Result "BCD" "BCD objects (live registry)" "$BcdObjects objects" "OK" }
    }
    catch {
        Add-Result "BCD" "BCD objects (live registry)" "Not verified - $($_.Exception.GetType().Name)" "INFO"
    }
}

# Firmware entries (NVRAM) are needed by Boot Order, Dual Boot and Hackintosh
if ($FirmwareType -eq "UEFI" -and $BcdExe) {
    $FwRes     = Invoke-NativeCapture -FilePath $BcdExe -Arguments @("/enum", "firmware") -TimeoutSec 60
    $FwText    = $FwRes.Text
    $FwEntries = @(Get-FirmwareEntries $FwText)
}

#endregion

#region SECURE BOOT

Show-Step "Analyzing Secure Boot..." 20

$SetupByte   = $null
$PkPresent   = $null
$SbReadError = ""

if ($FirmwareType -eq "UEFI") {

    $Conf    = $null
    $ErrKind = ""

    try { $Conf = Confirm-SecureBootUEFI -ErrorAction Stop }
    catch {
        if ($_.Exception.GetType().Name -eq "PlatformNotSupportedException") { $ErrKind = "NotSupported" } else { $ErrKind = "Error" }
        $SbReadError = $_.Exception.GetType().Name
    }

    if (-not $ErrKind) {
        try { $SetupByte = (Get-SecureBootUEFI -Name SetupMode -ErrorAction Stop).Bytes[0] } catch {}
        try { $PkPresent = (@((Get-SecureBootUEFI -Name PK -ErrorAction Stop).Bytes).Count -gt 0) } catch {}
    }

    $SecureBootState = Resolve-SecureBootState -ConfirmResult $Conf -ErrorKind $ErrKind -SetupModeByte $SetupByte -PkPresent $PkPresent

    switch ($SecureBootState) {
        "Enabled"      { Add-Result "Secure Boot" "State" "Enabled" "OK" }
        "Disabled"     { Add-Result "Secure Boot" "State" "Disabled in the UEFI settings" "WARNING" }
        "SetupMode"    { Add-Result "Secure Boot" "State" "Setup Mode (no Platform Key enrolled): Secure Boot is not enforcing" "WARNING" }
        "NotSupported" { Add-Result "Secure Boot" "State" "Not supported by this firmware" "INFO" }
        default        { Add-Result "Secure Boot" "State" "Not verified - Secure Boot state could not be read ($SbReadError)" "INFO" }
    }
}
elseif ($FirmwareType -eq "Legacy") {

    $SecureBootState = "NotApplicable"
    Add-Result "Secure Boot" "State" "Not applicable (Legacy BIOS)" "INFO"
}
else {

    Add-Result "Secure Boot" "State" "Not verified - firmware type unknown" "INFO"
}

#endregion

#region TPM

Show-Step "Analyzing the TPM..." 26

try {

    $TpmInfo = Get-Tpm -ErrorAction Stop

    if (-not $TpmInfo.TpmPresent) {

        Add-Result "TPM" "TPM present" "Not present" $(if ($IsVM) { "INFO" } else { "WARNING" })
    }
    else {

        Add-Result "TPM" "TPM present" "Present" "OK"

        # [FIX v7.0] Get-Tpm has no SpecVersion property (confirmed on the 2026-12-01 machine);
        # the version comes from Win32_Tpm ("2.0, 0, 1.16").
        $SpecMajor = $null
        try {
            $W32 = Get-CimInstance -Namespace "root\cimv2\Security\MicrosoftTpm" -ClassName Win32_Tpm -ErrorAction Stop | Select-Object -First 1
            $SpecMajor = Get-TpmSpecMajor $W32.SpecVersion
        }
        catch {}

        if ($SpecMajor -eq "2.0")  { Add-Result "TPM" "TPM version" "2.0" "OK" }
        elseif ($SpecMajor)        { Add-Result "TPM" "TPM version" "$SpecMajor (below the Windows 11 requirement of 2.0)" "INFO" }
        else                       { Add-Result "TPM" "TPM version" "Not verified - Win32_Tpm did not report SpecVersion" "INFO" }

        if ($TpmInfo.TpmEnabled -and $TpmInfo.TpmActivated) { Add-Result "TPM" "TPM state" "Enabled and activated" "OK" }
        else { Add-Result "TPM" "TPM state" "Enabled: $($TpmInfo.TpmEnabled) / Activated: $($TpmInfo.TpmActivated)" "WARNING" }
    }
}
catch {

    Add-Result "TPM" "TPM present" "Not verified - Get-Tpm failed ($($_.Exception.GetType().Name))" "INFO"
}

#endregion

#region EFI

Show-Step "Analyzing the EFI partition..." 30

# --- helpers local to the EFI region ---
function Get-SigInfo {
    param([string]$Path)
    $R = [PSCustomObject]@{ Status = "Unavailable"; Signer = $null; Issuer = ""; IssuerName = "" }
    try {
        $S = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $R.Status = $S.Status.ToString()
        if ($S.SignerCertificate) {
            $R.Issuer = $S.SignerCertificate.Issuer
            $R.IssuerName = Get-CertName $S.SignerCertificate.Issuer
            $R.Signer = Get-BootMgrSigner -Issuer $S.SignerCertificate.Issuer -Subject $S.SignerCertificate.Subject
        }
    }
    catch {}
    return $R
}

function Add-SigRow {
    param([string]$Name, $Sig)
    switch ($Sig.Status) {
        "Valid"        { Add-Result "EFI" $Name "Valid (issuer: $(if ($Sig.IssuerName) { $Sig.IssuerName } else { 'n/a' }))" "OK" }
        "HashMismatch" { Add-Result "EFI" $Name "Signature hash mismatch: the file was modified after signing" "ERROR" -Blocking }
        "NotSigned"    { Add-Result "EFI" $Name "Not signed" "WARNING" }
        "Unavailable"  { Add-Result "EFI" $Name "Not verified - signature could not be read" "INFO" }
        default        { Add-Result "EFI" $Name "Signature present but chain not validated locally (status $($Sig.Status); issuer: $(if ($Sig.IssuerName) { $Sig.IssuerName } else { 'n/a' }))" "INFO" }
    }
}

$script:UpdateSinceChecked = $null
function Test-UpdateSinceLastRun {
    if ($null -ne $script:UpdateSinceChecked) { return $script:UpdateSinceChecked }
    $script:UpdateSinceChecked = $false
    try {
        if ($PrevBaseline -and $PrevBaseline.LastRun) {
            $Prev = [datetime]::ParseExact([string]$PrevBaseline.LastRun, "yyyy-MM-dd HH:mm", [Globalization.CultureInfo]::InvariantCulture)
            $Newer = @(Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $Prev.Date })
            $script:UpdateSinceChecked = ($Newer.Count -gt 0)
        }
    }
    catch {}
    return $script:UpdateSinceChecked
}

function Add-DriftRow {
    param([string]$Name, [string]$Path, [string]$PrevHash, [string]$CurHash)
    if (-not $CurHash -or -not $PrevHash) { return }
    $SigStatus = ""
    if ($PrevHash -ne $CurHash) { $SigStatus = (Get-SigInfo $Path).Status }
    switch (Get-DriftVerdict -PrevHash $PrevHash -CurHash $CurHash -SignatureStatus $SigStatus -UpdateSinceLastRun (Test-UpdateSinceLastRun)) {
        "Tampered"    { Add-Result "EFI" "Drift $Name" "Hash changed AND signature invalid ($SigStatus)" "ERROR" }
        "Explained"   { Add-Result "EFI" "Drift $Name" "Changed since the last run; an update was installed since then" "INFO" }
        "Unexplained" { Add-Result "EFI" "Drift $Name" "Changed since the last run with no update installed since then" "WARNING" }
    }
}

# winload.efi lives on the system partition (Windows copy), not on the ESP
$WinloadPath = "$env:windir\System32\winload.efi"

if ($FirmwareType -eq "UEFI") {

    try {

        $AllEsp = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.GptType -match "(?i)c12a7328-f81f-11d2-ba4b-00a0c93ec93b" })
        $Sel    = Select-ActiveEsp -Esps $AllEsp -SystemDisk $SystemDisk

        if (@($Sel.Candidates).Count -eq 0) {

            Add-Result "EFI" "EFI partition" "No EFI System Partition found" "ERROR" -Blocking
        }
        else {

            # Several candidates on the system disk: keep the one that actually holds the boot manager
            $Esp = $Sel.Candidates | Select-Object -First 1
            if (@($Sel.Candidates).Count -gt 1) {
                foreach ($C in $Sel.Candidates) {
                    $CP = ($C.AccessPaths | Where-Object { $_ -match "^\\\\\?\\Volume\{[0-9a-fA-F-]+\}\\$" } | Select-Object -First 1)
                    if ($CP -and (Test-Path -LiteralPath ($CP + "EFI\Microsoft\Boot\bootmgfw.efi"))) { $Esp = $C; break }
                }
            }

            $Where = "disk $($Esp.DiskNumber), partition $($Esp.PartitionNumber)"
            if ($Sel.OnSystemDisk) { Add-Result "EFI" "EFI partition" "Present ($Where, system disk)" "OK" }
            else { Add-Result "EFI" "EFI partition" "Present ($Where); the active ESP could not be confirmed against the system disk$(if ($null -ne $SystemDisk) { " (disk $SystemDisk)" } else { " (system disk unknown)" })" "INFO" }

            if (@($Sel.Others).Count -gt 0) {
                Add-Result "EFI" "Other ESPs" "$(@($Sel.Others).Count) other EFI System Partition(s) (disk $((@($Sel.Others) | ForEach-Object { $_.DiskNumber } | Select-Object -Unique) -join ', ')); not measured" "INFO"
            }

            $EspVolPath = ($Esp.AccessPaths | Where-Object { $_ -match "^\\\\\?\\Volume\{[0-9a-fA-F-]+\}\\$" } | Select-Object -First 1)

            # --- free space (unreadable volume is INFO, never "0 MB") ---
            try {
                $EspVol = Get-Volume -Partition $Esp -ErrorAction Stop | Select-Object -First 1
                $FreeMB = if ($null -ne $EspVol.SizeRemaining) { $EspVol.SizeRemaining / 1MB } else { $null }
                $SizeMB = if ($null -ne $EspVol.Size) { $EspVol.Size / 1MB } else { $null }
                $Free   = Get-EspFreeStatus -FreeMB $FreeMB -SizeMB $SizeMB
                Add-Result "EFI" "EFI free space" $Free.Text $Free.Status
            }
            catch {
                Add-Result "EFI" "EFI free space" "Not verified - $($_.Exception.GetType().Name)" "INFO"
            }

            # --- files on the REAL ESP, read through its volume GUID path (no mount) ---
            if ($EspVolPath) {
                $EspBootMgrPath = $EspVolPath + "EFI\Microsoft\Boot\bootmgfw.efi"
                $EspReadable    = [bool](Test-Path -LiteralPath $EspVolPath -ErrorAction SilentlyContinue)
            }

            if (-not $EspReadable) {

                Add-Result "EFI" "bootmgfw.efi" "Not verified - the ESP is not readable without mounting it" "INFO"
            }
            elseif (Test-Path -LiteralPath $EspBootMgrPath) {

                Add-Result "EFI" "bootmgfw.efi" "Present on the ESP" "OK"

                $BootmgfwHash = Get-FileSha256 $EspBootMgrPath
                if ($BootmgfwHash) { Add-Result "EFI" "SHA256 bootmgfw.efi" $BootmgfwHash "OK" }
                else { Add-Result "EFI" "SHA256 bootmgfw.efi" "Not verified - hash could not be computed" "INFO" }

                $EspSig = Get-SigInfo $EspBootMgrPath
                $BootMgrSigner = $EspSig.Signer
                $BootMgrIssuer = $EspSig.IssuerName
                Add-SigRow "bootmgfw.efi signature" $EspSig

                # Embedded certificate (what the firmware verifies); names are informational, Windows decides trust.
                $Emb = Get-EmbeddedSigner $EspBootMgrPath
                if ($Emb) {
                    $BootMgrSigner = Get-BootMgrSigner -Issuer $Emb.Issuer -Subject $Emb.Subject
                    $BootMgrIssuer = $Emb.IssuerName
                    Add-Result "EFI" "bootmgfw.efi embedded signer" "issuer: $($Emb.IssuerName); subject: $($Emb.SubjectName) (certificate carried by the file; trust is decided by Windows, see the signature row)" "INFO"
                }
            }
            else {

                Add-Result "EFI" "bootmgfw.efi" "Missing from the ESP (\EFI\Microsoft\Boot\bootmgfw.efi)" "ERROR" -Blocking:([bool]$Sel.OnSystemDisk)
            }
        }
    }
    catch {

        Add-Result "EFI" "EFI partition" "Not verified - detection error ($($_.Exception.GetType().Name))" "INFO"
    }

    # --- Windows-side copies (kept separate from the ESP) ---
    if (Test-Path -LiteralPath $WinloadPath) {

        Add-Result "EFI" "winload.efi" "Present" "OK" 

        $WinloadHash = Get-FileSha256 $WinloadPath
        if ($WinloadHash) { Add-Result "EFI" "SHA256 winload.efi" $WinloadHash "OK" }
        Add-SigRow "winload.efi signature" (Get-SigInfo $WinloadPath)
    }
    else {

        Add-Result "EFI" "winload.efi" "Missing ($WinloadPath)" "ERROR" -Blocking
    }

    $WinSrc = "$env:windir\Boot\EFI\bootmgfw.efi"
    if (Test-Path -LiteralPath $WinSrc) {

        $BootmgfwWindowsHash = Get-FileSha256 $WinSrc

        if ($BootmgfwHash -and $BootmgfwWindowsHash) {
            if ($BootmgfwHash -eq $BootmgfwWindowsHash) { Add-Result "EFI" "ESP vs Windows source copy" "bootmgfw.efi identical to C:\Windows\Boot\EFI" "OK" }
            else { Add-Result "EFI" "ESP vs Windows source copy" "bootmgfw.efi differs from C:\Windows\Boot\EFI (expected once the 2023-signed boot manager is deployed)" "INFO" }
        }
    }

    # --- drift against the baseline ---
    if ($PrevBaseline) {
        $PrevWin = if ($PrevBaseline.PSObject.Properties.Name -contains "WinloadHash") { [string]$PrevBaseline.WinloadHash } else { "" }
        $PrevEsp = if ($PrevBaseline.PSObject.Properties.Name -contains "BootmgfwEspHash") { [string]$PrevBaseline.BootmgfwEspHash } else { "" }
        # v6.x stored the C:\Windows\Boot\EFI copy under "BootmgfwHash": same file as the Windows copy
        $PrevWinSrc = if ($PrevBaseline.PSObject.Properties.Name -contains "BootmgfwWindowsHash") { [string]$PrevBaseline.BootmgfwWindowsHash }
                      elseif ($PrevBaseline.PSObject.Properties.Name -contains "BootmgfwHash") { [string]$PrevBaseline.BootmgfwHash } else { "" }

        Add-DriftRow "winload.efi" $WinloadPath $PrevWin $WinloadHash
        if ($EspReadable) { Add-DriftRow "bootmgfw.efi (ESP)" $EspBootMgrPath $PrevEsp $BootmgfwHash }
        Add-DriftRow "bootmgfw.efi (Windows copy)" $WinSrc $PrevWinSrc $BootmgfwWindowsHash
    }
}
elseif ($FirmwareType -eq "Legacy") {

    Add-Result "EFI" "EFI partition" "Not applicable (Legacy BIOS)" "INFO"
}

#endregion

#region LEGACY BIOS

Show-Step "Analyzing Legacy BIOS..." 50

if ($FirmwareType -eq "Legacy") {

    if (Test-Path -LiteralPath "$env:windir\System32\winload.exe") { Add-Result "Legacy BIOS" "winload.exe" "Present" "OK" }
    else { Add-Result "Legacy BIOS" "winload.exe" "Missing" "ERROR" -Blocking }
}

#endregion

#region SECURE BOOT KEYS

Show-Step "Analyzing Secure Boot keys..." 55

if ($FirmwareType -eq "UEFI" -and $SecureBootState -ne "NotSupported") {

    $KeyWarn = if ($SecureBootState -eq "Enabled") { "WARNING" } else { "INFO" }

    if ($PkPresent -eq $true)      { Add-Result "Secure Boot Keys" "PK store" "Present" "OK" }
    elseif ($PkPresent -eq $false) { Add-Result "Secure Boot Keys" "PK store" "No Platform Key enrolled" "INFO" }

    $DbBytes = $null; $KekBytes = $null; $DbxBytes = $null
    try { $DbBytes  = [byte[]](Get-SecureBootUEFI -Name db  -ErrorAction Stop).Bytes } catch {}
    try { $KekBytes = [byte[]](Get-SecureBootUEFI -Name KEK -ErrorAction Stop).Bytes } catch {}
    try { $DbxBytes = [byte[]](Get-SecureBootUEFI -Name dbx -ErrorAction Stop).Bytes } catch {}

    if ($DbBytes)  { Add-Result "Secure Boot Keys" "DB store"  "Present ($($DbBytes.Length) bytes)" "OK" }
    else           { Add-Result "Secure Boot Keys" "DB store"  "Missing or not readable" $KeyWarn }

    if ($KekBytes) { Add-Result "Secure Boot Keys" "KEK store" "Present ($($KekBytes.Length) bytes)" "OK" }
    else           { Add-Result "Secure Boot Keys" "KEK store" "Missing or not readable" $KeyWarn }

    if ($DbBytes)  { $Db2023  = Test-BytesContainText $DbBytes  "Windows UEFI CA 2023" }
    if ($KekBytes) { $Kek2023 = Test-BytesContainText $KekBytes "KEK 2K CA 2023" }

    # Facts only: the penalty (if any) is carried once by the Security "2023 certificate chain" row.
    if ($null -ne $Db2023)  { Add-Result "Secure Boot Keys" "DB: Windows UEFI CA 2023"  $(if ($Db2023)  { "Present" } else { "Absent" }) $(if ($Db2023)  { "OK" } else { "INFO" }) }
    if ($null -ne $Kek2023) { Add-Result "Secure Boot Keys" "KEK: KEK 2K CA 2023"        $(if ($Kek2023) { "Present" } else { "Absent" }) $(if ($Kek2023) { "OK" } else { "INFO" }) }

    if ($DbxBytes -and $DbxBytes.Length -gt 0) {

        $DBXSize = $DbxBytes.Length
        try { $DBXHash = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($DbxBytes)) -replace "-", "") } catch {}
        $Cnt = Get-EfiSignatureCount $DbxBytes
        if ($Cnt -ge 0) { $DBXEntries = $Cnt }

        $DbxText = "Present ($DBXSize bytes" + $(if ($null -ne $DBXEntries) { ", $DBXEntries entries" } else { "" }) + ")"
        Add-Result "Secure Boot Keys" "DBX store" $DbxText "OK"

        if ($PrevBaseline) {
            $PrevEntries = $null
            $PrevSize    = $null
            if ($PrevBaseline.PSObject.Properties.Name -contains "DBXEntries" -and $null -ne $PrevBaseline.DBXEntries) { $PrevEntries = [int]$PrevBaseline.DBXEntries }
            if ($PrevBaseline.PSObject.Properties.Name -contains "DBXSize"    -and $null -ne $PrevBaseline.DBXSize)    { $PrevSize    = [int]$PrevBaseline.DBXSize }
            $PrevHashDbx = if ($PrevBaseline.PSObject.Properties.Name -contains "DBXHash") { [string]$PrevBaseline.DBXHash } else { "" }

            if ($null -ne $PrevEntries -and $null -ne $DBXEntries -and $DBXEntries -lt $PrevEntries) {
                Add-Result "Secure Boot Keys" "DBX regression" "DBX shrank ($PrevEntries -> $DBXEntries entries): revocations may have been removed" "WARNING"
            }
            elseif ($null -eq $PrevEntries -and $PrevSize -gt 0 -and $DBXSize -lt $PrevSize) {
                Add-Result "Secure Boot Keys" "DBX regression" "DBX size decreased ($PrevSize -> $DBXSize bytes)" "WARNING"
            }
            elseif ($PrevHashDbx -and $DBXHash -and $PrevHashDbx -ne $DBXHash) {
                Add-Result "Secure Boot Keys" "DBX update" "DBX content changed since the last run (not smaller)" "INFO"
            }
        }
    }
    else {

        Add-Result "Secure Boot Keys" "DBX store" "Missing or not readable" $KeyWarn
    }
}

#endregion

#region SECURITY

Show-Step "Analyzing the 2023 Secure Boot chain, VBS and HVCI..." 62

if ($FirmwareType -eq "UEFI") {

    try {
        $Sv = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing" -ErrorAction Stop
        $ServicingStatus  = [string]$Sv.UEFICA2023Status
        $ServicingCapable = $Sv.WindowsUEFICA2023Capable
    }
    catch {}

    $Trust = Get-BootChainTrustState -SecureBootState $SecureBootState -Db2023 $Db2023 -Kek2023 $Kek2023 `
                 -ServicingStatus $ServicingStatus -Capable $ServicingCapable -BootMgrSigner $BootMgrSigner -SignerName $BootMgrIssuer

    Add-Result "Security" "Secure Boot 2023 certificate chain" $Trust.Text $Trust.Status

    if ($SecureBootState -eq "Enabled") {
        Add-Result "Security" "PCA 2011 revocation (DBX)" "Not verified - the DBX entry that revokes the 2011 Windows Production PCA is not checked by this script" "INFO"
    }
}
elseif ($FirmwareType -eq "Legacy") {

    Add-Result "Security" "Secure Boot 2023 certificate chain" "Not applicable (Legacy BIOS)" "INFO"
}

# VBS / HVCI: tied to the secure boot path (Secure Boot + UEFI lock)
try {

    $DeviceGuard = Get-CimInstance -Namespace "root\Microsoft\Windows\DeviceGuard" -ClassName Win32_DeviceGuard -ErrorAction Stop

    $VBSRunning = $DeviceGuard.VirtualizationBasedSecurityStatus
    # 0 = Off / 1 = Enabled but not running / 2 = Running

    if ($VBSRunning -eq 2)     { Add-Result "Security" "VBS (Virtualization Based Security)" "Active" "OK" }
    elseif ($VBSRunning -eq 1) { Add-Result "Security" "VBS (Virtualization Based Security)" "Enabled but not started (reboot required?)" "WARNING" }
    else                       { Add-Result "Security" "VBS (Virtualization Based Security)" "Inactive" "INFO" }

    if (@($DeviceGuard.SecurityServicesRunning) -contains 2) { Add-Result "Security" "HVCI (Memory Integrity)" "Active" "OK" }
    elseif (@($DeviceGuard.SecurityServicesConfigured) -contains 2) { Add-Result "Security" "HVCI (Memory Integrity)" "Configured but not running" "WARNING" }
    else { Add-Result "Security" "HVCI (Memory Integrity)" "Inactive" "INFO" }
}
catch {

    Add-Result "Security" "VBS / HVCI" "Not verified - WMI class not available ($($_.Exception.GetType().Name))" "INFO"
}

#endregion

#region BOOT DRIVERS

Show-Step "Verifying boot driver signatures..." 68

if (Test-Wanted @("Boot Drivers")) {

    try {

        $BootDrivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction Stop | Where-Object { $_.StartMode -in @("Boot", "System") })

        $Checked    = 0
        $Unresolved = @()
        $ByClass    = @{ Tampered = @(); Unsigned = @(); Untrusted = @(); Unverifiable = @() }

        foreach ($Drv in $BootDrivers) {

            $DrvPath = Resolve-DriverPath -PathName $Drv.PathName -WinDir $env:windir
            if (-not $DrvPath -or -not (Test-Path -LiteralPath $DrvPath)) { $Unresolved += $Drv.Name; continue }

            $Sig = $null
            try { $Sig = Get-AuthenticodeSignature -LiteralPath $DrvPath -ErrorAction Stop } catch {}
            if (-not $Sig) { $Unresolved += $Drv.Name; continue }

            $Checked++
            $Class = Get-SignatureClass $Sig.Status.ToString()
            if ($Class -ne "Valid") { $ByClass[$Class] += $Drv.Name }
        }

        $ShowList = { param($L) (($L | Select-Object -First 8) -join ", ") + $(if (@($L).Count -gt 8) { ", ..." } else { "" }) }

        if ($ByClass.Tampered.Count -gt 0)     { Add-Result "Boot Drivers" "Driver signatures - modified" "$($ByClass.Tampered.Count): $(& $ShowList $ByClass.Tampered)" "ERROR" }
        if ($ByClass.Unsigned.Count -gt 0)     { Add-Result "Boot Drivers" "Driver signatures - unsigned" "$($ByClass.Unsigned.Count): $(& $ShowList $ByClass.Unsigned)" "WARNING" }
        if ($ByClass.Untrusted.Count -gt 0)    { Add-Result "Boot Drivers" "Driver signatures - untrusted chain" "$($ByClass.Untrusted.Count): $(& $ShowList $ByClass.Untrusted)" "WARNING" }
        if ($ByClass.Unverifiable.Count -gt 0) { Add-Result "Boot Drivers" "Driver signatures - not verifiable" "$($ByClass.Unverifiable.Count): $(& $ShowList $ByClass.Unverifiable)" "INFO" }

        $Problems = $ByClass.Tampered.Count + $ByClass.Unsigned.Count + $ByClass.Untrusted.Count

        if ($Unresolved.Count -eq 0 -and $Problems -eq 0 -and $ByClass.Unverifiable.Count -eq 0) {
            Add-Result "Boot Drivers" "Driver signatures - coverage" "All $Checked boot/system drivers verified, no problem found" "OK"
        }
        elseif ($Unresolved.Count -gt 0) {
            Add-Result "Boot Drivers" "Driver signatures - coverage" "Not verified - $Checked checked, $($Unresolved.Count) file(s) not resolved ($(& $ShowList $Unresolved))" "INFO"
        }
        else {
            Add-Result "Boot Drivers" "Driver signatures - coverage" "$Checked boot/system drivers checked" "INFO"
        }
    }
    catch {

        Add-Result "Boot Drivers" "Driver signatures" "Not verified - $($_.Exception.GetType().Name): $($_.Exception.Message)" "INFO"
    }
}

#endregion

#region FAST BOOT

# Fast startup performs an incomplete shutdown: informational (user choice), not a defect.
Show-Step "Analyzing Fast Boot..." 70

try {

    $HiberbootKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power"
    $Hiberboot    = $null

    if (Test-Path $HiberbootKey) { $Hiberboot = (Get-ItemProperty -Path $HiberbootKey -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled }

    # A policy value overrides the user setting
    try {
        $PolVal = (Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name HiberbootEnabled -ErrorAction Stop).HiberbootEnabled
        if ($null -ne $PolVal) { $Hiberboot = $PolVal }
    }
    catch {}

    $HibernateOn = $null
    try { $HibernateOn = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Power" -Name HibernateEnabled -ErrorAction Stop).HibernateEnabled } catch {}

    if ($null -eq $Hiberboot)         { Add-Result "Fast Boot" "Fast startup" "Not verified - HiberbootEnabled value not found" "INFO" }
    elseif ($Hiberboot -ne 1)         { Add-Result "Fast Boot" "Fast startup" "Disabled" "OK" }
    elseif ($HibernateOn -eq 0)       { Add-Result "Fast Boot" "Fast startup" "Configured but inactive (hibernation is disabled)" "INFO" }
    else                              { Add-Result "Fast Boot" "Fast startup" "Enabled (hybrid shutdown; a full restart does not apply it)" "INFO" }
}
catch {

    Add-Result "Fast Boot" "Fast startup" "Not verified - $($_.Exception.GetType().Name)" "INFO"
}

#endregion

#region BITLOCKER

Show-Step "Analyzing BitLocker..." 73

try {

    $BL  = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    $Blv = Get-BitLockerVerdict -Protection $BL.ProtectionStatus -VolumeStatus ([string]$BL.VolumeStatus)

    Add-Result "BitLocker" "Protection" $Blv.Text $Blv.Status
}
catch {

    Add-Result "BitLocker" "Protection" "Not verified - Get-BitLockerVolume failed ($($_.Exception.GetType().Name))" "INFO"
}

#endregion

#region WINRE

Show-Step "Analyzing WinRE..." 76

$ReAgentPath = "$env:windir\System32\Recovery\ReAgent.xml"
$WinRe = $null

try {
    $WinRe = Get-WinReState -XmlText (Get-Content -LiteralPath $ReAgentPath -Raw -ErrorAction Stop)
}
catch {}

if ($WinRe -and $WinRe.State -eq "Enabled") {

    $WinReGuid = $WinRe.Guid
    Add-Result "WinRE" "Recovery environment" "Enabled (location: $($WinRe.Path))" "OK"
}
elseif ($WinRe -and $WinRe.State -eq "Disabled") {

    Add-Result "WinRE" "Recovery environment" "Disabled (run 'reagentc /enable' as Administrator)" "WARNING"
}
else {

    Add-Result "WinRE" "Recovery environment" "Not verified - ReAgent.xml missing or unreadable" "INFO"
}

#endregion

#region RECOVERY

Show-Step "Analyzing the recovery partition..." 78

try {

    $RecoveryPartitions = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { Test-IsRecoveryPartition $_ })

    $Referenced = Find-WinRePartition -Partitions $RecoveryPartitions -WinRe $WinRe

    if ($Referenced) {
        Add-Result "Recovery" "Recovery partition" "Present (disk $($Referenced.DiskNumber), partition $($Referenced.PartitionNumber), referenced by WinRE)" "OK"
    }
    elseif ($SystemPartition -and (Find-WinRePartition -Partitions @($SystemPartition) -WinRe $WinRe)) {
        Add-Result "Recovery" "Recovery partition" "WinRE is stored on the system partition (no dedicated recovery partition)" "INFO"
    }
    elseif ($RecoveryPartitions.Count -gt 0) {
        $RecDesc = ($RecoveryPartitions | ForEach-Object { "disk $($_.DiskNumber) part $($_.PartitionNumber) offset $($_.Offset) guid $($_.Guid)" }) -join "; "
        $ReDesc  = if ($WinRe -and $WinRe.State -eq "Enabled") { "WinRE location: disk $($WinRe.DiskId) offset $($WinRe.Offset) guid $($WinRe.Guid)" } else { "WinRE location unknown" }
        Add-Result "Recovery" "Recovery partition" "$($RecoveryPartitions.Count) recovery partition(s) found, none matches the WinRE location ($ReDesc; found: $RecDesc)" "INFO"
    }
    elseif ($WinRe -and $WinRe.State -eq "Disabled") {
        Add-Result "Recovery" "Recovery partition" "No recovery partition found (WinRE is disabled)" "WARNING"
    }
    else {
        Add-Result "Recovery" "Recovery partition" "No recovery partition found" "INFO"
    }

    # Recovery partitions are hidden (no access path): winre.wim itself cannot be checked without mounting.
    if ($Referenced) { Add-Result "Recovery" "winre.wim" "Not verified - the hidden partition is not mounted by this read-only check" "INFO" }
}
catch {

    Add-Result "Recovery" "Recovery partition" "Not verified - $($_.Exception.GetType().Name)" "INFO"
}

#endregion

#region SMART

Show-Step "Analyzing storage health..." 80

try {

    $BootDisks = @()
    if ($null -ne $SystemDisk) { $BootDisks += [int]$SystemDisk }
    if ($Esp)                  { $BootDisks += [int]$Esp.DiskNumber }
    $BootDisks += @($RecoveryPartitions | ForEach-Object { [int]$_.DiskNumber })
    $BootDisks = @($BootDisks | Select-Object -Unique)

    $PhysDisks = @(Get-PhysicalDisk -ErrorAction Stop)

    foreach ($PD in $PhysDisks) {

        $IsBoot = $false
        try { $IsBoot = ($BootDisks -contains [int]$PD.DeviceId) } catch {}

        $Dv   = Get-DiskHealthVerdict -Health ([string]$PD.HealthStatus) -IsBootDisk $IsBoot
        $Name = if ($PD.FriendlyName) { $PD.FriendlyName } else { "Disk $($PD.DeviceId)" }
        $Tag  = if ($IsBoot) { " [boot disk]" } else { "" }

        Add-Result "SMART" "$Name$Tag" $Dv.Text $Dv.Status

        if ($IsBoot) {
            try {
                $Rc = Get-StorageReliabilityCounter -PhysicalDisk $PD -ErrorAction Stop
                $Bits = @()
                $Bad  = $false
                if ($null -ne $Rc.Wear)        { $Bits += "wear $($Rc.Wear)%"; if ([int]$Rc.Wear -ge 90) { $Bad = $true } }
                if ($null -ne $Rc.Temperature) { $Bits += "temp $($Rc.Temperature) C" }
                $Unc = 0
                if ($null -ne $Rc.ReadErrorsUncorrected)  { $Unc += [int64]$Rc.ReadErrorsUncorrected }
                if ($null -ne $Rc.WriteErrorsUncorrected) { $Unc += [int64]$Rc.WriteErrorsUncorrected }
                if ($null -ne $Rc.ReadErrorsUncorrected -or $null -ne $Rc.WriteErrorsUncorrected) { $Bits += "uncorrected errors $Unc"; if ($Unc -gt 0) { $Bad = $true } }
                if ($Bits.Count -gt 0) { Add-Result "SMART" "$Name (reliability)" ($Bits -join ", ") $(if ($Bad) { "WARNING" } else { "OK" }) }
            }
            catch {}
        }
    }
}
catch {

    Add-Result "SMART" "Storage health" "Not verified - Get-PhysicalDisk failed ($($_.Exception.GetType().Name))" "INFO"
}

#endregion

#region SYSTEM INTEGRITY

Show-Step "Verifying system integrity (SFC / DISM)..." 84

$SfcVerdictValue = "Unknown"

if (Test-Wanted @("System Integrity")) {

    if ($SkipSlowChecks) {

        Add-Result "System Integrity" "SFC /verifyonly" "Skipped (-SkipSlowChecks)" "INFO"
        Add-Result "System Integrity" "DISM CheckHealth" "Skipped (-SkipSlowChecks)" "INFO"
    }
    else {

        # --- SFC ---
        $SfcExe   = Get-SystemExe "sfc.exe"
        $SfcStart = Get-Date
        $SfcRes   = Invoke-NativeCapture -FilePath $SfcExe -Arguments @("/verifyonly") -TimeoutSec 900

        if (-not $SfcExe) {
            Add-Result "System Integrity" "SFC /verifyonly" "Not verified - sfc.exe not found" "INFO"
        }
        elseif ($SfcRes.TimedOut) {
            Add-Result "System Integrity" "SFC /verifyonly" "Not verified - timed out after 15 minutes (process killed)" "INFO"
        }
        elseif ($SfcRes.Error) {
            Add-Result "System Integrity" "SFC /verifyonly" "Not verified - $($SfcRes.Error)" "INFO"
        }
        else {

            $SrLines = Get-CbsSrLines -Since $SfcStart
            $Sv      = Get-SfcVerdict -Text $SfcRes.Text -SrLines $SrLines
            $SfcVerdictValue = $Sv.Verdict
            $SfcSecs = [int]((Get-Date) - $SfcStart).TotalSeconds
            $Ex      = "exit code $($SfcRes.ExitCode); $SfcSecs s"

            switch ($Sv.Verdict) {
                "Clean"   { Add-Result "System Integrity" "SFC /verifyonly" "No integrity violation detected (source: $($Sv.Source); $Ex)" "OK" }
                "Corrupt" { Add-Result "System Integrity" "SFC /verifyonly" "Integrity violations detected (source: $($Sv.Source); $Ex) - run 'sfc /scannow' from an elevated prompt" "ERROR" }
                "Pending" { Add-Result "System Integrity" "SFC /verifyonly" "Not verified - a system repair is pending (reboot, then run the check again; $Ex)" "INFO" }
                default {
                    $Snip = (($SfcRes.Text -replace "\s+", " ").Trim())
                    if ($Snip.Length -gt 120) { $Snip = $Snip.Substring(0, 120) + "..." }
                    Add-Result "System Integrity" "SFC /verifyonly" "Not verified - output not recognized ($Ex): $Snip" "INFO"
                }
            }
        }

        # --- DISM CheckHealth (stored health flag only) ---
        $DismState  = "Unknown"
        $DismNote   = ""
        $DismSource = "Repair-WindowsImage"
        $CmdletErr  = ""
        $DismWatch  = [System.Diagnostics.Stopwatch]::StartNew()

        if (Test-IsPowerShellCore) {

            # [FIX v7.0.4] On PowerShell 7 the Dism cmdlet fails with "Class not registered" only after
            # ~135 s (measured on the author's machine). The same cmdlet is run in Windows PowerShell 5.1.
            $WinPs      = Get-SystemExe "WindowsPowerShell\v1.0\powershell.exe"
            $DismSource = "Repair-WindowsImage via Windows PowerShell 5.1"
            $PsRes = Invoke-NativeCapture -FilePath $WinPs -Arguments @("-NoProfile", "-NonInteractive", "-Command", "(Repair-WindowsImage -Online -CheckHealth).ImageHealthState.ToString()") -TimeoutSec 180
            if ($PsRes.TimedOut) { $CmdletErr = "timed out" } elseif ($PsRes.Error) { $CmdletErr = $PsRes.Error }
            $DismState = Get-DismStateFromCmdletOutput $PsRes.Text
        }
        else {

            try {
                $Img = Repair-WindowsImage -Online -CheckHealth -ErrorAction Stop
                $DismState = $Img.ImageHealthState.ToString()
            }
            catch { $CmdletErr = $_.Exception.GetType().Name }
        }

        if ($DismState -eq "Unknown") {

            $DismSource = "dism.exe (cmdlet path unavailable or failed$(if ($CmdletErr) { ': ' + $CmdletErr }))"
            $DismExe = Get-SystemExe "Dism.exe"
            $DismRes = Invoke-NativeCapture -FilePath $DismExe -Arguments @("/Online", "/Cleanup-Image", "/CheckHealth") -TimeoutSec 600
            if ($DismRes.TimedOut) { $DismNote = " (timed out after 10 minutes)" }
            elseif (-not $DismRes.Error) { $DismState = Get-DismVerdict $DismRes.Text }
        }

        $DismWatch.Stop()
        $DismInfo = "source: $DismSource; $([int]$DismWatch.Elapsed.TotalSeconds) s"

        switch ($DismState) {
            "Healthy"       { Add-Result "System Integrity" "DISM CheckHealth" "Image healthy (reads the stored health flag only; use -DeepScan for a full scan; $DismInfo)" "OK" }
            "Repairable"    { Add-Result "System Integrity" "DISM CheckHealth" "Component store repairable - run 'DISM /Online /Cleanup-Image /RestoreHealth' ($DismInfo)" "WARNING" }
            "NonRepairable" { Add-Result "System Integrity" "DISM CheckHealth" "Component store not repairable ($DismInfo)" "ERROR" }
            default         { Add-Result "System Integrity" "DISM CheckHealth" "Not verified - state not determined$DismNote ($DismInfo)" "INFO" }
        }

        # --- Optional / triggered DISM ScanHealth (read-only, slow) ---
        if (($DeepScan -or $SfcVerdictValue -eq "Corrupt") -and $DismState -eq "Healthy") {

            $DismExe2 = Get-SystemExe "Dism.exe"
            $Scan = Invoke-NativeCapture -FilePath $DismExe2 -Arguments @("/Online", "/Cleanup-Image", "/ScanHealth") -TimeoutSec 1800

            if ($Scan.TimedOut) { Add-Result "System Integrity" "DISM ScanHealth" "Not verified - timed out after 30 minutes" "INFO" }
            else {
                switch (Get-DismVerdict $Scan.Text) {
                    "Healthy"       { Add-Result "System Integrity" "DISM ScanHealth" "No component store corruption detected" "OK" }
                    "Repairable"    { Add-Result "System Integrity" "DISM ScanHealth" "Component store repairable - run 'DISM /Online /Cleanup-Image /RestoreHealth'" "WARNING" }
                    "NonRepairable" { Add-Result "System Integrity" "DISM ScanHealth" "Component store not repairable" "ERROR" }
                    default         { Add-Result "System Integrity" "DISM ScanHealth" "Not verified - output not recognized" "INFO" }
                }
            }
        }
    }
}

#endregion

#region BOOT ORDER

Show-Step "Analyzing the firmware boot order..." 92

if ($FirmwareType -eq "UEFI" -and $BcdExe) {

    $FwBm = Invoke-NativeCapture -FilePath $BcdExe -Arguments @("/enum", "{fwbootmgr}") -TimeoutSec 60
    $Bm   = Invoke-NativeCapture -FilePath $BcdExe -Arguments @("/enum", "{bootmgr}") -TimeoutSec 60

    if ($FwBm.ExitCode -ne 0 -or $FwBm.Error) {

        Add-Result "Boot Order" "Firmware boot order" "Not verified - {fwbootmgr} could not be read (exit code $($FwBm.ExitCode))" "INFO"
    }
    else {

        $Order = @(Get-BcdDisplayOrder $FwBm.Text)

        if ($Order.Count -eq 0)             { Add-Result "Boot Order" "Firmware boot order" "Not verified - no display order found" "INFO" }
        elseif ($Order[0] -eq "{bootmgr}")  { Add-Result "Boot Order" "Firmware boot order" "Windows Boot Manager is first ($($Order.Count) entries)" "OK" }
        else {
            Add-Result "Boot Order" "Firmware boot order" "Windows Boot Manager is not first (first entry: $($Order[0]); $($Order.Count) entries)" "INFO"
        }
    }

    $BmPath = Get-BcdElement -Block $Bm.Text -Name "path"
    if ($Bm.ExitCode -ne 0 -or -not $BmPath) { Add-Result "Boot Order" "{bootmgr} path" "Not verified - path not read" "INFO" }
    elseif ($BmPath -match "(?i)^\\EFI\\Microsoft\\Boot\\bootmgfw\.efi$") { Add-Result "Boot Order" "{bootmgr} path" $BmPath "OK" }
    else { Add-Result "Boot Order" "{bootmgr} path" "$BmPath (not the standard \EFI\Microsoft\Boot\bootmgfw.efi)" "WARNING" }
}

#endregion

#region DUAL BOOT

Show-Step "Detecting other operating systems..." 94

if ($FirmwareType -eq "UEFI") {

    # [FIX v7.0] Real firmware entries + their files on the ESP + Linux partitions on internal disks.
    $LinuxEntries = @($FwEntries | Where-Object { Test-LinuxEntry $_ })

    $LinuxParts = @()
    try {
        $InternalDisks = @(Get-Disk -ErrorAction Stop | Where-Object { $_.BusType -ne "USB" } | ForEach-Object { $_.Number })
        $LinuxParts = @(Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.GptType -match "(?i)0FC63DAF-8483-4772-8E79-3D69D8477DE4" -and $InternalDisks -contains $_.DiskNumber })
    }
    catch {}

    $WithFiles = @()
    $Stale     = @()
    foreach ($LE in $LinuxEntries) {
        if ($EspReadable -and $LE.Path -and (Test-Path -LiteralPath ($EspVolPath + $LE.Path.TrimStart("\")))) { $WithFiles += $LE } else { $Stale += $LE }
    }

    if ($LinuxParts.Count -gt 0 -or $WithFiles.Count -gt 0) {
        Add-Result "Dual Boot" "Linux detected" "Yes ($($WithFiles.Count) firmware entry/entries with files on the ESP, $($LinuxParts.Count) Linux partition(s) on internal disks)" "INFO"
    }
    elseif ($LinuxEntries.Count -gt 0 -and $EspReadable) {
        $Names = ($LinuxEntries | ForEach-Object { if ($_.Description) { $_.Description } else { $_.Path } } | Select-Object -Unique) -join ", "
        Add-Result "Dual Boot" "Linux detected" "No Linux installation found: stale firmware entry only ($Names; files missing from the ESP, no Linux partition)" "INFO"
    }
    elseif ($LinuxEntries.Count -gt 0) {
        Add-Result "Dual Boot" "Linux detected" "Not verified - Linux firmware entry found but the ESP is not readable to check its files" "INFO"
    }
    else {
        Add-Result "Dual Boot" "Linux detected" "No" "INFO"
    }
}

#endregion

#region HACKINTOSH

Show-Step "Detecting alternative bootloaders..." 96

if ($FirmwareType -eq "UEFI") {

    $Alt = @($FwEntries | Where-Object { Test-AltBootloaderEntry $_ })
    if ($Alt.Count -gt 0) { Add-Result "Hackintosh" "Alternative bootloader" "Detected in the firmware entries (OpenCore/Clover path)" "INFO" }
    else { Add-Result "Hackintosh" "Alternative bootloader" "Not detected" "OK" }
}

#endregion

#region WIN11 COMPATIBILITY

Show-Step "Checking the boot layout..." 98

if ($FirmwareType -eq "Unknown" -or -not $PartitionStyle) {

    Add-Result "Win11 Compatibility" "Boot layout (UEFI + GPT)" "Not verified - firmware type or partition style unknown" "INFO"
}
elseif ($FirmwareType -eq "UEFI" -and $PartitionStyle -eq "GPT") {

    Add-Result "Win11 Compatibility" "Boot layout (UEFI + GPT)" "UEFI + GPT (TPM 2.0 and Secure Boot are reported in their own categories)" "OK"
}
else {

    Add-Result "Win11 Compatibility" "Boot layout (UEFI + GPT)" "$FirmwareType + $PartitionStyle (Windows 11 requires UEFI + GPT)" "INFO"
}

#endregion

#region BOOT LOG

Show-Step "Analyzing the boot log..." 98

if (Test-Wanted @("Boot Log")) {

    $BootEv = Get-EventsSafe @{ LogName = "System"; ProviderName = "Microsoft-Windows-Kernel-Boot"; Level = 1, 2; StartTime = (Get-Date).AddDays(-7) }

    if ($BootEv.Status -eq "Error") {

        Add-Result "Boot Log" "Kernel-Boot errors (last 7 days)" "Not verified - log not readable ($($BootEv.Error))" "INFO"
    }
    elseif (@($BootEv.Events).Count -gt 0) {

        $TopIds    = @($BootEv.Events | Group-Object Id | Sort-Object Count -Descending | Select-Object -First 3)
        $TopIdsStr = ($TopIds | ForEach-Object { "ID $($_.Name) x$($_.Count)" }) -join ", "

        # Neutral hint only: the cause is hardware/firmware specific and is not diagnosed by this script.
        if ($TopIds | Where-Object { $_.Name -eq "124" }) {
            $TopIdsStr += " [ID 124 recurring: on pre-Windows 11 firmware this is often VBS/PCR7 binding - check msinfo32 'PCR 7 Configuration' and the event details]"
        }

        Add-Result "Boot Log" "Kernel-Boot errors (last 7 days)" "$(@($BootEv.Events).Count) error(s) - $TopIdsStr" "WARNING"
    }
    else {

        Add-Result "Boot Log" "Kernel-Boot errors (last 7 days)" "None" "OK"
    }

    # Kernel-Power 41 = unplanned reboot / abrupt power loss
    $PwrEv = Get-EventsSafe @{ LogName = "System"; ProviderName = "Microsoft-Windows-Kernel-Power"; Id = 41; StartTime = (Get-Date).AddDays(-30) }

    if ($PwrEv.Status -eq "Error")             { Add-Result "Boot Log" "Unplanned shutdowns (last 30 days)" "Not verified - log not readable ($($PwrEv.Error))" "INFO" }
    elseif (@($PwrEv.Events).Count -gt 0)      { Add-Result "Boot Log" "Unplanned shutdowns (last 30 days)" "$(@($PwrEv.Events).Count) unplanned shutdown(s) (Kernel-Power 41)" "WARNING" }
    else                                       { Add-Result "Boot Log" "Unplanned shutdowns (last 30 days)" "None" "OK" }

    # Bugchecks (WER-SystemErrorReporting 1001)
    $BcEv = Get-EventsSafe @{ LogName = "System"; ProviderName = "Microsoft-Windows-WER-SystemErrorReporting"; Id = 1001; StartTime = (Get-Date).AddDays(-30) }

    if ($BcEv.Status -eq "Error")              { Add-Result "Boot Log" "Bugchecks (last 30 days)" "Not verified - log not readable ($($BcEv.Error))" "INFO" }
    elseif (@($BcEv.Events).Count -gt 0)       { Add-Result "Boot Log" "Bugchecks (last 30 days)" "$(@($BcEv.Events).Count) bugcheck(s) recorded (event 1001)" "WARNING" }
    else                                       { Add-Result "Boot Log" "Bugchecks (last 30 days)" "None" "OK" }
}

#endregion

#region SCORE

Show-Step "Computing health score..." 99

$ScoreState  = Get-BootScoreState -RawScore $HealthScore -ErrorCount $script:ErrorCount -BlockingCount $script:BlockingCount
$HealthScore = $ScoreState.Score
$HealthState = $ScoreState.State

foreach ($Cat in @($CategoryScores.Keys)) {
    $CategoryScores[$Cat] = [Math]::Max(0, $CategoryScores[$Cat])
}

$HealthColor = switch ($HealthState) { "EXCELLENT" { "Green" } "GOOD" { "Yellow" } "FAIR" { "DarkYellow" } default { "Red" } }

$ScoreSuffix = ""
if ($Category)            { $ScoreSuffix = " (partial run: selected categories only)" }
elseif ($SkipSlowChecks)  { $ScoreSuffix = " (SFC/DISM skipped)" }

Add-Result "Summary" "Boot health score" "$HealthScore / 100$ScoreSuffix" $HealthState

# Only the categories actually impacted by this run
$RelevantCategories = ($Results | Where-Object { $_.Categorie -ne "Summary" } | Select-Object -ExpandProperty Categorie -Unique) | Where-Object { $CategoryScores.ContainsKey($_) }

foreach ($Cat in $RelevantCategories) {
    Add-Result "Summary" "Score - $Cat" "$($CategoryScores[$Cat]) / 100" "INFO"
}

Add-Result "Summary" "Checks not verified" "$($script:NotVerifiedCount)" "INFO"

# Summary rows are results of the analysis, not checks: counters use CheckResults only (HTML used to count 62, 40 are real)
$CheckResults = @($Results | Where-Object { $_.Categorie -ne "Summary" })

#endregion

#region BASELINE

# Baseline schema v2: history is extended only by complete runs (no -Category / -SkipSlowChecks),
# previous values are kept when a check could not run, the write is atomic and failures are reported.
$ScoreModel = 2
$History    = @()

if ($PrevBaseline -and $PrevBaseline.PSObject.Properties.Name -contains "ScoreHistory") {
    $History = @($PrevBaseline.ScoreHistory)
}

$NowStr = Get-Date -Format "yyyy-MM-dd HH:mm"

if ($IsCompleteRun) {

    $History += [PSCustomObject]@{
        Date          = $NowStr
        Score         = $HealthScore
        Model         = $ScoreModel
        ScriptVersion = $script:ScriptVersion
    }

    if ($History.Count -gt 20) { $History = $History[-20..-1] }
}

function Get-Prev {
    param([string]$Name)
    if ($PrevBaseline -and $PrevBaseline.PSObject.Properties.Name -contains $Name) { return $PrevBaseline.$Name }
    return $null
}

function Select-Keep {
    param($New, $Old)
    if ($null -ne $New -and "$New" -ne "") { return $New }
    return $Old
}

$NewBaseline = [PSCustomObject]@{
    SchemaVersion       = 2
    ScriptVersion       = $script:ScriptVersion
    WinloadHash         = (Select-Keep $WinloadHash (Get-Prev "WinloadHash"))
    # "BootmgfwHash" keeps its v6.x meaning (C:\Windows\Boot\EFI copy) for compatibility
    BootmgfwHash        = (Select-Keep $BootmgfwWindowsHash (Get-Prev "BootmgfwHash"))
    BootmgfwWindowsHash = (Select-Keep $BootmgfwWindowsHash (Get-Prev "BootmgfwWindowsHash"))
    BootmgfwEspHash     = (Select-Keep $BootmgfwHash (Get-Prev "BootmgfwEspHash"))
    DBXSize             = $(if ($DBXSize -gt 0) { $DBXSize } else { Get-Prev "DBXSize" })
    DBXEntries          = $(if ($null -ne $DBXEntries) { $DBXEntries } else { Get-Prev "DBXEntries" })
    DBXHash             = (Select-Keep $DBXHash (Get-Prev "DBXHash"))
    LastScore           = $(if ($IsCompleteRun) { $HealthScore } else { Get-Prev "LastScore" })
    LastRun             = $(if ($IsCompleteRun) { $NowStr } else { Get-Prev "LastRun" })
    ScoreHistory        = $History
}

$BaselineErr = Write-BaselineSafe $BaselinePath $NewBaseline
if ($BaselineErr) { $ExportErrors += "Baseline not saved: $BaselineErr" }

# Trend: only against a previous run of the same score model (v7.0 changed the model)
$TrendAllowed = $false
$TrendNote    = ""
if ($IsCompleteRun -and @($History).Count -ge 2) {
    $PrevEntry = $History[-2]
    $PrevModel = if ($PrevEntry.PSObject.Properties.Name -contains "Model") { [int]$PrevEntry.Model } else { 1 }
    if ($PrevModel -eq $ScoreModel) { $TrendAllowed = $true }
    else { $TrendNote = "Score model changed in v7.0: the previous scores are not comparable, trend restarts at the next run." }
}
elseif (-not $IsCompleteRun) {
    $TrendNote = "Partial run (-Category / -SkipSlowChecks): score history not updated."
}

#endregion

#region DISPLAY

Show-Step "Finalizing..." 100

if (-not $Silent) {

    $NbOkTotal   = @($CheckResults | Where-Object { $_.Statut -eq "OK" }).Count
    $NbWarnTotal = @($CheckResults | Where-Object { $_.Statut -eq "WARNING" }).Count
    $NbErrTotal  = @($CheckResults | Where-Object { $_.Statut -eq "ERROR" }).Count
    $NbInfoTotal = @($CheckResults | Where-Object { $_.Statut -eq "INFO" }).Count

    $SummaryTitle = "SUMMARY"
    $SInner = $SummaryTitle.Length + 2

    Write-Host ""
    Write-Host ("┌" + ("─" * $SInner) + "┐") -ForegroundColor Cyan
    Write-Host ("│ $SummaryTitle │") -ForegroundColor Cyan
    Write-Host ("└" + ("─" * $SInner) + "┘") -ForegroundColor Cyan
    Write-Host ""

    $Time = Get-Date -Format "HH:mm:ss"

    Write-Host "$Time  " -NoNewline -ForegroundColor DarkGray
    Write-Host "·  " -NoNewline -ForegroundColor Gray
    Write-Host "Total checks: $($CheckResults.Count) | OK: $NbOkTotal | WARN: $NbWarnTotal | FAIL: $NbErrTotal | INFO: $NbInfoTotal | not verified: $($script:NotVerifiedCount)"

    Write-Host "$Time  " -NoNewline -ForegroundColor DarkGray
    Write-Host "✓  " -NoNewline -ForegroundColor Green
    Write-Host "Estimated boot health score (penalty-based; blocking findings cap it): " -NoNewline
    Write-Host "$HealthScore / 100 ($HealthState)" -ForegroundColor $HealthColor

    if ($TrendAllowed) {

        $PrevScore  = [int]$History[-2].Score
        $PrevDate   = $History[-2].Date
        $ScoreDelta = [int]$History[-1].Score - $PrevScore
        $DeltaStr   = if ($ScoreDelta -gt 0) { "+$ScoreDelta" } else { "$ScoreDelta" }
        $DeltaColor = if ($ScoreDelta -gt 0) { "Green" } elseif ($ScoreDelta -lt 0) { "Red" } else { "Gray" }

        Write-Host "$Time  " -NoNewline -ForegroundColor DarkGray
        Write-Host "✓  " -NoNewline -ForegroundColor Green
        Write-Host "Score evolution since the last run ($PrevDate): " -NoNewline
        Write-Host "$PrevScore -> $HealthScore ($DeltaStr)" -ForegroundColor $DeltaColor
    }
    elseif ($TrendNote) {

        Write-Host "$Time  " -NoNewline -ForegroundColor DarkGray
        Write-Host "·  " -NoNewline -ForegroundColor Gray
        Write-Host $TrendNote -ForegroundColor DarkGray
    }

    Write-Host "$Time  " -NoNewline -ForegroundColor DarkGray
    Write-Host "·  " -NoNewline -ForegroundColor Gray
    Write-Host "Generating CSV / JSON / HTML reports..."
    Write-Host ""
}

#endregion

#region CSV EXPORT

try {
    if ($PSVersionTable.PSVersion.Major -ge 6) {
        # PowerShell 7: -NoTypeInformation is obsolete (it prints a warning) because type information is
        # already omitted by default; utf8BOM keeps the Windows PowerShell 5.1 output (Excel-friendly).
        $Results | Export-Csv -Path $CsvPath -Encoding utf8BOM -ErrorAction Stop
    }
    else {
        $Results | Export-Csv -Path $CsvPath -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
    }
}
catch { $ExportErrors += "CSV export failed: $($_.Exception.Message)" }

#endregion

#region JSON EXPORT

try {
    $Results | ConvertTo-Json -Depth 3 | Out-File $JsonPath -Encoding UTF8 -ErrorAction Stop
}
catch { $ExportErrors += "JSON export failed: $($_.Exception.Message)" }

#endregion

#region HTML EXPORT

try {

Add-Type -AssemblyName System.Web -ErrorAction SilentlyContinue

function Enc { param($T) return [System.Web.HttpUtility]::HtmlEncode([string]$T) }

$HtmlDate     = Get-Date -Format "dd MMM yyyy HH:mm"
$ComputerName = $env:COMPUTERNAME
$WinVersionSafe = if ($WinVersion) { $WinVersion } else { "Unknown" }
$FirmwareTypeSafe = if ($FirmwareType) { $FirmwareType } else { "Unknown" }

# --- Overall score color (same 4-tier scale as the console/JSON state) ---
$ScoreColor = if ($HealthScore -ge 90) { "#a8ce81" } elseif ($HealthScore -ge 75) { "#ffb347" } elseif ($HealthScore -ge 50) { "#fb923c" } else { "#ef7066" }

# --- Trend vs previous run (from the baseline history merged in the BASELINE region) ---
$TrendLine = ""
if ($TrendAllowed) {
    $ScoreDelta = [int]$History[-1].Score - [int]$History[-2].Score
    if ($ScoreDelta -lt 0) {
        $TrendLine = "<span class='trend-down'>&#9660; $ScoreDelta pts vs previous run</span>"
    } elseif ($ScoreDelta -gt 0) {
        $TrendLine = "<span class='trend-up'>&#9650; +$ScoreDelta pts vs previous run</span>"
    } else {
        $TrendLine = "<span class='trend-flat'>&#9644; stable vs previous run</span>"
    }
}

# --- Quick links to critical (ERROR) findings, Check-Security style ---
$CriticalFindings = @($Results | Where-Object { $_.Statut -eq "ERROR" })
$FailLinksHtml = ""
if ($CriticalFindings.Count -gt 0) {
    $i = 0
    foreach ($F in $CriticalFindings) {
        $i++
        $FailLinksHtml += "<a href=`"#boot-fail-$i`" class=`"fail-link`">$(Enc $F.Categorie) — $(Enc $F.Element)</a>"
    }
    $FailLinksBlock = @"
  <p class="section-title">Direct access to critical checks ($($CriticalFindings.Count))</p>
  <div class="fail-links" style="margin-bottom:32px">
    $FailLinksHtml
  </div>
"@
} else {
    $FailLinksBlock = ""
}

# --- Check summary (stat cards) ---
$NbOkTotal    = @($CheckResults | Where-Object { $_.Statut -eq "OK" }).Count
$NbWarnTotal  = @($CheckResults | Where-Object { $_.Statut -eq "WARNING" }).Count
$NbErrTotal   = @($CheckResults | Where-Object { $_.Statut -eq "ERROR" }).Count
$NbInfoTotal  = @($CheckResults | Where-Object { $_.Statut -eq "INFO" }).Count

# --- Score by category (inline table, replaces the v5.6 tile grid) ---
$CategoryOrder = @(
    "System", "Firmware", "Disk", "BCD", "Secure Boot", "TPM", "EFI", "Legacy BIOS",
    "Secure Boot Keys", "Security", "Boot Drivers", "Fast Boot", "BitLocker", "WinRE",
    "Recovery", "SMART", "System Integrity", "Boot Order", "Dual Boot", "Hackintosh",
    "Win11 Compatibility", "Boot Log"
)
$DisplayCategories = @($CategoryOrder | Where-Object {
    $Cat = $_
    $CategoryScores.ContainsKey($Cat) -and (@($Results | Where-Object { $_.Categorie -eq $Cat }).Count -gt 0)
})

$CategoryRows = ""
foreach ($Cat in $DisplayCategories) {

    $CatResults = @($Results | Where-Object { $_.Categorie -eq $Cat })
    $CatScore   = $CategoryScores[$Cat]
    $BarColor   = if ($CatScore -ge 90) { "#27ae60" } elseif ($CatScore -ge 75) { "#ffb347" } elseif ($CatScore -ge 50) { "#fb923c" } else { "#e74c3c" }

    $CategoryRows += @"
      <tr>
        <td class="cat-cell" style="white-space:nowrap">$(Enc $Cat)</td>
        <td>
          <div style="display:flex;align-items:center;gap:8px">
            <div style="flex:1;background:var(--surface2);border-radius:4px;height:10px;overflow:hidden">
              <div style="width:$CatScore%;height:100%;background:$BarColor;border-radius:4px"></div>
            </div>
            <span style="color:$BarColor;font-weight:700;width:40px;text-align:right">$CatScore%</span>
          </div>
        </td>
        <td style="color:var(--muted);text-align:center">$($CatResults.Count)</td>
      </tr>
"@
}

# --- Detailed results table: category grouped via rowspan, like Check-Security ---
$AllRows = ""
$FailCounter = 0
$i = 0
$Total = $Results.Count
while ($i -lt $Total) {

    $Cat = $Results[$i].Categorie
    $j = $i
    while ($j -lt $Total -and $Results[$j].Categorie -eq $Cat) { $j++ }
    $GroupSize = $j - $i

    for ($k = $i; $k -lt $j; $k++) {

        $Row = $Results[$k]

        $StatusClass = switch ($Row.Statut) {
            "ERROR"   { "fail" }
            "WARNING" { "warn" }
            "OK"      { "ok" }
            default   { "info" }
        }
        $RowClass = switch ($Row.Statut) {
            "ERROR"   { "row-fail" }
            "WARNING" { "row-warn" }
            "OK"      { "row-ok" }
            default   { "" }
        }
        $StatusIcon = switch ($Row.Statut) {
            "ERROR"   { "&#10008;" }
            "WARNING" { "&#9888;" }
            "OK"      { "&#10004;" }
            default   { "&#8505;" }
        }

        $RowId = ""
        if ($Row.Statut -eq "ERROR") {
            $FailCounter++
            $RowId = "boot-fail-$FailCounter"
        }

        $SearchText = "$($Row.Categorie) $($Row.Element) $($Row.Valeur) $($Row.Statut)".ToLower()

        $AllRows += "<tr class=`"$RowClass`" id=`"$RowId`" data-status=`"$($Row.Statut)`" data-search=`"$(Enc $SearchText)`">`n"
        if ($k -eq $i) {
            $AllRows += "  <td class='cat-cell' rowspan='$GroupSize'>$(Enc $Cat)</td>`n"
        }
        $AllRows += "  <td>$(Enc $Row.Element)</td>`n"
        $AllRows += "  <td>$(Enc $Row.Valeur)</td>`n"
        $AllRows += "  <td><span class=`"badge $StatusClass`">$StatusIcon $(Enc $Row.Statut)</span></td>`n"
        $AllRows += "</tr>`n"
    }

    $i = $j
}
if ($Results.Count -eq 0) {
    $AllRows = "<tr><td colspan='4' style='text-align:center;color:var(--muted);padding:20px'>No results.</td></tr>"
}

# --- Windows logo (same artwork/palette as Check-Security's banner) ---
$WinLogoSvg = @'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="9.39 8.477 484.197 428.149" style="width:76px;height:76px;margin-left:24px;align-self:flex-end;filter:drop-shadow(0 0 12px rgba(0,212,255,.4));flex-shrink:0"><path d="m347.015 235.334 42.877-112.525 67.515 25.727-42.877 112.524z" fill="#a8ce81"/><path d="m303.267 350.143 42.92-112.634 67.514 25.726-42.919 112.634z" fill="#fddb1d"/><path d="m263.921 207.033 42.879-112.525 67.406 25.685-42.877 112.525z" fill="#ef7066"/><path d="m220.505 320.972 42.588-111.764 67.406 25.685-42.588 111.764z" fill="#6eaed7"/><path d="m415.69 247.559c-12.962-10.418-30.606-21.623-53.002-30.158-1.455-.43-2.827-1.077-4.131-1.574l33.307-87.41c1.755.295 3.277.875 4.893 1.864 22.194 8.083 39.661 19.097 52.64 29.147zm-44.284 116.221a216.14 216.14 0 0 0 -53.045-30.048c-1.496-.321-2.91-.86-4.131-1.574l34.136-89.586c1.673.513 3.236.984 4.893 1.865 22.153 8.192 39.62 19.206 52.392 29.8zm122.181-212.166s-25.485-37.351-81.827-59.07c-56.66-21.216-98.7-15.447-98.482-15.364l-15.038 39.466c-.135-.3 27.632-5.533 68.583 3.971l-33.597 88.172c-41.045-9.913-68.776-3.795-68.693-4.013l-10.29 27.33s27.736-7.111 69.123 2.558l-34.717 91.108c-33.74-8.499-58.772-7.828-67.506-6.798l-14.5 38.052c10.873-1.087 47.89-2.17 95.075 15.809 56.467 21.392 82.284 57.873 82.408 57.547zm-241.467-32.87 14.747-38.705 41.45-2.259-14.748 38.705zm-91.514 240.162 14.748-38.704 41.45-2.259-14.5 38.052zm16.364-42.944 13.38-35.117 41.492-2.367-13.423 35.225zm60.11-157.752 13.382-35.118 41.45-2.259-13.381 35.117zm-30.034 78.821 13.381-35.116 41.45-2.26-13.381 35.117zm-15.038 39.466 13.38-35.117 41.45-2.26-13.38 35.117zm30.035-78.823 13.422-35.225 41.45-2.259-13.423 35.225zm-10.213-90.174 11.476-30.115 40.145-2.756-11.766 30.876zm-110.927-84.974 4.93-12.937 16.36-1.112-4.93 12.937zm76.852 67.881 8.99-23.592 35.117-2.306-9.03 23.7zm-28.691-20.768 6.835-17.94 28.455-1.483-6.836 17.94zm-24.068-24.734 5.469-14.351 23.495-.884-5.179 13.59zm40.932 183.057 11.476-30.115 39.855-1.995-11.475 30.115zm-110.927-84.974 4.93-12.938 16.36-1.111-5.178 13.59zm76.852 67.881 9.031-23.7 35.077-2.198-9.032 23.7zm-28.691-20.769 6.835-17.938 28.455-1.484-6.835 17.939zm-24.067-24.734 5.22-13.698 23.743-1.536-5.179 13.59zm41.222 182.297 11.475-30.115 40.145-2.757-11.475 30.116zm-110.927-84.974 5.178-13.59 16.112-.46-4.93 12.938zm77.1 67.229 8.74-22.94 35.119-2.307-8.783 23.05zm-28.691-20.769 6.587-17.287 28.454-1.483-6.587 17.286zm-24.026-24.843 5.178-13.59 23.495-.883-5.178 13.59z" fill="#000101"/><path d="m114.017 84.174 4.889-12.83 17.411-1.582-4.888 12.829zm88.133 61.472 9.529-25.006 32.364-1.612-9.28 24.353zm-34.836-17.383 7.913-20.766 29.355-1.887-7.913 20.766zm-29.271-19.247 6.049-15.873 22.733-1.173-6.007 15.764zm-50.589-48.909 4.102-10.763 12.995-.776-4.101 10.764zm11.525 63.532 4.93-12.938 17.411-1.583-4.93 12.938zm88.133 61.472 9.57-25.114 32.612-2.265-9.528 25.006zm-34.588-18.035 7.664-20.113 29.397-1.996-7.954 20.874zm-29.478-18.703 6.007-15.764 22.734-1.174-5.758 15.112zm-50.63-48.8 4.392-11.525 12.995-.775-4.392 11.524z" fill="#ef7066"/><path d="m68.115 204.635 4.93-12.937 17.122-.822-4.93 12.938zm87.844 62.234 9.57-25.114 32.653-2.374-9.57 25.114zm-34.547-18.144 7.913-20.766 29.107-1.235-7.664 20.113zm-29.229-19.355 5.717-15.004 22.733-1.173-5.717 15.003zm-50.92-48.04 4.391-11.524 12.995-.776-4.35 11.416zm11.814 62.77 4.93-12.937 17.122-.822-4.93 12.938zm88.133 61.473 9.28-24.353 32.654-2.374-9.57 25.115zm-34.836-17.383 7.913-20.765 29.397-1.996-7.955 20.874zm-29.229-19.355 5.717-15.004 23.023-1.934-6.007 15.764zm-50.631-48.801 4.102-10.763 12.995-.775-4.101 10.763z" fill="#6eaed7"/></svg>
'@

$Html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Check-Boot v$($script:ScriptVersion) — $(Enc $ComputerName)</title>
<style>
  :root {
    --bg: #080b12; --surface: #111827; --surface2: #1a2235;
    --border: #1e2d45; --text: #e2e8f0; --muted: #94a3b8;
    --ok: #a8ce81; --warn: #ffb347; --fail: #ef7066; --info: #7c6af7;
    --accent: #00d4ff; --accent2: #0099cc; --accent3: #005f80;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html { background: var(--bg); }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, sans-serif; font-size: 14px; line-height: 1.5; position: relative; }
  body::before {
    content:''; position: fixed; inset: 0;
    background:
      radial-gradient(ellipse at 15% 0%, rgba(0,212,255,.07) 0%, transparent 55%),
      radial-gradient(ellipse at 85% 10%, rgba(124,106,247,.06) 0%, transparent 50%),
      radial-gradient(ellipse at 50% 100%, rgba(0,153,204,.05) 0%, transparent 55%);
    pointer-events: none; z-index: 0;
  }
  header, .container, footer { position: relative; z-index: 1; }

  header { background: linear-gradient(160deg,#060c1a 0%,#0a1628 50%,#060a14 100%); border-bottom: 2px solid var(--accent3); padding: 32px 40px 24px; position: relative; overflow: hidden; }
  header::before { content:''; position:absolute; top:0; left:0; right:0; bottom:0; background: radial-gradient(ellipse at 20% 50%,rgba(0,212,255,.06) 0%,transparent 60%), radial-gradient(ellipse at 80% 20%,rgba(124,106,247,.05) 0%,transparent 50%); pointer-events:none; }
  .titlerow { display:flex; align-items:flex-end; gap:0; position:relative; z-index:1; }
  .title-text h1 { font-family:'Cascadia Code','Consolas','Courier New',monospace; font-size:26px; font-weight:700; color:var(--accent); text-shadow:0 0 20px rgba(0,212,255,.4); letter-spacing:1px; margin:0 0 10px 0; }
  .logo-sub { font-family:'Cascadia Code','Consolas',monospace; font-size:12px; color:var(--muted); letter-spacing:2px; margin-bottom:14px; }
  .logo-sub b { color:var(--accent); }
  .meta-bar { display:flex; flex-wrap:wrap; gap:8px 24px; font-size:11.5px; color:#475569; border-top:1px solid var(--border); padding-top:12px; margin-top:4px; position:relative; z-index:1; }
  .meta-bar span { display:flex; align-items:center; gap:6px; }
  .meta-bar b { color:var(--muted); }
  .meta-dot { width:5px; height:5px; border-radius:50%; background:var(--accent); display:inline-block; box-shadow:0 0 6px var(--accent); }

  .container { max-width: 1400px; margin: 0 auto; padding: 32px 40px; }

  .summary-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 32px; }
  .stat-card { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 20px; text-align: center; }
  .stat-card .num { font-size: 36px; font-weight: 800; line-height: 1; margin-bottom: 6px; }
  .stat-card .lbl { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
  .stat-card.ok   .num { color: var(--ok);   }
  .stat-card.warn .num { color: var(--warn);  }
  .stat-card.fail .num { color: var(--fail);  }
  .stat-card.info .num { color: var(--info);  }
  .stat-card.score .num { color: #a8ce81; }

  .section-title { font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 1px; color: var(--muted); margin-bottom: 12px; }

  table { width: 100%; border-collapse: collapse; background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; margin-bottom: 32px; }
  thead th { background: var(--surface2); padding: 12px 16px; text-align: left; font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); border-bottom: 1px solid var(--border); }
  tbody td { padding: 10px 16px; border-bottom: 1px solid var(--border); vertical-align: top; }
  tbody tr:last-child td { border-bottom: none; }
  .cat-cell { color: var(--accent); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: 0.5px; background: var(--surface2); border-right: 1px solid var(--border); vertical-align: top; white-space: nowrap; }
  .row-fail { background: rgba(239,112,102,0.05); }
  .row-warn { background: rgba(255,179,71,0.05); }
  .row-ok   { background: rgba(168,206,129,0.03);  }
  .detail   { color: var(--muted); }

  .badge { display: inline-block; padding: 3px 10px; border-radius: 20px; font-size: 11px; font-weight: 600; white-space: nowrap; }
  .badge.ok   { background: rgba(168,206,129,0.15);  color: var(--ok);   border: 1px solid rgba(168,206,129,0.3);  }
  .badge.warn { background: rgba(255,179,71,0.15); color: var(--warn); border: 1px solid rgba(255,179,71,0.3); }
  .badge.fail { background: rgba(239,112,102,0.15);  color: var(--fail); border: 1px solid rgba(239,112,102,0.3);  }
  .badge.info { background: rgba(124,106,247,0.15); color: var(--info); border: 1px solid rgba(124,106,247,0.3); }

  .score-bar-wrap { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 24px; margin-bottom: 32px; }
  .score-bar-track { background: var(--surface2); border-radius: 8px; height: 18px; overflow: hidden; margin-top: 10px; }
  .score-bar-fill { height: 100%; border-radius: 8px; transition: width 1s; }
  .score-label { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; flex-wrap: wrap; gap: 8px; }
  .score-label span:first-child { font-weight: 700; font-size: 16px; }
  .score-value { font-size: 22px; font-weight: 800; }

  .fail-links { display: flex; flex-wrap: wrap; gap: 8px; }
  .fail-link { font-size: 12px; padding: 6px 12px; border-radius: 20px; background: rgba(239,112,102,0.12); color: var(--fail); border: 1px solid rgba(239,112,102,0.3); text-decoration: none; white-space: nowrap; }
  .fail-link:hover { background: rgba(239,112,102,0.22); }

  .search-box { width: 100%; max-width: 420px; margin-bottom: 16px; padding: 10px 14px; border-radius: 8px; border: 1px solid var(--border); background: var(--surface); color: var(--text); font-size: 13px; }
  .search-box:focus { outline: none; border-color: var(--accent); }
  .filter-bar { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; flex-wrap: wrap; }
  .filter-chip { font-size: 11px; padding: 5px 12px; border-radius: 20px; border: 1px solid var(--border); background: var(--surface2); color: var(--muted); cursor: pointer; user-select: none; }
  .filter-chip.active { background: var(--accent); color: white; border-color: var(--accent); }
  .no-results { color: var(--muted); font-size: 13px; padding: 16px; text-align: center; display: none; }

  footer { text-align: center; padding: 24px; color: var(--muted); font-size: 12px; border-top: 1px solid var(--border); margin-top: 16px; }
</style>
</head>
<body>
<header>
  <div class="titlerow">
    <div class="title-text">
      <h1>Check-Boot v$($script:ScriptVersion)</h1>
      <div class="logo-sub">by <b>Nephren</b></div>
    </div>
    $WinLogoSvg
  </div>
  <div class="meta-bar">
    <span><span class="meta-dot"></span>Machine: <b>$(Enc $ComputerName)</b></span>
    <span>Date: <b>$HtmlDate</b></span>
    <span>OS: <b>$(Enc $WinVersionSafe)</b></span>
    <span>Firmware: <b>$(Enc $FirmwareTypeSafe)</b></span>
  </div>
</header>
<div class="container">

  <!-- Score -->
  <div class="score-bar-wrap">
    <div class="score-label">
      <span>Boot health score</span>
      <span class="score-value" style="color:$ScoreColor">$HealthScore / 100 — $HealthState</span>
      $TrendLine
    </div>
    <div class="score-bar-track"><div class="score-bar-fill" style="width:$HealthScore%;background:linear-gradient(90deg,$ScoreColor,${ScoreColor}99)"></div></div>
  </div>

$FailLinksBlock

  <!-- Summary -->
  <p class="section-title">Check summary</p>
  <div class="summary-grid">
    <div class="stat-card score"><div class="num">$($CheckResults.Count)</div><div class="lbl">Total checks</div></div>
    <div class="stat-card ok">  <div class="num">$NbOkTotal</div>  <div class="lbl">OK</div></div>
    <div class="stat-card warn"><div class="num">$NbWarnTotal</div><div class="lbl">Warning</div></div>
    <div class="stat-card fail"><div class="num">$NbErrTotal</div><div class="lbl">Critical</div></div>
    <div class="stat-card info"><div class="num">$NbInfoTotal</div><div class="lbl">Info</div></div>
  </div>

  <!-- Score by category (inline, replaces the tile grid) -->
  <p class="section-title">Score by category</p>
  <table style="margin:0 0 32px 0">
    <thead>
      <tr>
        <th>Category</th>
        <th>Partial score</th>
        <th style="text-align:center">Checks</th>
      </tr>
    </thead>
    <tbody>
$CategoryRows
    </tbody>
  </table>

  <!-- Full table -->
  <p class="section-title">Detailed results</p>
  <input type="text" id="searchBox" class="search-box" placeholder="🔎 Search (category, check, value, status)...">
  <div class="filter-bar">
    <span class="filter-chip active" data-filter="ALL">All</span>
    <span class="filter-chip" data-filter="ERROR">Critical</span>
    <span class="filter-chip" data-filter="WARNING">Warning</span>
    <span class="filter-chip" data-filter="OK">OK</span>
    <span class="filter-chip" data-filter="INFO">Info</span>
  </div>
  <table id="resultsTable">
    <thead>
      <tr>
        <th style="width:150px">Category</th>
        <th style="width:280px">Item</th>
        <th>Value</th>
        <th style="width:120px">Status</th>
      </tr>
    </thead>
    <tbody>
$AllRows
    </tbody>
  </table>
  <p class="no-results" id="noResults">No result matches this filter.</p>

</div>
<footer>Report automatically generated by Check-Boot.ps1 v$($script:ScriptVersion) — $(Enc $ComputerName) — $HtmlDate</footer>
<script>
  (function () {
    var searchBox = document.getElementById('searchBox');
    var chips = document.querySelectorAll('.filter-chip');
    var rows = document.querySelectorAll('#resultsTable tbody tr');
    var noResults = document.getElementById('noResults');
    var activeStatus = 'ALL';

    function applyFilters() {
      var term = (searchBox.value || '').toLowerCase().trim();
      var visibleCount = 0;
      rows.forEach(function (row) {
        var matchesStatus = (activeStatus === 'ALL') || (row.getAttribute('data-status') === activeStatus);
        var matchesSearch = !term || (row.getAttribute('data-search') || '').indexOf(term) !== -1;
        var show = matchesStatus && matchesSearch;
        row.style.display = show ? '' : 'none';
        if (show) visibleCount++;
      });
      noResults.style.display = (visibleCount === 0) ? 'block' : 'none';
    }

    searchBox.addEventListener('input', applyFilters);
    chips.forEach(function (chip) {
      chip.addEventListener('click', function () {
        chips.forEach(function (c) { c.classList.remove('active'); });
        chip.classList.add('active');
        activeStatus = chip.getAttribute('data-filter');
        applyFilters();
      });
    });
  })();
</script>
</body>
</html>
"@

    $Html | Out-File $HtmlPath -Encoding UTF8

}
catch { $ExportErrors += "HTML export failed: $($_.Exception.Message)" }

#endregion

#region TOAST

# Desktop toast: skipped with -Silent (no UI in unattended runs); WinRT types are not available in PowerShell 7.
if (-not $Silent) {
try {

    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null

    $ToastXmlString = @"
<toast>
  <visual>
    <binding template="ToastGeneric">
      <text>Check-Boot - Analysis complete</text>
      <text>Score: $HealthScore / 100 ($HealthState)</text>
    </binding>
  </visual>
</toast>
"@

    $ToastXml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $ToastXml.LoadXml($ToastXmlString)
    $Toast = New-Object Windows.UI.Notifications.ToastNotification($ToastXml)
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("Check-Boot").Show($Toast)
}
catch {

    # Non-blocking if the toast API is not available (PowerShell 7, no WinRT, service session...)
}
}

#endregion

#region END

# Report files are only announced if they exist; any export/baseline failure is listed.
$CsvOk  = Test-Path -LiteralPath $CsvPath
$JsonOk = Test-Path -LiteralPath $JsonPath
$HtmlOk = Test-Path -LiteralPath $HtmlPath

if (-not $Silent) {

    $NbOkTotal   = @($CheckResults | Where-Object { $_.Statut -eq "OK" }).Count
    $NbWarnTotal = @($CheckResults | Where-Object { $_.Statut -eq "WARNING" }).Count
    $NbErrTotal  = @($CheckResults | Where-Object { $_.Statut -eq "ERROR" }).Count

    $DoneTitle = "✓ AUDIT COMPLETE"
    $DInner    = $DoneTitle.Length + 2

    Write-Host ""
    Write-Host ("┌" + ("─" * $DInner) + "┐") -ForegroundColor $HealthColor
    Write-Host ("│ $DoneTitle │") -ForegroundColor $HealthColor
    Write-Host ("└" + ("─" * $DInner) + "┘") -ForegroundColor $HealthColor
    Write-Host ""

    $BarWidth = 30
    $Filled   = [Math]::Round($BarWidth * $HealthScore / 100)
    $Bar      = ("█" * $Filled) + ("░" * ($BarWidth - $Filled))

    Write-Host "  Boot health score   " -NoNewline
    Write-Host $Bar -NoNewline -ForegroundColor $HealthColor
    Write-Host "   $HealthScore/100 ($HealthState)" -ForegroundColor $HealthColor

    Write-Host "  Checks              " -NoNewline
    Write-Host "$($CheckResults.Count) total · " -NoNewline
    Write-Host "✓ $NbOkTotal OK" -NoNewline -ForegroundColor Green
    Write-Host " · " -NoNewline
    Write-Host "! $NbWarnTotal WARN" -NoNewline -ForegroundColor Yellow
    Write-Host " · " -NoNewline
    Write-Host "X $NbErrTotal FAIL" -NoNewline -ForegroundColor Red
    Write-Host " · " -NoNewline
    Write-Host "$($script:NotVerifiedCount) not verified" -ForegroundColor DarkGray

    if ($TrendAllowed) {

        $ScoreDelta = [int]$History[-1].Score - [int]$History[-2].Score
        $DeltaStr   = if ($ScoreDelta -gt 0) { "+$ScoreDelta point(s)" } elseif ($ScoreDelta -lt 0) { "$ScoreDelta point(s)" } else { "no change" }
        $DeltaColor = if ($ScoreDelta -gt 0) { "Green" } elseif ($ScoreDelta -lt 0) { "Red" } else { "Gray" }

        Write-Host "  Evolution           " -NoNewline
        Write-Host "$DeltaStr" -NoNewline -ForegroundColor $DeltaColor
        Write-Host " vs previous run"
    }
    elseif ($TrendNote) {
        Write-Host "  Evolution           " -NoNewline
        Write-Host $TrendNote -ForegroundColor DarkGray
    }

    Write-Host ""
    if ($CsvOk)  { Write-Host "  >> CSV export    " -NoNewline -ForegroundColor DarkGray; Write-Host $CsvPath }
    if ($JsonOk) { Write-Host "  >> JSON export   " -NoNewline -ForegroundColor DarkGray; Write-Host $JsonPath }
    if ($HtmlOk) { Write-Host "  >> HTML report   " -NoNewline -ForegroundColor DarkGray; Write-Host $HtmlPath }
    foreach ($E in $ExportErrors) { Write-Host "  !! $E" -ForegroundColor Yellow }
    if (-not ($CsvOk -and $JsonOk -and $HtmlOk)) { Write-Host "  !! At least one report file was not created." -ForegroundColor Yellow }
    Write-Host ""
}
elseif ($ExportErrors.Count -gt 0) {

    # Silent runs: failures still go to the error stream so a scheduled task can see them
    foreach ($E in $ExportErrors) { Write-Warning $E }
}

if ($HtmlOk -and (Test-IsInteractive)) {
    $OuvrirRep = Read-Host "  Open the HTML report in the browser? [Y/n]"
    if ($OuvrirRep -eq '' -or $OuvrirRep -match '^[Yy]') { Start-Process $HtmlPath }
}

if (Test-IsInteractive) {
    Write-Host ""
    Write-Host "  Press ENTER to close this window..." -ForegroundColor DarkGray
    Read-Host
}

#endregion

# SIG # Begin signature block
# MIIFwgYJKoZIhvcNAQcCoIIFszCCBa8CAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDs/2tivb3F1qhl
# IHDud/t0MsyhtQN82WnN8ZR0SuvymKCCAygwggMkMIICDKADAgECAhB6X4r8AlBU
# p0MV3JpMuQ6sMA0GCSqGSIb3DQEBCwUAMCoxKDAmBgNVBAMMH05lcGhyZW4gUG93
# ZXJTaGVsbCBDb2RlIFNpZ25pbmcwHhcNMjYwNzA0MDIzMzIwWhcNMzEwNzA0MDI0
# MzIwWjAqMSgwJgYDVQQDDB9OZXBocmVuIFBvd2VyU2hlbGwgQ29kZSBTaWduaW5n
# MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA1JnV5AocUnAMNIG3nYF9
# 5mOQz5NzMYJqc9D6mq3pjRlmuYIgvYEuJL5dvt8eoAiUKd+XHTaY5wl+zt7LUon+
# TmEldVwfrYvROpI+5TDyBRc5BzY4uACsA4JUM4ienjX04BBKT3uH6JwHzBluWqcG
# Xrg16NqzDiae7WNzVrev+BME00mgSvBo3hKp3sHIvFQaAmjGXLyJd+llfnBpmoD9
# JnOxMKO7VFIlhAz5cEUnFu/xDLHgARdBUfXA5odScWKiDvygNZsH1vHo07Oo7pDK
# awR3bT6lcXWRXSUmawgE1mZra+b9qpeNol+5J+86zN83RccBKZBUtQQoyy+cv20x
# VQIDAQABo0YwRDAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwMw
# HQYDVR0OBBYEFNxVaDYoNv8UXQWnbtEy/DTaQHjYMA0GCSqGSIb3DQEBCwUAA4IB
# AQCE4NqZbeximmbNEORyLxvIYiMQwP59B9R95blQQ/zugPSt4wab61yBbgO1E3mH
# mUdN0fCHhN/u0uB7h7ZBYw1w4hnzoiBac4UYzsXH4/D41gBjutbtDllRy6/zs3dl
# /hbbHAmwKXdjNVLG9cPkpWlkvKR1DJLMugU2uj+S6k+U7DfHo76sbAKqiu3biXtd
# mao6PP99EU7JBYZjsJ+BsnYcZ2KcnZ8TKiRuhSXoxAyPman7Z0BVo1H2O+fxd96b
# 4W8VclmpFh7T2CyRAHolwEy5coFYyueisO0PZg+nKwXr66+m1T1CBLQYwh79/SKO
# wGUJyU5RtTryD+hfLwkTQKVCMYIB8DCCAewCAQEwPjAqMSgwJgYDVQQDDB9OZXBo
# cmVuIFBvd2VyU2hlbGwgQ29kZSBTaWduaW5nAhB6X4r8AlBUp0MV3JpMuQ6sMA0G
# CWCGSAFlAwQCAQUAoIGEMBgGCisGAQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZI
# hvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcC
# ARUwLwYJKoZIhvcNAQkEMSIEIHAU7cGn/dHehwLgb8qKLBLN0RGAEi4pIcwCG6Xg
# fBvVMA0GCSqGSIb3DQEBAQUABIIBAKXaCTlUgsERYp2uvVkMXajr8MlIrbVD+uP6
# gyrF8F1hGc1SNrH8sqfCcod1ynFyMEFfqiN54LOrgahdPaXpLSSMZlMtYvPEQsI2
# qHeehw5B3DyDQhQPY50zAgUSgot2X7SglYzKpczUb2ZAsaHVESqWoOrJxJzx4zUW
# aRfbhhNtqmdBBb3e7DZGUstkiuNS5qiCtwiery3IEcXmAlbQ3DE815u5GZb7/e6O
# T1rKeP1wB8btxPkreSKF1eZEJDS8b39tFi0lv+G6gNH8rOWhUZ4OXBK9NvSxr/aQ
# mP7OotJWv9qqCOO7Ya5TZSIRufE84icIOumTXaFnvc6h+jcf1oU=
# SIG # End signature block
