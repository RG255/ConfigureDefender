# ConfigureDefender Module v0.6 - User Guide

<!-- CONTRIBUTOR NOTE: Do NOT use em-dashes in this file. Use a regular hyphen (-) only.
     Em-dashes cause PowerShell parser errors in string literals and may be silently
     corrupted by some editors. -->

## Overview

The ConfigureDefender module provides a PowerShell interface for managing Microsoft Defender
Attack Surface Reduction (ASR) rules, exclusions, Controlled Folder Access (CFA), Network
Protection, and event inspection.

A WinForms GUI front-end (`Scripts\ConfigureDefenderGUI.ps1`) provides a visual interface.
Write operations that require elevation are routed through a NamedPipe elevated server process.

**Key features:**
- Read current ASR rule states (all 19 known rules)
- Read and modify ASR exclusions
- Read and modify Controlled Folder Access protected folders and allowed applications
- Read and modify Network Protection state
- Inspect Defender event log (ASR and CFA violations)
- GUI front-end with elevation via NamedPipe (no UAC prompt on each action)

**Dependencies:** NamedPipe module v0.22 (pinned: `RequiredVersion = '0.22'` in the manifest), PowerShell 5.1+, Windows only.
NamedPipe 0.17 and later check every line sent between the GUI and the elevated server (length, an authentication code and a request
id), so a damaged, forged or replayed message is refused with an error beginning `Pipe frame rejected`. That should never appear in
normal use; if it does, see the NamedPipe user guide. NamedPipe 0.18 also checks that the elevated process serving the pipe is the one
that was started; if the GUI ever reports that it is refusing to use the pipe, close the GUI and open it again.
NamedPipe 0.19 additionally refuses to start the elevated server (before any UAC prompt) when NamedPipe or ConfigureDefender sits in a
folder that is not admin-only, or when that cannot be verified. Installed under Program Files (see Installation) nothing is refused; running
the module from a source or synced folder and opening the elevated session gives an error naming the folder.

## Architecture

The module splits functions into two categories based on elevation requirements:

```
GUI Process (non-elevated)                  Elevated NamedPipe Server
==========================                  =========================

Get-CDASRRule          ------direct------> Get-MpPreference (no elevation needed)
Get-CDNetworkProtection ------direct------> Get-MpPreference
Get-CDControlledFolderAccess -direct------> Get-MpPreference
Get-CDControlledFolder ------direct------> Get-MpPreference
Get-CDEvent            ------direct------> Get-WinEvent

Get-CDASRExclusion     ----via pipe------> Get-MpPreference  [admin]
Get-CDAllowedApplication ---via pipe------> Get-MpPreference  [admin]

Set-CDASRRule           ----via pipe------> Add/Remove-MpPreference  [admin]
Set-CDASRExclusion      ----via pipe------> Add/Remove-MpPreference  [admin]
Set-CDControlledFolder  ----via pipe------> Add/Remove-MpPreference  [admin]
Set-CDAllowedApplication ----via pipe-----> Add/Remove-MpPreference  [admin]
Set-CDControlledFolderAccess -via pipe----> Set-MpPreference         [admin]
Set-CDNetworkProtection ----via pipe------> Set-MpPreference         [admin]
```

The elevated server is started once on the first admin operation and persists for the
lifetime of the GUI session. The GUI calls `Open-CDPipeSession` to start it and
`Close-CDPipeSession` (in the FormClosed event, so that every FormClosing handler, such as the one that
turns Smart App Control allow logging off, finishes first) to shut it down.

## Quick Start

```powershell
Import-Module ConfigureDefender -RequiredVersion 0.6

# Read ASR rule states (no elevation)
Get-CDASRRule

# Read Network Protection state (no elevation)
Get-CDNetworkProtection

# Open an elevated session for admin operations (triggers UAC once)
Open-CDPipeSession

# Send an admin request through the pipe: a call to one of the module's own functions, name + parameters as data
$SRP = Get-CDSendRequestParam
$SRP.'Type' = 'FunctionCall'
$SRP.'DataObject'.'Parameters' = @{ Name = 'EnableNetworkProtection'; Value = 1 }
$SRP.'DataObject' = 'Set-CDSetting' | Send-Request @SRP
$SRP.'DataObject'.Result
$SRP.'DataObject'.Error

# Close the session when done
Close-CDPipeSession
```

## Pipe Session Management

### Open-CDPipeSession

Opens the elevated NamedPipe server. Idempotent - safe to call repeatedly. If a healthy
session already exists it returns immediately without starting a new one.

```powershell
Open-CDPipeSession                  # default: loads the SAME ConfigureDefender version that is running
Open-CDPipeSession -ModuleVersion '0.3'   # override: load a specific ConfigureDefender version server-side
```

The elevated server imports the ConfigureDefender module, making all `Set-CD*` and
`Get-CD*` functions available server-side.

Session state is stored in module-scope variables:
- `$script:CDPipeInfo` - pipe connection info (used by `Test-PipeSession`)
- `$script:CDSendRequestParams` - splatting hashtable for `Send-Request`

### Close-CDPipeSession

Sends ExitPipe and disposes the pipe connection. Call this from the GUI's FormClosing event.

```powershell
Close-CDPipeSession
```

### Sending Admin Commands from the GUI

```powershell
# Ensure session is open
Open-CDPipeSession

$SRP = Get-CDSendRequestParam

# Call a function listed in RequestPolicy.psd1 on the elevated server (see "Request policy" below)
$SRP.'Type' = 'FunctionCall'
$SRP.'DataObject'.'Parameters' = @{ GUID = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Action = 'Blocked' }
$SRP.'DataObject' = 'Set-CDASRRule' | Send-Request @SRP

# Check result
if ($SRP.'DataObject'.Error)
{
    Write-Warning "Command failed: $($SRP.'DataObject'.Error)"
}
else
{
    $SRP.'DataObject'.Result
}
```

### Request policy (NamedPipe 0.20 and later)

Every elevated action is a call to one of this module's own functions, sent as a **function-call request**: the request
carries the function name and the parameters as data, never script text, so nothing a user types or a file name contains
can be run as PowerShell on the elevated side. Each of those functions checks its own parameters (text length and control
characters, GUID format, the allowed values of an action or level, whole-number ranges) and refuses bad input before it
touches Defender.

`RequestPolicy.psd1`, in the module folder, tells the elevated server which functions it may call. It is read once, when the
elevated server starts, from the installed (administrator-only) module folder, so a standard user cannot change it for a
running session. It lists the Get-/Set-CD* functions the GUI uses, no script-text commands, and sets
`RequireFunctionCalls = $true`.

**It ships in `Mode = 'Enforce'`.** A request outside the policy is refused, and one entry is written to the Application log
(source `NamedPipe`, event id 4515) naming the function and the reason, never a parameter value. `Mode = 'Audit'` blocks nothing
but logs what Enforce would have refused (event id 4514).
Other ids you may see: 4516 (the policy file is invalid or not administrator-only:
everything is refused), 4518 (a policy entry was ignored), 4519 (no policy file: the server runs whatever is sent).

To find out what a new action or your own script needs, edit `RequestPolicy.psd1` in the installed folder (as an administrator),
set `Mode` to `'Audit'` and open a new elevated session: use every GUI tab and every command you rely on and look for 4514,
4516, 4518 or 4519 entries for ConfigureDefender sessions. Then list what is missing and set `Mode` back to `'Enforce'`.
Your own scripts that send requests to the pipe must use function calls for the listed functions; script text is refused under Enforce.

If `RequestPolicy.psd1` is missing from the installed module folder, NamedPipe would run the elevated server with no restrictions at all (event 4519). NamedPipe 0.22 can refuse instead, and ConfigureDefender asks for that (`RequestPolicy = @{ RequirePolicyFile = $true }` in the session options): with no file the server refuses every request (event 4516). ConfigureDefender also refuses to open the elevated session in that case, before any UAC prompt, with the message that the policy file is missing and the module should be reinstalled. Reinstall (deploy) the module to restore the file.

**Message size.** Requests and responses are limited by NamedPipe's `MaxMessageSize` (default about 268 million
characters). An optional machine-wide file `PipeOptions.psd1` in a `ConfigureDefender` folder under the common application data
folder (`C:\ProgramData` on a default install) may lower it:

```powershell
@{ MaxMessageSize = 1048576 }
```

The value is used only when the file and its folder can be written by administrators only; otherwise NamedPipe ignores it
with a warning. 1048576 is a sensible limit: the largest request this module can send (a 32,767-character path) is about
45,000 characters on the wire and a list of 1,000 allowed applications with 260-character paths is about 350,000, measured
with NamedPipe's own serializer.

## Function Reference

### Get-CDASRRule

Returns all 19 known ASR rules with their current states. No elevation required.

```powershell
Get-CDASRRule
```

**Output:** `PSCustomObject[]` with properties:

| Property | Type | Description |
|----------|------|-------------|
| `GUID` | String | ASR rule GUID |
| `Action` | String | Not Set / Disabled / Audit / Blocked / Warn |
| `Description` | String | Human-readable rule name |

**Example:**
```powershell
# Show only enabled/blocked rules
Get-CDASRRule | Where-Object { $_.Action -in 'Blocked', 'Audit' } | Format-Table

# Show all not-yet-configured rules
Get-CDASRRule | Where-Object { $_.Action -eq 'Not Set' }
```

---

### Get-CDNetworkProtection

Returns the current Network Protection state. No elevation required.

```powershell
Get-CDNetworkProtection
```

**Output:** `PSCustomObject` with:

| Property | Type | Description |
|----------|------|-------------|
| `Value` | Int | 0=Disabled, 1=Enabled, 2=Audit |
| `Description` | String | Disabled / Enabled / Audit |

---

### Get-CDControlledFolderAccess

Returns the current Controlled Folder Access state. No elevation required.

```powershell
Get-CDControlledFolderAccess
```

**Output:** `PSCustomObject` with:

| Property | Type | Description |
|----------|------|-------------|
| `Value` | Int | 0=Disabled, 1=Enabled, 2=Audit, 3=BlockDiskModification, 4=AuditDiskModification |
| `Enabled` | Bool | `$true` when Value is 1 or 3 |
| `Description` | String | Human-readable state |

---

### Get-CDControlledFolder

Returns the list of Controlled Folder Access protected folders. No elevation required.

```powershell
Get-CDControlledFolder
Get-CDControlledFolder -Like 'Documents'   # wildcard filter
```

**Output:** `String[]` of folder paths.

---

### Get-CDEvent

Returns Defender **and Smart App Control (SAC)** events from the Windows event log. No elevation
required (both logs grant read to interactive users).

```powershell
Get-CDEvent                                # all events since last boot
Get-CDEvent -Filter ASR                    # ASR events only (1121 block / 1122 audit)
Get-CDEvent -Filter CFA                    # CFA events only (1123/1124/1127/1128)
Get-CDEvent -Filter SAC                    # Smart App Control events only (rows say "(audit)" or "(blocked)" by the mode)
Get-CDEvent -Since (Get-Date).AddDays(-7) # last 7 days
Get-CDEvent -Like 'powershell'            # filter by process name
```

**Parameters:**

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `Filter` | String | All | `All`, `ASR`, `CFA`, `SAC` (blocks), or `SAC-Allow` (allows, from the Verbose channel) |
| `Since` | DateTime | Last boot | Only return events after this time |
| `Like` | String | - | Wildcard filter on ProcessName |

`SAC-Allow` reads Smart App Control **allow** decisions (event 3075, enriched by 3088) from
`Microsoft-Windows-CodeIntegrity/Verbose`. That channel is disabled by default, so this returns
nothing unless it was enabled during the load - use the Events tab **Log** toggle (under "SAC Allows:")
or `Set-CDCIVerbose` to capture, then read with this filter. Rows come back as EventType
`Smart App Control (allowed)` (blocks are `Smart App Control (blocked)`).

**Event sources / IDs:**

- ASR / CFA come from `Microsoft-Windows-Windows Defender/Operational` (ASR 1121/1122;
  CFA 1123/1124/1127/1128).
- SAC comes from a **different** log, `Microsoft-Windows-CodeIntegrity/Operational`: 3077 (blocked),
  3076 (audit), 3033/3034 (signing-level), with 3089 (signature details) and 3118 (Defender/ISG
  reputation) folded into the row by Correlation ActivityId. Policy-refresh events (3099) are
  intentionally excluded as noise. `\Device\HarddiskVolumeN` paths are converted to drive letters.

**Output:** `PSCustomObject[]` with `EventID`, `EventType`, `TimeCreated`, `ID`, `RuleInfo`, `Path`,
`ProcessName`, `User`. SAC rows additionally carry:

| Property | Description |
|----------|-------------|
| `Sha256` | Authenticode SHA256 of the blocked file (for allow-listing / VirusTotal) |
| `Details` | Ordered hashtable of forensic fields: Process, File, SHA256, Requested/Validated signing level, Signer/Issuer, chains-to-trusted-root, cert validity, Verification error, Reputation, **Defender cloud check** (requested / performed with HTTP code / satisfied from cache), Threat name (when named), Defender status, Signing scenario, File user-writeable, SAC policy + GUID, CI status |

`RuleInfo` for SAC gives the short reason, e.g. `Blocked - unsigned` or
`Blocked - signed by <Publisher>, untrusted`.

> **Note on "Since Boot":** SAC blocks fire when a blocked app is launched, not on every boot, so the
> default since-boot window often shows nothing. Widen `-Since` (e.g. last 7 days) to see recent blocks.

---

### Trace-SmartAppControl.ps1 (diagnostic) [admin]

`Scripts\Trace-SmartAppControl.ps1` answers "why was this app *allowed* to load, vs why did that one
fail?". Smart App Control only logs **blocks** to `Microsoft-Windows-CodeIntegrity/Operational`;
successful **allow** decisions are recorded only in `Microsoft-Windows-CodeIntegrity/Verbose`, which is
**disabled by default** and very high-volume. This helper enables that channel for a short window,
captures the decisions, then disables it again (finally block) - but only when the script itself switched it on. It checks the channel first: if it is already ON it is left untouched and left ON at the end (the script says so); if it is OFF but still holds events it warns and asks you to type YES before clearing them (`-ClearExisting` skips the question for unattended use); if the state cannot be read it stops. Run from an **elevated**
PowerShell.

```powershell
# Capture allow decisions while launching a known-good signed app
.\Trace-SmartAppControl.ps1 -Path 'C:\Windows\System32\notepad.exe' -Seconds 8

# Manual repro of a blocked app - launch it yourself during the capture, then diff the two
.\Trace-SmartAppControl.ps1 -Match 'Sunny Explorer' -Interactive
```

**Output:** objects with `TimeCreated, Id, Decision, Process, File, RequestedLevel, ValidatedLevel,
Publisher, Sha256, Message`. A genuine allow shows up as event **3075** with the validated signing
level / reputation that earned trust; a block is **3077/3033**. Note **3115** (in the Operational log,
always on) is a *third* case: a file that **failed** dynamic-code trust but was allowed **only because
an audit policy is active** - it reports file/process/hashes but no positive trust reason (it did not
pass on merit).

> The Verbose channel logs every image load system-wide, so keep `-Seconds` small and use `-Match`.

---

### Get-CDASRExclusion [admin]

Returns the list of paths excluded from all ASR rules. Intended to run on the elevated
server via pipe.

```powershell
# From GUI (via pipe, as a function-call request with no parameters):
$SRP.'Type' = 'FunctionCall'; $SRP.'DataObject'.'Parameters' = @{}
'Get-CDASRExclusion' | Send-Request @SRP

# Direct (only works if already elevated):
Get-CDASRExclusion
Get-CDASRExclusion -Like 'MyApp'
```

**Output:** `String[]` of exclusion paths.

---

### Get-CDAllowedApplication [admin]

Returns the list of applications allowed to access Controlled Folders. Intended to run on
the elevated server via pipe.

```powershell
# Via pipe from GUI (function-call requests; set $SRP.'Type' = 'FunctionCall' first):
$SRP.'DataObject'.'Parameters' = @{}
'Get-CDAllowedApplication' | Send-Request @SRP
$SRP.'DataObject'.'Parameters' = @{ CheckMissing = $true }
'Get-CDAllowedApplication' | Send-Request @SRP
```

**Parameters:**

| Parameter | Set | Description |
|-----------|-----|-------------|
| `Like` | List | Wildcard filter on path |
| `CheckMissing` | CheckMissing | Returns only entries whose path no longer exists on disk |

**Output:** `String[]` of application paths.

---

### Set-CDASRRule [admin]

Adds, removes, or changes ASR rule actions.

```powershell
# Change an existing rule's action
Set-CDASRRule -GUID 'be9ba2d9-...' -Action Blocked

# Add a rule (same as Change in practice)
Set-CDASRRule -GUID 'be9ba2d9-...' -Action Audit -Add

# Add all 19 known rules at once
Set-CDASRRule -AddAll -Action Audit

# Remove a specific rule
Set-CDASRRule -RemoveGUID 'be9ba2d9-...'

# Remove all configured rules
Set-CDASRRule -RemoveAll
```

**Valid Action values:** `Disabled`, `Audit`, `Blocked`, `Warn`

**Parameter sets:**

| Set | Required Params | Description |
|-----|----------------|-------------|
| Change | GUID, Action | Change an existing rule (default) |
| Add | GUID, Action, -Add | Add a rule |
| AddAll | Action, -AddAll | Add all 19 rules with the same action (the Windows Server-only Webshell rule has no effect on Windows 10/11; Defender may store it or leave it out, and neither counts as a failure) |
| Remove | -RemoveGUID | Remove one rule by GUID |
| RemoveAll | -RemoveAll | Remove all currently configured rules |

---

### Set-CDASRExclusion [admin]

Adds or removes an ASR exclusion path.

On Add the path must not be empty or only spaces, must not contain < > " | or control characters, and may be at most 32767 characters (the same rule as Set-CDExclusionPath). Remove has no such check, so an existing entry can always be removed.

```powershell
Set-CDASRExclusion -Path 'C:\MyApp\'           # Add (default)
Set-CDASRExclusion -Path 'C:\MyApp\' -Remove
```

A broad path (see "Broad exclusions") is refused on Add unless `-AllowBroad` is given.

---

### Set-CDControlledFolder [admin]

Adds or removes a Controlled Folder Access protected folder.

```powershell
Set-CDControlledFolder -Folder 'C:\MyData'         # Add (default)
Set-CDControlledFolder -Folder 'C:\MyData' -Remove
```

---

### Set-CDAllowedApplication [admin]

Adds, removes, or cleans up allowed applications for Controlled Folder Access.

```powershell
Set-CDAllowedApplication -Path 'C:\MyApp\app.exe'         # Add (default)
Set-CDAllowedApplication -Path '\\nas\tools\app.exe' -Add -Force   # a path the elevated session cannot verify
Set-CDAllowedApplication -Path 'C:\MyApp\app.exe' -Remove
Set-CDAllowedApplication -RemoveMissing                    # Remove all entries whose paths no longer exist
```

**Add is validated.** An allowed application must be one existing executable file. Add refuses (with a clear error) an empty value, a wildcard, a control character, a relative path, a drive root or bare share, a folder, and a file that is certainly absent from a fixed local drive. A path the elevated process cannot verify (a network path, a mapped or detached drive, an environment variable that cannot be expanded) and an existing file that is not .exe, .com or .scr are refused unless you pass `-Force`. `-Remove` is never validated, so any stored entry (a stale path, a folder, a drive root) can always be removed. In the GUI, the Add and Edit dialogs and the Events tab check the same rules first and explain a refusal; for the unverifiable and non-executable cases they ask Yes / No with **No** as the default.

An entry counts as missing only when it is a path on a **fixed local drive that is ready** and the file is not there. Entries on mapped
network drives, UNC shares, removable or detached drives (USB, VHD) and entries with no drive letter are never treated as missing, because
the elevated process cannot tell "gone" from "not attached right now". The GUI's **Rm Missing** button does not use `-RemoveMissing`: it
lists the missing entries and removes the ones you confirm (see "Rm Missing" under GUI Integration).
Each add or removal is recorded in the Application event log (event 4005; see "Application event log entries").

---

### Set-CDControlledFolderAccess [admin]

Enables, audits, or disables Controlled Folder Access.

```powershell
Set-CDControlledFolderAccess -Enable   # value 1
Set-CDControlledFolderAccess -Audit    # value 2
Set-CDControlledFolderAccess -Disable  # value 0
```

---

### Set-CDNetworkProtection [admin]

Enables, audits, or disables Network Protection.

```powershell
Set-CDNetworkProtection -Enable   # value 1
Set-CDNetworkProtection -Audit    # value 2
Set-CDNetworkProtection -Disable  # value 0
```

---

### Set-CDCIVerbose [admin]

Enables or disables the `Microsoft-Windows-CodeIntegrity/Verbose` channel - where Smart App Control
records **allow** decisions (event 3075). Runs on the elevated pipe server; reading the captured allows
afterwards (`Get-CDEvent -Filter SAC-Allow`) needs no elevation.

```powershell
Set-CDCIVerbose                       # enable (widen to 128 MB, register the watchdog)
Set-CDCIVerbose -WatchdogMinutes 15   # enable + auto-disable after 15 minutes
Set-CDCIVerbose -Disable              # disable + restore defaults + remove watchdog
(Turning it off checks that the watchdog scheduled task is really gone; if not, the result says `Watchdog = NOT removed`, a warning is written and the GUI status line says so.)
```

Uses the in-process `EventLogConfiguration` API (not `wevtutil`, which deadlocks in the console-less
server). On enable it widens the channel to 128 MB (a Debug channel that stays in Retain mode) and
registers a self-deleting **SYSTEM watchdog scheduled task** (`ConfigureDefender-SACVerboseWatchdog`) that
disables the channel again - always at the next reboot, plus after `-WatchdogMinutes` if given - so it is
never left on even if the GUI is killed. The task is registered **before** the channel is switched on (if it cannot be registered the
channel stays off, and if the switch-on fails the task is removed again), and it runs `powershell.exe`, `wevtutil.exe` and `schtasks.exe` by
their full System32 paths. Switching the channel on or off is recorded in the Application event log (event 4009). Returns `Channel`, `Enabled`, `MaxSizeMB`, `Watchdog`. The
Events tab **Log** toggle calls this; you rarely need it directly.

---

## Data Structures

### ASRRules (19 entries)

Ordered hashtable mapping GUID -> description. Used internally by `Get-CDASRRule` and
`Set-CDASRRule -AddAll`. All GUIDs are lowercase.

```powershell
# Access from within the module scope:
$script:ASRRules    # ordered hashtable, 19 entries
```

### ASROptions (bidirectional)

Ordered hashtable providing int <-> string lookup for ASR action values.

```powershell
$script:ASROptions[0]          # 'Disabled'
$script:ASROptions[1]          # 'Blocked'
$script:ASROptions[2]          # 'Audit'
$script:ASROptions[6]          # 'Warn'
$script:ASROptions['Blocked']  # 1
```

### NPOptions (bidirectional)

Ordered hashtable for Network Protection state values.

```powershell
$script:NPOptions[0]         # 'Disabled'
$script:NPOptions[1]         # 'Enabled'
$script:NPOptions[2]         # 'Audit'
```

### Event IDs

```powershell
$script:ASREventID  # '1121'  - Attack Surface Reduction events
$script:CFEventID   # '1123'  - Controlled Folder Access events
```

## GUI Integration

The GUI entry point is `Scripts\ConfigureDefenderGUI.ps1`, which dot-sources 5 tab files:

| File | Contents |
|------|----------|
| `GUI-Tab-ASR.ps1` | Tab 1: ASR Rules + collapsible ASR Exclusions panel |
| `GUI-Tab-Exclusions.ps1` | Tab 2: unified Exclusions tab |
| `GUI-Tab-CFA.ps1` | Tab 3: Controlled Folders + collapsible Allowed Apps panel |
| `GUI-Tab-Settings.ps1` | Tab 4: Settings (Bool, Int, Enum) |
| `GUI-Tab-ThreatEvents.ps1` | Tabs 5-6: Threat Actions, Events |

### Tabs

| Tab | Toolbar controls | Notes |
|-----|-----------------|-------|
| 1. ASR Rules | Refresh, Select All, Set Action dropdown, Exclusions [+/-] toggle | Toggle reveals ASR Exclusions in a SplitContainer bottom panel |
| 2. Exclusions | `ASR` `Processes` `Paths` `Extensions` `IPs` category buttons, Refresh, Add, Remove, Filter | Single panel; category buttons switch which ListView is visible |
| 3. Controlled Folders | Refresh, Add, Remove, Allowed Apps [+/-] toggle | Toggle reveals Allowed Apps in a SplitContainer bottom panel (Refresh, Add, Remove, **Rm Missing** - lists and asks first, see below) |
| 4. Settings | Refresh | Double-click to edit Bool/Enum/Int settings |
| 5. Threat Actions | Refresh | Double-click to edit action per severity |
| 6. Events | Refresh, Add Exclusion, Details, Filter (type/since/date); **SAC Allows:** Log / Save / Open + Auto-off min; Find | Read-only ASR/CFA/SAC event view. Type filter includes `SAC` (blocks, red) and `SAC-Allow` (allows, green). **Details** (or double-click) opens the SAC details dialog (selectable text, Copy All / Copy SHA256). The **SAC Allows** group captures and analyses allow decisions - see "Smart App Control allow logging" below. **Find** filters the shown rows across all columns |
| 7. History | Refresh, Filter (status/since/date) | Threat detection history |

### Rm Missing (Controlled Folders tab, Allowed Apps panel)

**Rm Missing** first refreshes the Allowed Apps list, then shows the entries marked Missing (up to 25, then "and N more") in a Yes / No box
that defaults to **No**. Only if you answer Yes are those entries removed from Defender's allowed list, one request each; the files themselves
are never touched. "Missing" is judged in the GUI session and only for paths on a fixed local drive that is ready (see
`Set-CDAllowedApplication`), so entries on network, removable or detached drives are never offered. If nothing is missing the status bar
says so and no box appears.

### Broad exclusions (Exclusions tab)

A **broad** exclusion exempts far more than one program or folder. It is refused by the elevated server unless the caller passes
`-AllowBroad`, so a request that skips the GUI cannot add one by accident. Remove is never blocked. What counts as broad:

- **Paths** (also ASR exclusions): a drive root in any form (`C:\`, `C:`, `C:\*`, `\\?\C:\`, `\\?\Volume{...}\`); a share root or bare server
  (`\\server\share`, `\\server\share\*`, `\\server`); on ANY drive the Windows folder, Windows\System32, Windows\SysWOW64, Program Files,
  Program Files (x86), ProgramData and Users; the same folders named by this computer's environment variables and your profile folder; a
  wide wildcard, meaning a pattern whose directory part is empty, a drive root or already broad (`*`, `*.exe`, `C:\*\*.exe`, `C:\**`,
  `C:\Windows\*.dll`). Folders BELOW those are not broad (`C:\Windows\Temp`, `C:\Users\Name\Downloads`, `C:\Temp\*.tmp`, a named program folder).
- **Extensions**: an executable or script type: exe, dll, sys, scr, com, bat, cmd, ps1, psm1, vbs, vbe, js, jse, wsf, msi, msp, lnk, hta, cpl,
  jar (with or without a leading dot or wildcard), or an empty or wildcard-only extension. Ordinary types such as txt, log or tmp are not broad.
- **Processes**: a general interpreter or shell, by name or by any path: powershell.exe, pwsh.exe, cmd.exe, wscript.exe, cscript.exe,
  mshta.exe, rundll32.exe, regsvr32.exe, msiexec.exe, python.exe, or a wildcard-only name. Ordinary programs are not broad.

To review or change the two lists (extensions, processes), edit the top of `FunctionsWindows\Test-CDBroadExclusionPath.ps1`; the folder rules are in
the same file. In the GUI, adding or editing any such entry on the Exclusions tab asks "Add this broad exclusion anyway?" (default **No**); the
GUI sends `-AllowBroad` only after you answer Yes. From the command line, without `-AllowBroad` the function stops with a message that names the
switch; with it the entry is added with a warning and the event log entry is marked `(BROAD)`.

Further rules: a **process** with ANY wildcard in the file name is broad (`x*.exe`), and its folder part goes through the Path rules
(`C:\*\*.exe`, `C:\Users\*\x.exe`). An **IP exclusion** must be an IP address or CIDR range (checked by the server); `0.0.0.0`, `::`, `0.0.0.0/0`,
`::/0` and any IPv4 range wider than /8 or IPv6 range wider than /16 are broad. The test fails closed: if it cannot decide, the entry counts as broad.

### Confirmation in the elevated session, and read-back

Two safeguards sit in the elevated server, so they also apply to a request that skips the GUI:

- **Confirmation dialog.** The server shows a topmost Yes / No dialog (default **No**; no answer within 60 seconds counts as No; if the dialog cannot be made visible the answer is No at once) before it (a) adds a
  broad exclusion with `-AllowBroad`, or (b) makes a change that LOWERS protection. It asks ONCE per request, listing every lowering change (what, old -> new, rule name and GUID or path); on No (or timeout) NOTHING in the
  request is applied (the box is shown before the first write, so there is no partial change). What counts as lowering:
  - a Disable* switch set to True (real-time protection, behavior monitoring, IOAV, script scanning, block at first seen, archive scanning (DisableArchiveScanning), email scanning (DisableEmailScanning), removable-drive scanning (DisableRemovableDriveScanning), network-file scanning (DisableScanningNetworkFiles), mapped-network-drive scanning for full scans (DisableScanningMappedNetworkDrivesForFullScan)), given as `$true`, `1`, `5`, `'1'` or `'True'` (any non-zero number is True);
  - PUA protection, Controlled Folder Access or Network Protection set to Disabled or to Audit when it was stronger (Enabled to Audit asks, Disabled to Audit does not); The Controlled Folder Access modes for disk changes only count as weaker than Enabled.
  - cloud protection: MAPSReporting stepping down (Advanced 2 to Basic 1, or to 0), CloudBlockLevel stepping down (6, 4, 2, 1, 0 in that order of strength), SubmitSamplesConsent moving to NeverSend (2) or AlwaysPrompt (0) from a sending value; only a real step down asks, and a current value that cannot be read asks;
  - a threat default action set to Allow, NoAction or UserDefined, at any severity;
  - an ASR rule changed to a weaker action (Blocked > Warn > Audit > Disabled), or removed while it was configured, including AddAll and RemoveAll.
  A request for more than a few changes (say 17 or 19 ASR rules) shows ALL of them in one scrolling box that starts with the count ("This request makes 17 changes that LOWER protection"); the question and its advice stay visible below the scrolling text. The box is topmost, the default and Enter, Esc and a timeout all mean No, the text box takes no initial focus and nothing in it is selected. A long exclusion path uses the same box.
  An ASR change is refused with "Not changed: the current ASR rules could not be read." when the current rules cannot be read; an action number this module does not know counts as "ask".
  Changes that keep or raise protection never ask (turning something on, Block, Quarantine or Remove, Audit to Block, re-enabling real-time protection, setting a value it already has).
  Three narrow changes do lower protection a little and do NOT ask in the elevated session: an exclusion that is not broad, an application allowed through Controlled Folder Access, and removing a protected folder.
  The GUI still asks its own question first, so you answer twice; the elevated dialog is the authoritative one (it also appears at an elevated
  console). The list is in `FunctionsWindows\Get-CDRiskyChange.ps1` (settings) and the setters themselves (threat actions, ASR rules). Without a desktop session the answer is No.
  A short (8.3) name such as PROGRA~1 is judged by its long form too; one that cannot be resolved counts as broad.
  A broad-exclusion box shows the path with `..` resolved (and, if it differs, the path as sent), shortened in the middle when it is long.
  The ASR Rules and Threat Actions tabs send the WHOLE selection as one request (`Set-CDASRRule -GUID` and `Set-CDThreatAction -Level` take arrays), so one box lists every lowering change and No changes none of the selected rows. If the request is refused, the status bar says "NOT applied" and gives the reason. The Settings tab changes one setting per request; the Controlled Folders list (add/remove a folder) asks nothing.
- **Event log after an unconfirmed change.** Once Defender accepted a command, one event is always written. If the read-back fails the event has the same ID with text starting "NOT CONFIRMED:" (the caller still gets the "Not confirmed:" error); Set-CDThreatAction names the levels that were confirmed and those that were not. In the GUI only a refusal ("Not changed:", "Not set:", "Not added:", ...) says "nothing was changed"; "Not confirmed:" or any other error says the result is uncertain and that the list shows what Defender reports now. An edit is two requests (add the new entry, remove the old); a failure after the first says both entries may be listed.
- **Read-back.** After every change the server re-reads Defender (up to 4 times, 250 ms apart). The event log entry is written and success is
  reported only when the change is visible; otherwise the message starts "Not confirmed:" and names Tamper Protection (when it is on) or Group
  Policy. The GUI then refreshes from Defender and shows what is really set.
- **While you decide.** The GUI stays responsive (it is disabled, not frozen) and, after 2 seconds, the status bar says "Waiting for the
  administrator session... answer it there". The dialog is a separate topmost window whose title starts "ConfigureDefender -"; look at the taskbar if
  it is behind something. If you answer No, or 60 seconds pass, the status bar shows the "Not added:" / "Not set:" refusal in red.
- **Copying the status bar.** Right-click the status bar for "Copy status message" or "Copy full error list" (the text of the hover tooltip), or
  double-click it to copy the message.
- A mode switch given as `$false` (for example `-Remove:$false`) is refused ("Not changed:"), because PowerShell would still run that action.

### Application event log entries

Every successful change the module makes to Defender writes an Information event to the **Application** log, source `ConfigureDefender`
(the source is registered on first use, which needs the elevated session). The text holds names and paths only, never a secret.

| Event | Meaning |
|-------|---------|
| 4001 | A Defender setting was changed (`Set-CDSetting`) |
| 4002 | An exclusion was added or removed (path, process, extension, IP address or ASR-only path) |
| 4003 | An ASR rule was changed or removed (one rule, all rules, or all configured rules) |
| 4004 | Controlled Folder Access mode changed |
| 4005 | An allowed application was added or removed (each removed "missing" entry is its own event) |
| 4006 | A Controlled Folder Access protected folder was added or removed |
| 4007 | Network Protection mode changed |
| 4008 | A threat default action was changed |
| 4009 | Smart App Control allow logging was switched on or off |

An event is written only after Defender accepted the change. Read them with
`Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'ConfigureDefender' }`.

### Smart App Control allow logging (Events tab)

SAC records **blocks** to the Operational log (always), but **allow** decisions only to the high-volume
`CodeIntegrity/Verbose` channel, which is off by default. The **SAC Allows** toolbar group captures and
works with those allows:

- **Log** - a checkbox that enables the Verbose channel (one UAC via the pipe) and disables it after the
  **Auto-off min** value. `0` = manual: stays on until you click Log again, and it survives closing the
  GUI (so you can leave a capture running all day). A watchdog always turns it off at the next reboot.
- **Auto-off min** - minutes before auto-off (default 15; `0` = manual).
- **Save** - writes the capture to a CSV: the allows captured since logging started **plus** all SAC
  **blocks since boot** (so a boot-time block and its later allow appear together), merged in time order.
  When viewing an opened file (below), Save instead writes just the **filtered** rows.
- **Open** - loads a saved CSV back into the grid (blocks red, allows green; double-click for Details).
- **Find** - filters the shown rows to those matching the text in **any** column (process, path/DLL, rule,
  or any detail field), so related entries correlate across columns. Refresh reverts to live events.

Typical flow: set **Auto-off**, tick **Log**, launch the app, pick the **SAC-Allow** filter and Refresh to
see allows; **Save** the capture. Later, **Open** it, type a program in **Find** to isolate its entries
(e.g. a DLL blocked at boot then allowed after a restart), and **Save** that subset as evidence. If SAC
logging is still on when you next start the GUI, it warns and offers to turn it off. Enabling **clears**
any previous capture, so you are prompted to save it first.

### Exclusions tab - category switching

The Exclusions tab uses a single toolbar and a shared Panel. All 5 ListViews exist simultaneously;
only the active category's ListView has `Visible = $true`. The `Switch-ExclCategory` function
manages visibility, checked state of category buttons, and lazy-loading.

```powershell
Switch-ExclCategory 'ASR'    # show ASR Exclusions ListView, load if cache empty
Switch-ExclCategory 'Proc'   # show Processes ListView
Switch-ExclCategory 'Path'   # show Paths ListView
Switch-ExclCategory 'Ext'    # show Extensions ListView
Switch-ExclCategory 'IP'     # show IPs ListView
```

### Auto-refresh and loading indicator

Tabs lazy-load on first visit. `TabControl.Add_SelectedIndexChanged` fires the appropriate
Refresh button for the newly selected tab. Each Refresh handler shows the hourglass cursor and
sets `StatusLabel.Text = 'Loading...'` before the blocking call, then restores in `finally`.

```powershell
$Form.UseWaitCursor = $true
[System.Windows.Forms.Application]::DoEvents()   # flush UI before blocking
try { ... }
finally { $Form.UseWaitCursor = $false }
```

### Empty list placeholder

Every ListView calls `Add-EmptyPlaceholder` after populating. If the list is empty a gray
`(nothing configured)` item is added with `Tag = '$placeholder'`. All Remove/DoubleClick
handlers check `$Li.Tag -ne '$placeholder'` before acting.

### GUI Elevation Pattern

`Get-CDSRP` re-checks session health (`Test-CDPipeSession`) on **every** call, not just the
first - a fix made 2026-08-13 after the health check was found to only run once (a cached
session short-circuited every later call, so a dropped pipe went unnoticed until an operation
actually failed against it). Calling it repeatedly is cheap and safe.

```powershell
# On first admin button click (Get-CDSRP opens session automatically):
$SRP = Get-CDSRP    # opens pipe if not already open; UAC prompt appears once

# On each admin operation (Invoke-CDRequest sends a function-call request: the function name and the parameters as data):
$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDASRRule' -Parameters @{ GUID = $Guid; Action = 'Blocked' }
if ($SRP.DataObject.Error) { $StatusLabel.Text = "Error: $($SRP.DataObject.Error)" }

# In Form.Add_FormClosed event (already wired in main file):
Close-CDPipeSession
```

## Running the Tests

The tests need [Pester](https://www.powershellgallery.com/packages/Pester) 5 (tested with 5.7.1). Windows comes with Pester 3.4.0, which cannot run them.
You don't need Pester to use the module. PSScriptAnalyzer is not needed.

Install it once in each PowerShell you test with (Windows PowerShell 5.1 and PowerShell 7 have separate folders):

```powershell
Install-Module Pester -RequiredVersion 5.7.1 -Scope CurrentUser -Force -SkipPublisherCheck
```

`-SkipPublisherCheck` is needed because the Pester that comes with Windows is signed by a different publisher.

Then, in a new window, from the module's version folder:

```powershell
Import-Module Pester -MinimumVersion 5.0
Invoke-Pester -Path .\Tests -Output Detailed
```

NamedPipe must be installed (see Requirements in the README).

Tests do not require elevation and do not modify Defender configuration.
All Defender cmdlets (`Get-MpPreference`, `Set-MpPreference`, `Add-MpPreference`,
`Remove-MpPreference`) are mocked, as is the event-log writer. The suite runs under Windows PowerShell 5.1 and PowerShell 7.
It does not touch the persisted catch-audit log (`CatchAudit.jsonl` under the common application data folder), its `Spill` folder or the
Application event log: the last tests fail if that file's hash, the spill folder's listing or the number of `ConfigureDefender` events changed during the run. Outside the tests, an entry a non-elevated session cannot persist is also saved to a `Spill` folder beside that file and imported by an elevated `Get-MyCatchAuditLog` or a deploy.

An extra runnable check of the Exclusions tab (it drives the real tab script in an invisible form, no Defender access):

```powershell
.\Tests\ConfigureDefender.ExclusionsTabSmokeTest.ps1     # exit code 0 = all checks passed
```

`Tests\ConfigureDefender.IntegrationTests.ps1` is different: it is a standalone script (not a Pester file, no `It` blocks, not counted
above), it changes real Defender settings and needs one UAC prompt.
Run it only on a machine where that is acceptable.

## MpPreference Properties Not Implemented

The following `Get-MpPreference` properties are intentionally not exposed in this module.
The decision was made after reviewing all properties available on Windows 10 Pro.

### Handled elsewhere in the module (not duplicated in Settings tab)

| Property | Handled by |
|----------|-----------|
| `AttackSurfaceReductionRules_Ids` / `_Actions` | ASR Rules tab |
| `AttackSurfaceReductionOnlyExclusions` | ASR Exclusions panel (ASR tab) |
| `ExclusionPath`, `ExclusionProcess`, `ExclusionExtension`, `ExclusionIpAddress` | Exclusions tab |
| `ControlledFolderAccessProtectedFolders` | Controlled Folders tab |
| `ControlledFolderAccessAllowedApplications` | Allowed Apps panel (CFA tab) |
| `EnableControlledFolderAccess`, `EnableNetworkProtection` | Settings tab (also CFA/Network tabs) |
| `HighThreatDefaultAction`, `LowThreatDefaultAction`, `ModerateThreatDefaultAction`, `SevereThreatDefaultAction`, `UnknownThreatDefaultAction` | Threat Actions tab |
| `ThreatIDDefaultAction_Ids` / `_Actions` | Threat Actions tab (per-threat-ID) |

### Scan scheduling - not implemented (complexity vs. benefit)

Scheduling is better managed via Task Scheduler. These properties control scan day/time,
catchup behaviour, and CPU limits during scheduled runs - useful but low priority for a
security-focused tool.

`ScanScheduleDay`, `ScanScheduleTime`, `ScanScheduleOffset`, `ScanScheduleQuickScanTime`,
`RandomizeScheduleTaskTimes`, `SchedulerRandomizationTime`, `ScanOnlyIfIdleEnabled`,
`ScanAvgCPULoadFactor`, `EnableFullScanOnBatteryPower`, `ThrottleForScheduledScanOnly`,
`DisableCatchupFullScan`, `DisableCatchupQuickScan`, `RemediationScheduleDay`,
`RemediationScheduleTime`, `ScanPurgeItemsAfterDelay`, `QuarantinePurgeItemsAfterDelay`

### Signature / update settings - not implemented (leave at defaults)

Signature update settings are rarely changed outside enterprise environments and are best
left at defaults or managed via WSUS/Intune.

`SignatureUpdateInterval`, `SignatureUpdateCatchupInterval`, `SignatureScheduleDay`,
`SignatureScheduleTime`, `SignatureFallbackOrder`, `SignatureAuGracePeriod`,
`SignatureFirstAuGracePeriod`, `SignatureDisableUpdateOnStartupWithoutEngine`,
`SignatureBlobUpdateInterval`, `SignatureBlobFileSharesSources`,
`SignatureDefinitionUpdateFileSharesSources`, `SharedSignaturesPath`,
`SharedSignaturesPathUpdateAtScheduledTimeOnly`, `DefinitionUpdatesChannel`,
`EngineUpdatesChannel`, `PlatformUpdatesChannel`, `DisableGradualRelease`,
`MeteredConnectionUpdates`

### Network protocol parsers - not implemented (too specialised)

These disable Defender's deep-packet inspection for specific protocols. Relevant only in
specific enterprise/server scenarios where Defender interferes with application traffic.
Disabling them weakens protection.

`DisableDnsParsing`, `DisableDnsOverTcpParsing`, `DisableFtpParsing`, `DisableHttpParsing`,
`DisableSmtpParsing`, `DisableSshParsing`, `DisableTlsParsing`, `DisableRdpParsing`,
`DisableQuicParsing`, `DisableDatagramProcessing`, `DisableInboundConnectionFiltering`,
`ApplyDisableNetworkScanningToIOAV`, `AllowSwitchToAsyncInspection`

### Server-specific - not applicable on Windows 10 workstation

`AllowNetworkProtectionOnWinServer`, `AllowNetworkProtectionDownLevel`,
`AllowDatagramProcessingOnWinServer`

### Proxy settings - not implemented (separate concern)

Proxy configuration is a network/OS-level setting, not Defender-specific.
`ProxyServer`, `ProxyBypass`, `ForceUseProxyOnly`, `ProxyPacUrl`

### Newer/specialist features - not implemented yet (potential future work)

These were added in later Windows 10/11 builds and cover newer attack surface scenarios.
Could be added in a future version if needed.

| Property group | Description |
|----------------|-------------|
| `BruteForceProtectionConfiguredState`, `BruteForceProtectionAggressiveness`, `BruteForceProtectionMaxBlockTime`, `BruteForceProtectionLocalNetworkBlocking`, `BruteForceProtectionSkipLearningPeriod`, `BruteForceProtectionExclusions` | Brute-force attack blocking (requires supported Windows build) |
| `RemoteEncryptionProtectionConfiguredState`, `RemoteEncryptionProtectionAggressiveness`, `RemoteEncryptionProtectionMaxBlockTime`, `RemoteEncryptionProtectionExclusions` | Ransomware/remote encryption protection |
| `NetworkProtectionReputationMode` | Granular reputation-based network protection mode |
| `AttackSurfaceReductionRules_RuleSpecificExclusions`, `AttackSurfaceReductionRules_RuleSpecificExclusions_Id` | Per-rule ASR exclusions (as opposed to global ASR exclusions) |
| `EnableConvertWarnToBlock` | Converts all ASR Warn-mode rules to Block automatically |
| `EnableDnsSinkhole` | DNS sinkhole for Network Protection |
| `IntelTDTEnabled` | Intel Threat Detection Technology integration |

### Internal / telemetry / read-only - not implemented (no user value)

`ComputerID`, `PSComputerName`, `DisableCacheMaintenance`, `DisableCoreServiceECSIntegration`,
`DisableCoreServiceTelemetry`, `DisableNetworkProtectionPerfTelemetry`, `DisablePrivacyMode`,
`ReportDynamicSignatureDroppedEvent`, `ReportingAdditionalActionTimeOut`,
`ReportingCriticalFailureTimeOut`, `ReportingNonCriticalTimeOut`, `ServiceHealthReportInterval`,
`RemoveScanningThreadPoolCap`, `EnableUdpReceiveOffload`, `EnableUdpSegmentationOffload`,
`OobeEnableRtpAndSigUpdate`, `ControlledFolderAccessDefaultProtectedFolders` (read-only Windows defaults)

### Implemented but worth noting

`DisableAutoExclusions` (not in Settings tab) - disables the automatic exclusions Defender
adds for server roles. Relevant only on Windows Server; omitted on workstation.
`DisableRestorePoint` - disables creation of a restore point before remediation. Omitted
as restore point behaviour is better controlled via System Protection settings.
`QuickScanIncludeExclusions`, `RealTimeScanDirection`, `ScanParameters`,
`PerformanceModeStatus`, `TrustLabelProtectionStatus` - these were reviewed and considered
either redundant, read-only in practice, or applicable only to specific scenarios.

---

### Get-CDExclusionProcess [admin]

Returns the list of processes excluded from Defender scanning. Intended to run on the elevated server via pipe.

```powershell
Get-CDExclusionProcess
Get-CDExclusionProcess -Like 'myapp'
```

**Output:** `String[]` of process names or paths.

---

### Get-CDExclusionPath [admin]

Returns the list of file/folder paths excluded from Defender scanning.

```powershell
Get-CDExclusionPath
Get-CDExclusionPath -Like 'C:\MyApp'
```

**Output:** `String[]` of excluded paths.

---

### Get-CDExclusionExtension [admin]

Returns the list of file extensions excluded from Defender scanning.

```powershell
Get-CDExclusionExtension
Get-CDExclusionExtension -Like 'log'
```

**Output:** `String[]` of excluded extensions (e.g. `.log`, `.tmp`).

---

### Get-CDExclusionIpAddress [admin]

Returns the list of IP addresses excluded from Network Protection.

```powershell
Get-CDExclusionIpAddress
Get-CDExclusionIpAddress -Like '192.168'
```

**Output:** `String[]` of excluded IP addresses.

---

### Get-CDSetting

Returns all configurable Defender settings as structured objects for display and editing. No elevation required for reading.

```powershell
Get-CDSetting
Get-CDSetting | Where-Object Type -eq 'Bool' | Format-Table Name, FriendlyName, Value
```

**Output:** `PSCustomObject[]` with properties:

| Property | Type | Description |
|----------|------|-------------|
| `Name` | String | MpPreference property name (used with `Set-CDSetting`) |
| `FriendlyName` | String | Human-readable label |
| `Value` | varies | Current raw value |
| `Type` | String | `Bool`, `Enum`, or `Int` |
| `Options` | OrderedDictionary | For Enum: int -> string label mapping |
| `Min` / `Max` | Int | For Int: valid range |
| `Description` | String | Tooltip/help text |

Covers scanning, protection, cloud/MAPS, performance, network, and UI settings.

---

### Get-CDThreatAction

Returns the default remediation action for each threat severity level. No elevation required.

```powershell
Get-CDThreatAction
```

**Output:** `PSCustomObject[]` with Level, Property, Value (int), Action (string) for Severe, High, Moderate, Low, Unknown.

Valid Action strings: `Default`, `Clean`, `Quarantine`, `Remove`, `Allow`, `UserDefined`, `NoAction`, `Block`. They map to Microsoft's numbers 0 Default, 1 Clean, 2 Quarantine, 3 Remove, 6 Allow, 8 UserDefined, 9 NoAction, 10 Block; a number outside that list is shown as `Unknown (n)`.

---

### Get-CDSendRequestParam

Returns the `SendRequestParams` hashtable for the current elevated session, or `$null` if no session has been opened. Use this instead of `$Mod.Invoke({ $script:CDSendRequestParams })`.

```powershell
$SRP = Get-CDSendRequestParam
```

---

### Set-CDExclusionProcess [admin]

Adds or removes a process exclusion.

```powershell
Set-CDExclusionProcess -Process 'myapp.exe'          # Add (default)
Set-CDExclusionProcess -Process 'myapp.exe' -Remove
```

A general interpreter or shell (powershell.exe, cmd.exe, python.exe, ...; by name or by any path) is broad and is refused on Add unless `-AllowBroad` is given (see "Broad exclusions").

---

### Set-CDExclusionPath [admin]

Adds or removes a file/folder path exclusion.

```powershell
Set-CDExclusionPath -Path 'C:\MyApp\'          # Add (default)
Set-CDExclusionPath -Path 'C:\MyApp\' -Remove
```

The path is checked when it is added (not when it is removed): no `< > " |` or control characters, at most 32767 characters (the Windows
extended-path maximum; an entry longer than 260 characters can be added again). UNC paths are allowed. A **broad** path (a drive root, a
bare `*`, a core system folder on any drive, a share root, a wide wildcard and similar - see "Broad exclusions") is refused when added
unless `-AllowBroad` is given; with it the path is added with a warning and the Application event log entry (4002) is marked `(BROAD)`.

```powershell
Set-CDExclusionPath -Path 'D:\Users' -AllowBroad    # add an entry that counts as broad
```

---

### Set-CDExclusionExtension [admin]

Adds or removes a file extension exclusion.

```powershell
Set-CDExclusionExtension -Extension '.log'          # Add (default)
Set-CDExclusionExtension -Extension '.log' -Remove
```

An executable or script type (exe, dll, ps1, js, msi, ...) is broad and is refused on Add unless `-AllowBroad` is given (see "Broad exclusions").

---

### Set-CDExclusionIpAddress [admin]

Adds or removes an IP address exclusion from Network Protection.

```powershell
Set-CDExclusionIpAddress -IpAddress '192.168.1.100'          # Add (default)
Set-CDExclusionIpAddress -IpAddress '192.168.1.100' -Remove
```

---

### Set-CDSetting [admin]

Sets a single Defender preference setting by its MpPreference property name.

```powershell
Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value $false
Set-CDSetting -Name 'CloudBlockLevel'           -Value 2
Set-CDSetting -Name 'CloudExtendedTimeout'      -Value 10
```

`-Name` accepts only the 24 settings that `Get-CDSetting` returns (the ones the Settings tab shows); any other name is rejected before
anything is sent to Defender, and tab completion lists the valid names. Use `Get-CDSetting` to see their types. After the change the value
is read back: if Defender kept the old value (Tamper Protection or a policy), or the value read back cannot be compared with the one
requested, the call fails instead of reporting success. A successful change writes event 4001 to the Application log.

---

### Set-CDThreatAction [admin]

Sets the default remediation action for a threat severity level.

```powershell
Set-CDThreatAction -Level Severe   -Action Quarantine
Set-CDThreatAction -Level High     -Action Quarantine
Set-CDThreatAction -Level Moderate -Action Quarantine
Set-CDThreatAction -Level Low      -Action Clean
Set-CDThreatAction -Level Unknown  -Action Quarantine
```

**Valid Level values:** `Severe`, `High`, `Moderate`, `Low`, `Unknown`

**Valid Action values:** `Clean`, `Quarantine`, `Remove`, `Allow`, `UserDefined`, `NoAction`, `Block`

---

### Start-ConfigureDefenderGUI

Launches the ConfigureDefender WinForms GUI.

```powershell
Import-Module ConfigureDefender
Start-ConfigureDefenderGUI
```

Resolves the GUI entry point from the module's installed location and runs it in a PowerShell process of its own; the prompt comes back when you close the window. `-EnableCatchAudit` turns catch auditing on until then. The GUI provides a tabbed interface for all read and write operations without needing to use the functions directly.

### Get-MyCatchAuditLog / Show-MyCatchAuditSummary (catch-audit review)

Review the errors the module caught and recorded. A session that is not elevated cannot always write to the persisted log, so those entries wait in a `Spill` folder.

```powershell
Get-MyCatchAuditLog -Persisted                 # persisted entries plus the spill entries this account can read (marked 'pending import')
Show-MyCatchAuditSummary -Persisted            # grouped view; says how many entries are not in the persisted log yet
Get-MyCatchAuditLog -ImportSpill               # offer to import the waiting entries (asks once, default No)
Show-MyCatchAuditSummary -ImportSpill
```

`-ImportSpill` never runs by itself: it asks `Import N pending entries now? This needs administrator approval. [y/N]` in an interactive console, and only a yes starts an elevated import. In a non-interactive run it prints one line and does nothing. The import is refused when the module is not installed in an admin-only location (for example run straight from a source folder). Nothing is asked or elevated on module import.

---

## Troubleshooting

### "Start-PipeSession: Access is denied"
Elevation failed. Ensure the account has admin rights and UAC is not blocked by policy.

### Set-CD* commands return errors but do not throw
When using `Send-Request @SRP` (the session already carries `NoExitOnError`), errors are returned in
`$SRP.'DataObject'.Error` rather than thrown. Always check `.Error` after pipe commands.

### Pipe session drops mid-session
Call `Open-CDPipeSession` before each admin operation - it is idempotent and will reopen
a dropped session transparently.

### "Module not found" in elevated server
Ensure ConfigureDefender is deployed to a path in `$env:PSModulePath` (e.g.
`C:\Program Files\WindowsPowerShell\Modules\ConfigureDefender\0.6\`). NamedPipe 0.22 must be installed beside it.

### Get-CDEvent returns nothing (or the Events tab / SAC filter is empty)
The event log query defaults to events since the last boot. Use `-Since` with an earlier
date or ensure Defender events are enabled in the local Group Policy. This bites the **SAC**
filter especially: SAC blocks only fire when a blocked app is launched, not on every boot, so
"Since Boot" is frequently empty even when there are many recent blocks. Select **Last 7 Days**
or **Last 30 Days** in the Since dropdown.

## Settings tab: read-only and unavailable values

Tamper Protection is shown read-only ("On"/"Off", from `Get-MpComputerStatus.IsTamperProtected`, or "Not available") and `HideExclusionsFromLocalUsers` is read-only too; `Set-CDSetting` refuses both ("Not set: ...") and says where to change them (Windows Security for Tamper Protection, Group Policy for the other). Any setting Defender does not return shows "Not available", never False or 0, and in `Set-CDSetting` an absent property never counts as confirmed.

`Set-CDThreatAction -Action Default` has no Defender value of its own: the level is cleared with `Remove-MpPreference -<Level>ThreatDefaultAction` and read back as 0; it asks like a lowering change. The Events tab SAC capture reads the whole Verbose log (including a capture from before a restart) for the pre-start check and for Save.
