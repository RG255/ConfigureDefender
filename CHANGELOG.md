# Changelog

All notable changes to this project will be documented in this file.

## [0.6] - 2026-11-11

### Release 0.6.7 (2026-12-30)

- The manifest names the GitHub release (`PrivateData.Release`), because the folder keeps the module version.
- User guide: says what to install to run the tests: Pester 5, because the Pester 3.4.0 that comes with Windows cannot run them.
- README: one command installs or updates the module from the release zip, for PowerShell 7 and Windows PowerShell 5.1, and the reasons for installing it this way. `Tests\ReadmeInstall.Tests.ps1` runs that command on scratch folders. The requirements name PowerShell 7, and the versions it was tested on.

### Amended 2026-12-26 (found by the live check)

- The event for a rule selection that includes the Windows Server-only rule says "skipped" only when Defender really left that rule out. Windows 11 stores it, although it has no effect there.
- The Safe Mode rule says in its description that Safe Mode stays available from the Windows recovery screen. The rule stops commands such as `bcdedit` from starting it.
- `Start-ConfigureDefenderGUI` runs the window in its own process. Run in the console, its toolbars left Windows event listeners behind after it closed. A later command that showed a UAC prompt then stopped behind an error box, "Cannot access a disposed object ... SafeWaitHandle". The prompt still comes back when the window is closed.

### Amended 2026-12-25 (second review, findings 309-316)

- **309** Setting a threat action to `UserDefined` is checked as a possible lowering and asks first.
- **310** Select All on the ASR tab reports success when the rules were set.
- **311** The "Active" threat history says that threat details could not be read instead of showing none.
- **312** Folder protection mode 3 (disk changes only) counts as weaker than Enabled.
- **313** `Trace-SmartAppControl` sees that the event log still holds an earlier capture.
- **314** Removing several entries shows the reason when one of them fails.
- **315** Half-finished edits are shown in red.
- **316** The warning about a leftover auto-off task is shown.
- IP address exclusions work with PowerShell 7 on Windows 10. The Defender module shipped with Windows 10 does not know them; the copy that Microsoft keeps up to date (`ConfigDefender`) is loaded now when it is there.
- Tests: one test wrote real "NOT CONFIRMED: DisableRealtimeMonitoring" events (id 4001) to the event log. Defender itself was not changed. It no longer does.

### Amended 2026-12-23 (v0.6.6, review findings 27-35)

- **27** `Set-CDASRRule`: a failed read of the current rules audits and throws "Not changed: the current ASR rules could not be read." before any write; an unknown stored action number counts as "ask".
- **28** The confirmation box lists EVERY change (count in the first line) in a read-only word-wrapped scrolling text box; the question and advice sit outside it; No is default, Enter, Esc and timeout. Built by `New-CDConfirmForm`. Long exclusion paths use it too.
- **29** One event is always written once Defender accepted a command: `Write-CDUnconfirmedEvent` writes the same ID with "NOT CONFIRMED:" when the read-back fails (`Set-CDThreatAction` names the confirmed and unconfirmed levels). The GUI says "nothing was changed" only for refusals; other errors say the result is uncertain; edits describe a half-finished add/remove.
- **30** `Test-CDEntryMissing` uses `[IO.File]::GetAttributes`; only FileNotFound/DirectoryNotFound is "missing"; access denied is not missing and is not audited.
- **31** Threat status 107 is BlockedFailed (Failed filter and red colour); detection sources 6 and 10-14 show "Unknown (n)", 7 ELAM, 8 LocalAttestation, 9 RemoteAttestation. Status 8 and 106 labels are unverified.
- **32** `Get-CDRiskyChange` also asks for the five scanning switches, CloudBlockLevel, SubmitSamplesConsent and MAPSReporting 2 to 1 (only a real step down; unknown current asks). User guide list completed.
- **33** Settings: Tamper Protection and HideExclusionsFromLocalUsers read-only; unreturned settings show "Not available"; absent property is never confirmed; `Test-CDSettingMatch` is False on a comparison failure.
- **34** SAC capture across a restart: whole Verbose log read for the pre-start check and Save; blocks are taken from the earlier of last boot and the oldest allow.
- **35** `Trace-SmartAppControl` checks the channel first (ON: untouched and left ON; OFF with events: asks, `-ClearExisting` for unattended; unreadable: stops).
- **PowerShell 7 loads Microsoft's Defender module directly.** `Import-CDDefenderModule` (internal, run once when ConfigureDefender loads, so the GUI, its runspaces and the elevated server all get it) imports `System32\WindowsPowerShell\v1.0\Modules\Defender\Defender.psd1` with `-SkipEditionCheck` instead of the compatibility layer; a layer-loaded proxy is replaced, a direct load is kept, an unrelated module called Defender is left alone, and a failed load falls back to the layer with one catch-audit line and no error. Windows PowerShell 5.1 is unchanged. The request policy is not touched (the helper is not exported). Read-back and status code only cast values to numbers (byte and uint32 from the direct module are fine); nothing depends on deserialized objects or layer error text. Writing through the direct module is not yet live-tested.
- Smaller: `Set-CDThreatAction -Action Default` uses `Remove-MpPreference -<Level>ThreatDefaultAction` with read-back; short 8.3 names are judged by their long form (`Get-CDLongPath`, unresolvable = broad); ASR table has 19 rules (Safe Mode rule, server-only Webshell rule, ignored by AddAll read-back on a client); an edit that only adds a dot or final backslash says nothing needs changing; Get-CDEvent says "(audit)" or "(blocked)"; turning SAC logging off checks the watchdog task is gone.

### Amended 2026-12-23 (v0.6.6, external review of v0.6.5)

- **Integer values no longer skip the confirmation.** `Get-CDRiskyChange` reads the value the way Defender will (a number or numeric string is True when it is not zero; 1, 5, `[long]1`, `'1'` and `'True'` ask, 0 and `$false` do not) and fails closed when the value cannot be read.
- **Weakening a protection setting, a threat action or an ASR rule asks, once per request, before the first write.** (Not asked, by design: an exclusion that is not broad, an allowed application, removing a protected folder.) New internal `Confirm-CDLowering` shows one box listing each change (setting or rule name and GUID, old -> new); No or timeout leaves the whole request unchanged. Now covered: threat default action Allow / NoAction (`Set-CDThreatAction`), ASR rules set weaker or removed (`Set-CDASRRule`, including AddAll and RemoveAll), and Controlled Folder Access / Network Protection / PUA set to Audit (not only off). The current value is read first, so a change that does not lower anything (already off, Disabled to Audit, setting a value it already has) and every raising change stay silent. The elevated dialog is larger so a list fits.
- **No second request on a busy pipe.** The form is disabled before the settling loop, `Invoke-CDRequest` sets a busy flag (a second call is refused with "Another request ... is still running"), and the Smart App Control auto-off timer retries two seconds later when it finds the flag set.
- **The broad-exclusion box shows the resolved path** (`..` and `.` resolved, shortened in the middle when long; "as sent" is added when it differs), and "broad" is judged on both the path as sent and as resolved (`Resolve-CDPromptPath`).
- `Set-CDSetting` reads back with the same retrying check as the other setters (`Confirm-CDChange`, 4 tries); its Tamper Protection wording is unchanged but now starts "Not confirmed:" and is not audited as a fault.
- A refusal that arrives twice in the error dump is shown once in the status bar and its hover list: a wrapper of the form `Exception calling "Invoke" with "0" argument(s): "<inner>"` is dropped when `<inner>` is another message in the list (a wrapper whose inner text appears nowhere else is kept). Tested with the exact live dump text.
- **One box per request, for a whole selection.** `Set-CDASRRule -GUID` and `Set-CDThreatAction -Level` now take arrays; the ASR Rules and Threat Actions tabs send the whole selection as ONE request (before: one request and one box per row), so one box lists every lowering change, and if the answer is No, nothing is changed. RequestPolicy.psd1 is unchanged (it allows functions, not parameter shapes; still Enforce). Settings sends one setting per request; Controlled Folders add/remove loops are unchanged (they ask nothing).
- The ASR Rules and Threat Actions tabs show the reason after a refusal ("NOT applied, none of the N selected rule(s) was changed: ...") instead of only "0 set to Audit, 1 error(s)".
- `Start-ConfigureDefenderGUI` no longer lets "Write-MyCatchAudit is not recognized" hide a launch error: the audit helper is only called when it resolves, and the original error is rethrown.
- `Trace-SmartAppControl.ps1` builds the `runas` command line with proper quoting (white space, embedded quotes, a trailing backslash). The `runas /trustlevel` call itself is unchanged: the reported error 87 on some Windows 11 22H2 builds without `/machine:amd64` is unverified.
- Declined: reusing one worker runspace (a stale runspace after the session is replaced outweighs the small saving).

### Amended 2026-12-22 (dialog foreground, copy, console output)

- The elevated dialog is now brought to the front more reliably: before each GUI request the GUI lets pending focus changes settle (a closed GUI Yes / No box returns focus to the main form asynchronously) and calls AllowSetForegroundWindow for the server's PID (any process if the PID is not known); the dialog asks for the foreground, falls back to sharing the foreground window's input queue, and always flashes its taskbar button. Console callers that send requests themselves do not get the grant (the dialog still flashes the taskbar).
- Status bar copy: a visible "Copy" button at the right of the bar, plus right-click (on the bar and on the label) and double-click.
- The pipe session is opened with `NoExitOnError = $false`: an expected refusal ("Not added: ...") is returned to the caller and shown in the status bar, and is no longer echoed to the console as a multi-block error dump.

- Live check found that the elevated confirmation dialog never appeared and the GUI froze until it timed out (the change was refused, as designed). Cause (from the code, not seen live): the elevated server is started with a hidden window, and Windows applies that start-up window state to the first window the process shows, so the dialog was created hidden. Confirm-CDElevatedAction now consumes that first show on the not-yet-shown form, shows the dialog topmost, brings it to the front, checks it is visible, and answers No at once if it is not. The timeout is now 60 seconds (was 120).
- The GUI no longer freezes while a request waits: Invoke-CDRequest runs the send on a worker runspace and keeps pumping messages (the form is disabled meanwhile so no second request starts); after 2 seconds the status bar says to answer the administrator dialog. This covers every tab, because every elevated call goes through Invoke-CDRequest.
- The status bar text can be copied: right-click for "Copy status message" or "Copy full error list", or double-click to copy the message.
- Tests: GuiTamperMessage.Tests.ps1 now also points `$env:ProgramData` at a scratch folder.

### Amended 2026-12-22 (NamedPipe 0.22)

- Now requires NamedPipe 0.22 (was 0.21). The session options now carry `RequestPolicy = @{ RequirePolicyFile = $true }`: if `RequestPolicy.psd1` is missing the elevated server refuses every request (event 4516) instead of running unrestricted; the existing preflight in Open-CDPipeSession still refuses before the UAC prompt. Nothing this module sends is affected by the longer never-allow list (it sends function calls only, all `*-CD*` module functions), by `RedactPattern` bit 4 no longer running code (not used), by the `AllowUntrustedModulePath` registry gate (not used) or by the co-consumer rules (no co-consumers). Tests only: the suite points `$env:ProgramData` at a scratch folder so catch-audit writes can never reach the machine's real CatchAudit folder.

### Amended 2026-12-22

- Second external review (0.6.4 Code Review). (1) Threat action labels: Get-CDThreatAction used the wrong numbers; it now follows Microsoft's values (0 Default, 1 Clean, 2 Quarantine, 3 Remove, 6 Allow, 8 UserDefined, 9 NoAction, 10 Block) from one table (Get-CDThreatActionValue) shared with Set-CDThreatAction, so the GUI no longer shows Remove for Quarantine. `Default` is now a valid action. (2) Read-back: every Set-CD* function re-reads Defender after the change (Confirm-CDChange / Invoke-CDReadBack, 4 tries 250 ms apart) and writes its audit event and reports success only once the change is visible; if not, it says "Not confirmed:" and names Tamper Protection or Group Policy. The Threat Actions, ASR, Exclusions and Controlled Folders tabs now show what Defender reports after a change, not the requested value, and set their final status line after the refresh. (3) A process exclusion with a wildcard in the file name is broad; the folder part of a process path goes through the Path rules; the broad test now fails closed (any error counts as broad) for every kind. IP exclusions are validated on the server (must be an IP or CIDR) and 0.0.0.0/0, ::/0 and very wide ranges are broad; `Set-CDExclusionIpAddress` gained `-AllowBroad`. (4) Confirmation in the ELEVATED process: a topmost Yes / No dialog (default No, 60 s timeout counts as No) is shown by the server for a broad exclusion added with `-AllowBroad` and for turning protection off with Set-CDSetting / Set-CDControlledFolderAccess / Set-CDNetworkProtection (real-time, behavior monitoring, IOAV, script scanning, block at first seen, Tamper Protection off, MAPS, PUA, Controlled Folder Access, Network Protection set to 0). The GUI prompt stays, so the user answers twice; the elevated answer is the authoritative one. Without a desktop the answer is No. (5) The Set-CDCIVerbose watchdog task is created with `-AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable`. (6) `Get-CDThreatDetection`: category names follow Microsoft's MPTHREAT_CATEGORY table (values other than 0-15, 42, 46, 47, 50, 51 are from published documentation not re-checked on a live system), and a failed `Get-MpThreatDetection` read is reported instead of returning an empty list. (7) `InitialiseModule.psm1` takes the module name from the manifest beside it, not from the folder name. (8) Mode switches given as `$false` (`-Remove:$false`, `-Disable:$false`) are refused with "Not changed:" instead of running that action. (9) GUI: Events tab "Add as Exclusion" uses the same validation and broad prompt as the Exclusions tab; blocked Smart App Control rows are red again; path advice no longer suggests `%APPDATA%` (Defender expands variables as SYSTEM); Trace-SmartAppControl starts the app under test unelevated. README install step uses Program Files; ASR rule count is 17.

### Amended 2026-12-21

- Security review fixes. (1) A whitespace-only value is now refused on Add by every setter that takes text (Set-CDExclusionExtension, Set-CDExclusionProcess, Set-CDExclusionPath, Set-CDASRExclusion, Set-CDControlledFolder, Set-CDExclusionIpAddress), message starting "Not added:"; Remove is unchanged, and the broad-exclusion check no longer treats an empty or whitespace-only extension or process as harmless. (2) Open-CDPipeSession now refuses to open the elevated session, before any UAC prompt, when `RequestPolicy.psd1` is missing from the module folder: NamedPipe runs the server with no request policy in that case.
- A broad exclusion is now REFUSED on Add unless the new `-AllowBroad` switch is given (Set-CDExclusionPath, Set-CDASRExclusion, Set-CDExclusionExtension, Set-CDExclusionProcess; Remove is never blocked). The check is on the server side (Assert-CDExclusionPath), so a request that skips the GUI is refused too. The Exclusions tab still asks Yes / No (default No) and sends `-AllowBroad` only after Yes; the Yes / No question now also covers extensions and processes.
- "Broad" is wider (Test-CDBroadExclusionPath): the Users folder and system folders on any drive, share roots, wide wildcards (`*.exe`, `C:\*\*.exe`), a drive root in any form (`\\?\C:\`); executable and script file types as extension exclusions; general interpreters and shells as process exclusions. The full list is in the USERGUIDE ("Broad exclusions").
- Now requires NamedPipe 0.21 (was 0.20); no code change. `RequestPolicy.psd1` now ships in `Mode = 'Enforce'` (the 2026-12-18 entry below describes it as Audit): a request outside the policy is refused and logged (event 4515); README and USERGUIDE updated.

- Set-CDASRExclusion now validates the path when ADDING (empty or whitespace, < > " | or control characters, over 32767 characters), through one internal helper (Assert-CDExclusionPath) that Set-CDExclusionPath uses too. Remove is unchanged and works for any existing entry.
- Tests only: the NamedPipe pin test follows Modules\NamedPipe\LiveVersion.psd1, and the request-policy and real-session tests read or load a plain-file copy of RequestPolicy.psd1 (a OneDrive checkout makes the source a link, which NamedPipe refuses).

### Amended 2026-12-18

- Now requires NamedPipe 0.20 (was 0.19).
- Elevated actions are now function-call requests (NamedPipe 0.20): the GUI sends the name of a module function and its parameters as data instead of building a command string, so no value is ever parsed as PowerShell and nothing needs quoting. The helper `Invoke-CDRequest` (in `Scripts\GUI-Helpers.ps1`) does the sending; `Get-ExclCommand` became `Get-ExclRequest` and `ConvertTo-CDEscapedArg` is gone.
- New `RequestPolicy.psd1` in the module folder lists the 17 functions the elevated server may call and no script-text commands. It ships in `Mode = 'Audit'`: nothing is blocked, and a request outside the list writes a Warning (event 4514, source `NamedPipe`) to the Application log. See "Request policy" in `Docs\USERGUIDE.md` before changing it to `Enforce`.
- The elevated functions now check their own parameters: `Set-CDAllowedApplication`, `Set-CDASRExclusion`, `Set-CDControlledFolder` and `Set-CDExclusion*` refuse control characters and over-long values (255 characters for an extension, 128 for an IP address, 32767 otherwise); `Set-CDSetting` accepts only True, False or a whole number as a value; `Set-CDCIVerbose -WatchdogMinutes` is limited to 0 to 1440.
- An optional `PipeOptions.psd1` in a `ConfigureDefender` folder under the common application data folder can set `MaxMessageSize` (NamedPipe honours it only when the file is administrator-only). No file: NamedPipe's default.
- The standalone integration script now sends function calls, and its Network Protection and Controlled Folder Access round-trips go through `Set-CDSetting`, the path the Settings tab takes.

### Amended 2026-12-17

- Now requires NamedPipe 0.19 (was 0.18); no code change. NamedPipe 0.19 refuses to start an elevated server from a folder that is not admin-only: run the module from its installed location under Program Files (the normal case) and nothing changes. Running it from a source or synced folder with elevation is now refused before the UAC prompt.

### Amended 2026-12-01

- Amended 2026-12-01 (vendored files): function-trace `-Detail` text is kept on one line (control characters become a space).
- Re-vendored the shared functions: function trace: `-Option` 5, 6 and 7 also trace helper functions, new `Enable-MyFunctionTrace -Filter` (wildcards; cleared by `Disable-MyFunctionTrace`; a plain name also matches a function traced from a `begin` block, which the log shows as `Name<Begin>`), `-Option` values offered on Tab; loading the module no longer leaves VariableNotFound records in `$Error`; output-type declarations added.

### Amended 2026-11-30

- Re-vendored the shared CommonScripts set: the shared functions now carry the guarded function-trace stamp (or a `never traced` comment saying why not); no behaviour change while tracing is off.
- Function trace now covers the GUI: its functions write a trace line when tracing is on (through a new forwarder in `Scripts\GUI-Helpers.ps1`); per-row and keystroke-driven functions are left out.
- The status bar shows failures in red and successes in green (both bold); prompts and hints keep the normal colour. The colour comes from the message text (`Get-CDStatusKind` in `Scripts\GUI-Helpers.ps1`), so every existing message is covered.
- Help window: new History tab and Status bar sections (colours, the Tamper Protection refusal), a blank line before each bullet on the Events tab, and the help window's close handler no longer names a parameter `$Sender` (an automatic variable).
- The re-vendored catch-audit functions no longer leave VariableNotFound records in `$Error` when they create their globals.
- A setting change that does not stick now checks whether Tamper Protection is on. If so, `Set-CDSetting` says so plainly (Tamper Protection is blocking this change, and where to turn it off) and does not record it as a fault; the Settings tab shows that sentence instead of the server's full error report. Otherwise the generic wording and the audit entry stay.
- Fixed: after `Start-ConfigureDefenderGUI` closed, the console was left without a working ConfigureDefender (`Enable-MyFunctionTrace` and others "not recognized"). The GUI script re-imports the module from inside it, and that import now uses `-Global`. New test `Tests\GuiModuleReload.Tests.ps1`.

### Amended 2026-11-26

- Added `LiveVersion.psd1` (states the live version; read only when no copy sits beside the version folders). The help of `Clear-MyFunctionTraceLog` shows in `Get-Help` again.

### Amended 2026-11-24

- Amended 2026-11-24: catch-audit set is safe under strict mode (the vendored catch-audit functions no longer throw on a global variable that was never set, so a module running under `Set-StrictMode -Version Latest` records and reads back entries; behaviour with strict mode off is unchanged).

- Declining the UAC prompt when the GUI opens its elevated session (`Open-CDPipeSession`) is no longer written to the catch-audit log, because it is an expected user choice, not an error. The error and its message still reach the caller as before; any other failure to start the session is still audited.
- Refreshed the shared helper scripts from the common source (the catch-audit spill handling and `Invoke-FileManagement`). No change to the public functions.
- Re-vendored the shared catch-audit set: a spilled entry no longer warns, `Get-MyCatchAuditLog` and `Show-MyCatchAuditSummary` gained `-ImportSpill` (an opt-in, asked-once elevated import of waiting spill entries), and the elevation and admin-path helpers it needs are now loaded from `FunctionsWindows\vendored`. The new helpers are internal; the exported functions are unchanged.

### Changed

- Now requires NamedPipe 0.18 (was 0.17). The public functions are unchanged; 0.18 adds checks on the pipe between the GUI and the
  elevated server (see the NamedPipe CHANGELOG). Use NamedPipe 0.18 and ConfigureDefender 0.6 together.
- **Rm Missing** (Controlled Folders tab, Allowed Apps panel) now refreshes the list, shows the entries it would remove and asks
  Yes / No (default No) before removing anything. It removes only the confirmed entries, one by one. Before, it removed every
  entry that the elevated server could not find, with no list and no question.
- An entry now counts as **missing** only when it is a path on a fixed local drive that is ready and the file is not there. Entries on
  mapped network drives, UNC shares, removable or detached drives (USB, VHD) and entries with no drive letter are never listed as
  missing and never removed by `Set-CDAllowedApplication -RemoveMissing`. This also affects the red "Missing" status in the list and
  `Get-CDAllowedApplication -CheckMissing`.
- `Set-CDSetting -Name` accepts only the 24 settings the Settings tab offers (the names `Get-CDSetting` returns). Any other name is
  rejected before anything is sent to Defender. Callers that passed other preference names to `Set-CDSetting` must use
  `Set-MpPreference` directly.
- `Set-CDSetting`: if the value read back after a change cannot be compared with the requested value, the call now fails with
  "could not be confirmed" instead of reporting success.
- **Allowed applications are validated when added.** An allowed application must be one existing executable file. `Set-CDAllowedApplication -Add` now refuses (terminating error, nothing sent to Defender) an empty value, a wildcard, a control character, a path that is not absolute, a drive root or bare share, a folder, and a file that is certainly absent from a fixed local drive. A path the elevated session cannot check (network path, mapped or detached drive, unexpandable variable) or an existing file that is not .exe, .com or .scr is refused unless the new `-Force` switch is given. `-Remove` is never validated, so a stale, odd or folder entry can always be removed. The Allowed Apps Add and Edit dialogs and the Events tab "Add Allowed Application" check the same rules first in the GUI session (which sees the user's mapped and removable drives), explain a refusal, and ask Yes / No (default No) for the unverifiable and non-executable cases. Before, any text, including a drive root, was accepted. The Add dialog no longer advertises wildcards.
- A path exclusion of more than 260 characters can now be added (limit 32767, the Windows extended-path maximum).
  Before, a long entry already in the list could be removed but not added again.
- `Set-CDCIVerbose` (Smart App Control allow logging) registers its auto-off task **before** it switches the channel on, and removes
  the task again if the switch-on fails. If the task cannot be registered the channel is not enabled. The task now runs
  `powershell.exe`, `wevtutil.exe` and `schtasks.exe` by their full System32 paths.
- The module loader no longer clears the caller's `$Error` list when the module is imported.
- A variable that cannot be created at import now stops the import with a clear error (naming the module, the variable and the reason) instead of leaving the module half-loaded.

### Added

- **Application event log entries** for every change the module makes to Defender, not only `Set-CDSetting`. Source
  `ConfigureDefender`, Information level, with the names or paths involved and nothing else: 4002 exclusion added or removed (path,
  process, extension, IP address, ASR-only), 4003 ASR rule changed or removed, 4004 Controlled Folder Access mode, 4005 allowed
  application added or removed (each removed "missing" entry is its own event), 4006 protected folder added or removed, 4007 Network
  Protection mode, 4008 threat default action, 4009 Smart App Control allow logging on or off. 4001 (setting changed) is as before.
  An event is written only after the change succeeded.
- **Broad exclusion warning.** An exclusion path that covers a whole drive or a core folder (a drive root, a bare `*`, the Windows
  folder and its System32 folder, Program Files, Program Files (x86), ProgramData, the Users folder, the current user's profile
  folder) is still accepted, but the Exclusions tab asks Yes / No (default No) first, `Set-CDExclusionPath` and `Set-CDASRExclusion` write
  a warning, and the event log entry is marked `(BROAD path)`.
- The test suite (296 tests) also checks that a run leaves the catch-audit spill folder and the Application event log untouched.
  `Tests\ConfigureDefender.IntegrationTests.ps1` now says in its header that it is a standalone script, not a Pester file.

## [0.5] - 2026-11-04

Everything below, up to the [0.4] heading, was made after the published `v0.4` tag (commit 95586e2, 2026-09-21). The module version is
now 0.5 so that the tag, the manifest and the version folder agree; the code is the same as the last 0.4 build.

### Fixed (2026-11-08, shared utilities)

- Catch-audit log: errors raised from string-compiled code (no script name) are no longer silently dropped; the triage no longer deletes entries that arrive while it is prompting; clearing the log twice in one second no longer overwrites the first archive.
- `Invoke-FileManagement` (log retention): the keep-N rule no longer keeps one too many and now picks the oldest by date, and the size rule can no longer loop forever on a locked old file.

### Added (2026-11-08)

- Catch-audit spill file: entries a non-elevated session cannot persist are saved to `C:\ProgramData\CatchAudit\Spill` and imported by an elevated reader or deploy (Origin=Spill).
- 2026-11-08: Fixed: `Protect-MyFunctionTraceFolder -Check` wrongly reported the function-trace folder as locked down when Users had an inheritable allow (or any allow wider than list + add a file); it now reports it as NOT locked down. Applying it was never affected.

### Fixed (2026-11-06)

- The test suite no longer moves the machine's real persisted catch-audit log to an archive. One test cleared the log with
  `Clear-MyCatchAuditLog`, which archives the real file; it now clears only the in-memory list. A new final test fails if the
  persisted log's hash changed during the run. The suite is 210 tests, and is unchanged for users of the module.

### Changed (2026-11-04)

- Now requires NamedPipe 0.17 (was 0.16). No code change: 0.17 adds an integrity check to every pipe line (see the NamedPipe CHANGELOG) and
  the public functions are unchanged.

### Changed (2026-10-18)

- The Exclusions tab is built from one table. It carried five copies of the same view, refresh, add, edit and remove code (about
  600 lines); the five categories (ASR, Paths, Extensions, Processes, IPs) are now rows in a table and the logic is written
  once (about 250 lines plus shared helpers), so a fix or a new category is made in one place. Behaviour is unchanged apart from
  the fixes below. A runnable smoke test (`Tests\ConfigureDefender.ExclusionsTabSmokeTest.ps1`) drives the real tab script in an
  invisible form with the server calls stubbed.
- `Get-CDSetting` and `Get-CDThreatAction` are data-driven (one row per setting / severity level instead of 24 and 5 copies of
  an object literal). The objects they return were compared field by field with the previous version on real data and are
  identical.
- The GUI no longer hardcodes the module version. It imports the module that sits next to it and takes the window title from
  what it loaded, so a version branch needs nothing changed there.

- The busy-cursor code that nine load handlers each repeated (status text, busy flag, repaint; and the matching reset in a
  `finally`) is now two shared helpers, `Enter-GuiBusy` and `Exit-GuiBusy`. The handlers keep their own try/catch/finally.
  Tests fail if a handler enters without leaving, leaves outside a `finally`, or goes back to setting the flag itself.

### Fixed (2026-10-18)

- The Exclusions list, the History list and the events grid could stay frozen (no repainting) if any row raised an error while the
  list was being filled, because the update was never ended. The update is now always ended.
- Dialogs, file and folder pickers, the Help window and the main window were never disposed. They are now.
- A filter box that contained `[` raised a wildcard error, and `*` or `?` typed into one acted as a wildcard. Typed filters now
  match literally and ignore case.
- The Allowed Applications list tested every path on disk again on every keystroke in the filter box, which could freeze the
  window for a disconnected network drive. Existence is now worked out once per refresh.
- The ASR tab: a rule that is configured on the machine but is not in the module's list (set by policy, a newer Windows build or
  another tool) was invisible and could not be changed; it is now listed as an unknown rule. Rule lookup no longer rebuilds a
  list for every rule. Choosing an action with the "nothing configured" row selected no longer sends that row to the elevated
  server; the GUID is quoted like every other value, and `Set-CDASRRule` refuses anything that is not a GUID. Adding or removing
  all rules is one call instead of one per rule.
- A failed load of an empty exclusion list left the status bar on "Loading..."; it now says how many entries were loaded.
- Choosing "Custom Date..." on the History tab asked for the date again on every refresh, filter change and tab visit. It asks
  once and again only when the "since" choice is changed.
- When an operation failed the status bar said "Check logs" without saying where; it now names the log file.
- Two refresh handlers left the busy mouse cursor showing after they finished.
- The tab comments were numbered out of order; they now run 1 to 7.
- Module start-up: when a file failed to load, the report named the OLDEST error in the session (often unrelated) instead of the
  one that actually happened, and could itself fail while reporting. It now names the real file, line and statement. A function
  file that did not define its function is a visible warning instead of a message that does not show in non-interactive hosts, a
  variable that fails to create now stops the import instead of leaving a half-initialised module, and an unused routine that
  referred to variables that do not exist was removed.

### Added (2026-10-17)

- Vendored `Write-MyLog`. The vendored `Invoke-FileManagement` calls it when a log level above 0 is requested, and
  nothing in the module supplied it. Nothing passes a log level today, so this closes a latent gap rather than a live
  defect. Internal only; not exported.

### Fixed (2026-10-17)

- Values typed into the GUI (paths, process names, extensions, IP addresses) are now quoted safely before they are
  sent to the elevated server. Only the plain apostrophe was escaped before; PowerShell also treats the curly single
  quotes (U+2018, U+2019, U+201A, U+201B) as quotes, so a path containing one broke the command. A shared helper now
  escapes all of them and refuses control characters.
- Editing a Boolean setting from the Settings tab sent the text `` `$true `` / `` `$false `` and failed. It now sends a
  real `$true` / `$false`, and `Set-CDSetting` also accepts those words as text and converts them.
- `Set-CDSetting` now stops on a Defender error (it could report success after a non-terminating failure) and writes
  its Application event log entry through the .NET EventLog class. `Write-EventLog` does not exist in PowerShell 7
  and the `ConfigureDefender` event source was never registered, so the entry was not being written on either host.
  The source is now registered on first use, from the elevated server.
- The "turn Smart App Control allow logging off when the GUI closes" step could never run, because the main window
  closed the elevated session first. The session is now closed after every other close handler has finished.
- Editing an exclusion, allowed application or protected entry now adds the new value before removing the old one, so
  a failed add leaves the original in place instead of losing it. The list is refreshed either way.
- A setting change that Defender silently ignored was reported as a success. With Tamper Protection on (or a policy in
  force) `Set-MpPreference` returns without an error and leaves the value alone, so `Set-CDSetting` wrote its audit entry
  and the Settings tab showed the value that had been typed. `Set-CDSetting` now reads the value back and fails with a
  clear message when it did not change, and the Settings tab re-reads every setting from Defender after each edit
  (success or failure) and says whether the change was confirmed or NOT applied.
- UNC paths (`\\server\share\...`) are now allowed as path exclusions. `Set-CDExclusionPath` used to refuse them while the
  GUI said they were valid, and its check ran on Remove as well, so a UNC entry already in the list could never be taken
  out. The path is now checked on Add only, and the rule that let `<` through whenever the path also contained `*` is
  gone. The Browse buttons use the same rule as typed input (they had a third, stricter rule and reported a rejection
  where nobody could see it).
- `-RemoveMissing`, `-CheckMissing` and the Allowed Applications tab now share one cautious "is this path really gone"
  rule. `Test-Path -Path` read `[` and `]` in a folder name as a wildcard, so a working entry such as
  `C:\Apps\Tool[1]\tool.exe` looked missing and `-RemoveMissing` removed it. The path is now tested literally,
  environment variables are expanded first, and wildcard entries, unexpandable variables and any error count as not
  missing, so doubt never deletes an entry.
- The setting edit dialog no longer preselects its first choice when the live value is not one of the choices. Controlled
  Folder Access can be 3 or 4 (Block / Audit Disk Modification), which the list does not offer, so pressing OK wrote 0
  (Disabled). It now selects nothing, says so, and OK with no choice changes nothing.
- Turning Smart App Control allow logging off by hand, or at the start-up prompt, said "OFF" without checking the result
  of the request, so a failed disable looked like success while the high-volume channel kept logging. Both now check the
  result, keep the toggle showing ON and warn when it failed (the auto-off timer already did).
- The Smart App Control auto-off timer outlived its window. A Windows Forms timer keeps running after the form that
  created it closes, so a timer left running from one GUI session fired later inside the NEXT session started from the same
  console and showed the "Unhandled exception - You cannot call a method on a null-valued expression" dialog. Closing the
  window now stops and disposes the timer, the tick handler can no longer throw into Windows Forms (any failure is shown on the
  status bar and written to the catch audit), and it now checks that the disable really worked. The status bar's text
  summariser is guarded the same way.
- Turning Smart App Control allow logging on or off wrote two entries to the catch audit every time. The CodeIntegrity
  Verbose channel only ever allows its default (Retain) mode and always refuses Circular ("The parameter is incorrect."),
  and the code deliberately tries that change anyway in case a future build allows it. That known refusal is no longer
  recorded; any other failure at those two steps still is.
- The Allowed Applications list failed with "The term 'Test-CDEntryMissing' is not recognized". The GUI removes and re-imports
  the module as its first step, after which it can see only the module's exported functions, but it called two internal ones:
  `Test-CDEntryMissing` and `Write-MyCatchAudit`. The latter was called from seven `catch` blocks in the GUI scripts (one old,
  six new), where a failing audit call would itself have raised the same error. The GUI now defines forwarders with the same
  names that call into the module, so the call sites are unchanged, and a test fails if any GUI script calls an internal
  function that has no forwarder.
- Event messages were mangled before they were parsed. `Get-CDEvent` turned each Defender event message into bytes and back with
  `[string]::New(bytes)`, which does not decode UTF-8, so any non-ASCII character in a path came out as the wrong characters
  (`José` became `JosÃ©`). The corrupted path then pre-filled the "Add as Exclusion" dialog, so the exclusion could have been
  created for a path that does not exist. A missing message also threw. The message is now used as the text it already is.
- `Get-CDEvent` read every event in a log and filtered afterwards, and hid read failures. The event IDs and start time now go
  into the query itself (ASR/CFA reads went from about 2.2 s to about 0.05 s on a real log; the CodeIntegrity Verbose channel,
  up to 128 MB, is no longer read end to end). "No events matched" and "that log does not exist" still give an empty list, but
  a real failure such as access denied is now an error, so the GUI's own error handling for a failed read can finally run
  instead of showing an empty list. Results were checked identical to the previous version on a real machine.
- A failed request could make the GUI unusable. The server returns its whole error history as text (thousands of
  characters over a hundred lines or more); 34 places put that straight into the status bar, and the auto-sizing
  status strip grew taller than the window and covered everything. The status bar now always shows a one-line summary
  (the caller's message plus the real cause) followed by "[hover here for the full error list]", and the hover tooltip
  lists every error message in the dump, numbered, without the stack traces (the full dump stays in the console).
- `Open-CDPipeSession` now closes a stale or wedged session (force-stopping its server) before it starts a
  replacement, instead of leaving the old elevated server running with no way to reach it.

### Changed (2026-10-12)

- Now requires NamedPipe 0.16 (was 0.15). 0.16 can start the hidden elevated server from Windows PowerShell 5.1
  (0.15 could not, because `Start-Process -WhatIf` does not exist there) and lets a hung request be cancelled from
  the non-elevated client.

### Fixed (2026-10-12)

- Closing the GUI (or `Close-CDPipeSession`) left the hidden elevated NamedPipe server running. The session health
  check was given the wrong object (the whole server/client parameter set instead of its `PipeInfo`), so it always
  reported "not connected" and no exit request was ever sent. `Close-CDPipeSession` now passes the right object and,
  when the normal exit cannot be delivered, force-stops the server (NamedPipe 0.16 `Stop-PipeSession -Force`).
- `Open-CDPipeSession` had the same wrong object in its "healthy session already exists" check, so it never reused a
  session and started a new elevated server on every call. It now reuses a healthy session.
- The GUI window title showed v0.3; it now shows v0.4.

### Fixed (2026-09-21)

- `Get-CDThreatDetection` threw for any Defender threat ID above 2,147,483,647 (for example 2147725502), because it
  cast the ID to a 32-bit `[int]`. The whole detection list was lost and the failure only showed up in the catch
  audit. It now uses `[Int64]`. Regression tests added.

## [0.4] - 2026-09-12

### Added (2026-09-20 follow-up)

- Function-trace facility (`Enable-MyFunctionTrace -Option 1-3`, `Disable-MyFunctionTrace`,
  `Clear-MyFunctionTraceLog`, `Clear-MyFunctionTraceArchive`), vendored. Per-window trace files under
  `C:\ProgramData\FunctionTrace`; `-Option` is required.
- Catch-audit housekeeping (`Clear-MyCatchAuditArchive`).
- Now requires NamedPipe 0.15 (was 0.14).
- `Protect-MyFunctionTraceFolder` (2026-09-21): locks the trace-log folder so other local users cannot read your
  logs (`-Check` reports without elevation). `Enable-MyFunctionTrace` warns once when the folder is not locked
  down; `$env:MyFunctionTraceNoAclWarning = '1'` silences it.

### Removed (2026-09-21)

- The "ConfigureDefender loaded. To use run: Start-ConfigureDefenderGUI" banner printed on import. Several
  modules export the same trace commands, so typing e.g. `Enable-MyFunctionTrace` could auto-load this
  module as a side effect and show an unrelated message. Run `Start-ConfigureDefenderGUI` to use the module.

### Changed (BREAKING)

- 13 exported `Get-CD*` accessors renamed to singular nouns, matching their existing `Set-CD*`
  siblings' naming exactly (PSScriptAnalyzer `PSUseSingularNouns` cleanup):
  `Get-CDASRRules` -> `Get-CDASRRule`, `Get-CDEvents` -> `Get-CDEvent`,
  `Get-CDControlledFolders` -> `Get-CDControlledFolder`, `Get-CDASRExclusions` -> `Get-CDASRExclusion`,
  `Get-CDExclusionProcesses` -> `Get-CDExclusionProcess`, `Get-CDExclusionPaths` -> `Get-CDExclusionPath`,
  `Get-CDExclusionExtensions` -> `Get-CDExclusionExtension`,
  `Get-CDExclusionIpAddresses` -> `Get-CDExclusionIpAddress`,
  `Get-CDAllowedApplications` -> `Get-CDAllowedApplication`, `Get-CDSettings` -> `Get-CDSetting`,
  `Get-CDThreatActions` -> `Get-CDThreatAction`, `Get-CDThreatDetections` -> `Get-CDThreatDetection`,
  `Get-CDSendRequestParams` -> `Get-CDSendRequestParam`. No compatibility aliases are provided for
  the old names - there is no known external usage of this module (confirmed via GitHub: 0 stars, 0
  forks, 0 subscribers, 0 releases as of this version).

### Fixed

- PSScriptAnalyzer cleanup: trailing whitespace stripped repo-tooling-wide (not module-specific);
  added a `PSScriptAnalyzerSettings.psd1` so a fresh clone's own `Invoke-ScriptAnalyzer -Recurse` run
  no longer reports parser noise (`TypeNotFound` et al) or the deliberate `Write-Host` console-output
  style as findings; added inline `SuppressMessageAttribute` justifications for the deliberate
  `PSAvoidGlobalVars` (process-wide catch-audit log / module-load-banner flag) and
  `PSUseShouldProcessForStateChangingFunctions` (the verb IS the purpose, for every `Set-CD*` function
  and the GUI's own view-refresh helpers) findings; added missing `[OutputType(...)]` declarations to
  `Get-CDSetting`, `Get-CDThreatAction`, and `Get-Psd1Data`.

## [0.3] - 2026-07-14

### Added

- Get-CDEvent: Smart App Control / App Control event support. Reads the Microsoft-Windows-CodeIntegrity/Operational log (event IDs 3077 block, 3076 audit, 3033/3034 signing-level, 3089 signature details, 3118 Defender/ISG reputation) in addition to the Defender ASR/CFA events. Events describing one load attempt are grouped by Correlation ActivityId into a single row; \Device\HarddiskVolumeN paths are converted to drive letters. New 'SAC' value for the -Filter parameter.
- Get-CDEvent: SAC rows now carry a Sha256 property (authenticode hash) and a Details ordered hashtable with the full forensic record - Process, File, SHA256, requested/validated signing level, signer/issuer, chains-to-trusted-root, cert validity, verification error, ISG reputation, the Defender cloud-reputation check outcome (requested / performed with HTTP code / satisfied from cache), threat name (when Defender named one), Defender status code, signing scenario, file user-writeable flag, SAC policy + GUID, and CI status. RuleInfo gives the short reason (e.g. "Blocked - unsigned", "Blocked - signed by <Publisher>, untrusted").
- GUI Tab 6 (Events): 'SAC' filter option and dark-red row coloring for Smart App Control events. New Details button (and row double-click) opens a SAC block-details dialog - a selectable, read-only text box with Copy All and Copy SHA256 buttons.
- Scripts\Trace-SmartAppControl.ps1: elevated diagnostic that briefly enables the (default-off) Microsoft-Windows-CodeIntegrity/Verbose channel, captures Code Integrity image-load decisions - ALLOWS as well as blocks - for a launched app or a manual repro window, then always disables the channel again in a finally block. Lets you compare why an app is allowed (validated signing level / reputation, event 3075) against why one fails (3077/3033). The Operational log only records blocks; allows live in the Verbose channel.
- Set-CDCIVerbose [admin]: enable/disable the CodeIntegrity/Verbose channel (SAC allow logging) via the elevated pipe.
- Get-CDEvent: new -Filter SAC-Allow value that reads SAC ALLOW decisions (event 3075 "...validated <Level> signing level", enriched by 3088 per-module policy test for Smartlocker / Defender-trust / policy) from the CodeIntegrity/Verbose channel (no elevation needed to read; works even after the channel is disabled again). Rows come back as EventType 'Smart App Control (allowed)', RuleInfo 'Allowed - validated <Level>'.
- GUI Tab 6 (Events): "Log SAC Allows" toggle enables the Verbose channel (single UAC via Set-CDCIVerbose over the pipe), runs a single-shot 60s timer, and auto-disables. Then the SAC-Allow filter shows the captured allows as green rows with full Details, so you can compare in the same grid why one app was allowed against why another was blocked. (The toggle went through a couple of iterations: the first wevtutil-based enable deadlocked the elevated pipe server - fixed by switching Set-CDCIVerbose to the in-process EventLogConfiguration API - and the auto-off is a plain single-shot timer with no per-second countdown / DoEvents / FormClosing hook, which had caused an earlier loop/hang.) Scripts\Trace-SmartAppControl.ps1 does the same standalone from an elevated console.

### Changed

- Dependency: bumped the required NamedPipe module from v0.9 to v0.12 (RequiredVersion in the manifest); all current active modules track NamedPipe 0.12.
- Open-CDPipeSession: the elevated server now loads the SAME ConfigureDefender version that is running (version + module path derived at runtime from the calling module) instead of a hardcoded version, so a module bump can no longer skew the server to older code. An explicit -ModuleVersion override loads that version by name (resolved from PSModulePath, Path left null); if the running version cannot be determined and no override is given it now throws a clear error rather than spawning a server with an unresolved version.

### Security

- Set-CDExclusionPath: path validation (ValidateScript) rejecting empty input, UNC paths, invalid characters, and paths over 260 chars.
- GUI: Test-ExclusionPath validates paths chosen via the Browse file/folder dialogs before they populate the exclusion field.
- Set-CDSetting: writes an Application event-log entry (source ConfigureDefender, event 4001) on every Defender setting change for auditing.
- GUI: Write-OperationError logs full error detail to a per-day temp log and shows only a sanitized "Operation failed" message on the status bar.
- Manifest: explicit FunctionsToExport / CmdletsToExport / AliasesToExport, with VariablesToExport = '*', so the module autoloads on first command use.

### Fixed

- GUI: the entry point (ConfigureDefenderGUI.ps1) still force-imported the module with -RequiredVersion 0.2, so the 0.3 tab scripts loaded but every function call resolved to the 0.2 module. Selecting the SAC event filter called the 0.2 Get-CDEvent, whose ValidateSet is All,ASR,CFA, throwing a parameter-validation error that surfaced as an empty Events list. Pinned to 0.3.
- GUI: the exclusion-dialog Browse buttons called a non-existent Validate-ExclusionPath function; corrected to Test-ExclusionPath (browsing for an exclusion file/folder no longer throws).
- GUI: main window title showed "v0.2"; corrected to "v0.3". Replaced em/en-dash mojibake left over from the 0.2 port with ASCII hyphens in the Help window title and two comments.

## [0.2] - 2026-06-28

### Added

- ASR rule table: added C0033C00 - Block use of copied or impersonated system tools (Preview rule, not yet in stable Windows 10 release)
- Get-CDThreatDetection - returns threat detection history with human-readable fields (joins Get-MpThreatDetection + Get-MpThreat); supports Filter (All/Active/Remediated/Failed) and Since (DateTime) parameters
- GUI Tab 7: History - view detection history with filter, date range, and collapsible Resources panel; color-coded by status (active/failed/remediated/allowed)

## [0.1] - 2026-03-15

### Initial public release

**Module**
- Get-CDASRRule - returns all 16 ASR rules with current action state
- Get-CDASRExclusion - returns ASR global exclusion paths
- Get-CDExclusionProcess - returns process exclusions
- Get-CDExclusionPath - returns path exclusions
- Get-CDExclusionExtension - returns extension exclusions
- Get-CDExclusionIpAddress - returns IP address exclusions
- Get-CDControlledFolder - returns CFA protected folders
- Get-CDAllowedApplication - returns CFA allowed applications
- Get-CDControlledFolderAccess - returns CFA enable state
- Get-CDNetworkProtection - returns Network Protection state
- Get-CDSetting - returns all configurable Defender settings as structured objects
- Get-CDThreatAction - returns default action per threat severity level
- Get-CDEvent - returns ASR and CFA events from the Windows event log
- Set-CDASRRule - add, change, or remove ASR rule actions
- Set-CDASRExclusion - add or remove ASR exclusion paths
- Set-CDExclusionProcess - add or remove process exclusions
- Set-CDExclusionPath - add or remove path exclusions
- Set-CDExclusionExtension - add or remove extension exclusions
- Set-CDExclusionIpAddress - add or remove IP exclusions
- Set-CDControlledFolder - add or remove CFA protected folders
- Set-CDAllowedApplication - add, remove, or clean up CFA allowed apps
- Set-CDControlledFolderAccess - enable, audit, or disable CFA
- Set-CDNetworkProtection - enable, audit, or disable Network Protection
- Set-CDSetting - set any Defender preference setting by name
- Set-CDThreatAction - set default action per threat severity level
- Open-CDPipeSession / Close-CDPipeSession - manage the elevated NamedPipe server
- Get-CDSendRequestParam - exported accessor for the pipe session handle
- Start-ConfigureDefenderGUI - launch the WinForms GUI

**GUI**
- Tab 1: ASR Rules - view/toggle all 16 rules; collapsible ASR Exclusions panel
- Tab 2: Exclusions - unified tab with ASR / Processes / Paths / Extensions / IPs categories
- Tab 3: Controlled Folders - manage protected folders; collapsible Allowed Apps panel
- Tab 4: Settings - view and double-click edit all configurable settings
- Tab 5: Threat Actions - set default action per severity level
- Tab 6: Events - view recent ASR and CFA events with filter and date range controls; Add as Exclusion button
- Single UAC prompt per session via persistent NamedPipe elevated server
- Help window accessible from status bar
