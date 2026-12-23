# ConfigureDefender

A PowerShell module for managing Microsoft Defender configuration on Windows 10/11.

## Features

- View and toggle all 17 Attack Surface Reduction (ASR) rules
- Manage ASR, path, process, extension, and IP exclusions
- Manage Controlled Folder Access protected folders and allowed applications
- Configure Network Protection, cloud protection, and scanning settings
- Set default remediation actions per threat severity level
- View recent ASR, CFA, and Smart App Control (SAC) events from the Windows event logs, with a
  per-event block-details view (reason, SHA256, signing level, signer, reputation, SAC policy)
- View threat detection history
- WinForms GUI front-end - no PowerShell experience required
- Write operations routed through a persistent elevated NamedPipe server (single UAC prompt per session)
- Every change the module makes to Defender is recorded in the Application event log (source `ConfigureDefender`, events 4001-4009)
- Safety checks in the GUI: Rm Missing lists the entries and asks first; a broad exclusion (a whole drive or share, a core system folder, a wide wildcard, an executable or script file type, a general interpreter or shell) asks first, and the elevated server refuses it unless `-AllowBroad` is given and then asks Yes / No itself (default No), as it does before weakening a protection setting, a threat action or an ASR rule (off, Audit instead of Block, Allow or NoAction for a threat, a weaker or removed ASR rule: one box per request listing all of them, No applies none; a narrow exclusion, an allowed application or removing a protected folder does not ask); every change is read back from Defender before it is reported as done

## Requirements

- Windows 10 / Windows 11
- Windows PowerShell 5.1
- [NamedPipe module v0.22](https://github.com/RG255/NamedPipe) (ConfigureDefender 0.6 is pinned to exactly this version)

## Installation

1. Install the NamedPipe module (required dependency).
2. Copy the `ConfigureDefender\0.6` folder to the all-users module folder, which only administrators can write to (NamedPipe refuses to start the elevated session from a folder that ordinary users can write to, such as Documents):
   ```
   C:\Program Files\WindowsPowerShell\Modules\ConfigureDefender\0.6\
   ```
3. Import and launch:
   ```powershell
   Import-Module ConfigureDefender
   Start-ConfigureDefenderGUI
   ```

## Usage

### GUI

```powershell
Import-Module ConfigureDefender
Start-ConfigureDefenderGUI
```

The GUI opens a tabbed window. The first admin operation triggers a single UAC prompt to start the elevated service; all subsequent operations in the same session reuse that connection.

### Command line

```powershell
Import-Module ConfigureDefender

# Read operations - no elevation needed
Get-CDASRRule
Get-CDNetworkProtection
Get-CDSetting
Get-CDEvent -Filter ASR -Since (Get-Date).AddDays(-7)

# Write operations - elevation required (triggers UAC once)
Open-CDPipeSession
$SRP = Get-CDSendRequestParam
$SRP.'Type' = 'FunctionCall'    # a call to one of the module's own functions: name + parameters as data
$SRP.'DataObject'.'Parameters' = @{ Name = 'EnableNetworkProtection'; Value = 1 }
$SRP.'DataObject' = 'Set-CDSetting' | Send-Request @SRP
Close-CDPipeSession
```

### Request policy

Elevated actions are sent to the elevated server as function calls (a function name plus parameters as data, never script text), and the module ships a `RequestPolicy.psd1` that lists the functions the server may call. It ships in `Mode = 'Enforce'`: a request outside the policy is refused and logged (event 4515, source `NamedPipe`) to the Application log. Switch it to `Audit` (log only, nothing blocked) to find out what a new action needs. The elevated session is refused (before any UAC prompt) if `RequestPolicy.psd1` is missing from the module folder. See "Request policy" in [Docs/USERGUIDE.md](Docs/USERGUIDE.md).

## Documentation

See [Docs/USERGUIDE.md](Docs/USERGUIDE.md) for the full function reference, architecture notes, GUI integration details, and troubleshooting guide.

## License

MIT - see [LICENSE](LICENSE).
