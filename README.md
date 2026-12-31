# ConfigureDefender

A PowerShell module for managing Microsoft Defender configuration on Windows 10/11.

## Features

- View and toggle all 19 Attack Surface Reduction (ASR) rules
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
- Windows PowerShell 5.1 or PowerShell 7+
- Tested on Windows 11 with Windows PowerShell 5.1, PowerShell 7.6.11 and PowerShell 7.7.1 (release 0.6.7)
- [NamedPipe module v0.22](https://github.com/RG255/NamedPipe) (ConfigureDefender 0.6 is pinned to exactly this version)

## Installation

First install [NamedPipe 0.22](https://github.com/RG255/NamedPipe#installation), in the same folder or folders: ConfigureDefender does not load without it.

Open PowerShell with **Run as administrator** and paste this. It installs the module for PowerShell 7 and Windows PowerShell 5.1; for
PowerShell 7 only, leave the second folder out of the `foreach` line.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $name = 'ConfigureDefender'; $release = '0.6.7'; $version = '0.6'
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Write-Warning 'Nothing was installed. Open PowerShell with "Run as administrator" and paste this again.'
        return
    }
    foreach ($root in 'C:\Program Files\PowerShell\Modules', 'C:\Program Files\WindowsPowerShell\Modules') {
        $dest = "$root\$name\$version"; $new = "$root\$name-new"; $old = "$root\$name-old"
        if ((Test-Path "$dest\$name.psd1") -and (Select-String "$dest\$name.psd1" -Pattern "^\s*Release\s*=\s*'$release'" -Quiet)) {
            "$dest already has release $release"; continue
        }
        foreach ($left in $new, $old) { if (Test-Path $left) { Remove-Item $left -Recurse -Force } }
        New-Item -ItemType Directory -Force $new, "$root\$name" | Out-Null
        Invoke-WebRequest "https://github.com/RG255/$name/archive/refs/tags/v$release.zip" -OutFile "$new\$name.zip" -UseBasicParsing
        Expand-Archive "$new\$name.zip" $new
        if (-not (Test-Path "$new\$name-$release\$name.psd1")) { throw "The download does not contain $name $release. Nothing was changed." }
        if (Test-Path $dest) { Move-Item $dest $old }
        Move-Item "$new\$name-$release" $dest
        foreach ($left in $new, $old) { if (Test-Path $left) { Remove-Item $left -Recurse -Force } }
        "$dest now has release $release"
    }
}
```

Then import and start it, from an ordinary window:

```powershell
Import-Module ConfigureDefender
Start-ConfigureDefenderGUI
```

**Which release is installed:** the folder is named after the module version (0.6), so ask for the release:

```powershell
Get-Module ConfigureDefender -ListAvailable | Select-Object Name, Version, @{ n = 'Release'; e = { $_.PrivateData.Release } }, ModuleBase
```

**Updating:** run the same command with the new release number. Release 0.6.8 replaces 0.6.7 in the `0.6` folder, so any changes you made to
files in that folder are lost. Open a new PowerShell window afterwards. A new main version, such as 0.7, is installed beside 0.6 and does not
replace it.

**Windows PowerShell 5.1** on a new PC blocks scripts ("running scripts is disabled on this system"). Run this once, as the user who will use the
module and not as administrator:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Why install it this way?

This module can run commands as administrator after you approve a UAC prompt. If its files were in a folder that ordinary programs can change, such as Documents or Downloads, a malicious program could alter them, and you would then be giving it administrator rights without knowing.

- **Program Files:** only administrators can change files there, so what you approve is what you installed. The elevated session refuses to start from a folder that a standard user can change.
- **Unpacked in place:** files unpacked in Downloads and then moved can keep permissions that let your own account change them.
- **Administrator rights once:** you need them to install or update. After that, use an ordinary PowerShell window, and UAC asks when it's needed.
- **A fixed list of allowed actions:** the elevated session runs only the functions named in `RequestPolicy.psd1` and refuses everything else, even after you approve UAC. That file is in the module folder, which is another reason why only administrators should be able to change it.

This protects the files after installation. It doesn't prove the download is trustworthy, so only install from this repository, and read the code first if you want to be sure.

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
To run the tests you need Pester 5: see [Running the Tests](Docs/USERGUIDE.md#running-the-tests).

## License

MIT - see [LICENSE](LICENSE).
