#requires -Version 5.0
Function Test-CDBroadExclusionPath
{
	<#
		.SYNOPSIS
		True when an exclusion covers far more than one program or folder: a whole drive or share, a core system folder, a wide
		wildcard, an executable or script file type, or a general interpreter or shell.

		.DESCRIPTION
		Internal helper behind the broad-exclusion rule. Set-CDExclusionPath, Set-CDASRExclusion, Set-CDExclusionExtension and
		Set-CDExclusionProcess REFUSE a broad entry when it is added unless -AllowBroad is given (through Assert-CDExclusionPath),
		and the Exclusions tab asks Yes / No before it sends one. Remove is never affected.

		-Kind Path (the default; also used for ASR exclusions). Environment variables are expanded, / is read as \, the
		\\?\ and \\.\ prefixes are removed and . / .. segments are resolved. The entry is broad when it is
		- empty, or a wildcard whose directory part is empty or broad (*, *.exe, C:\*\*.exe, C:\**, C:\Windows\*.dll);
		- a drive root in any form (C:, C:\, C:\*, \\?\C:\, \\?\Volume{guid}\);
		- a share root or a bare server (\\server\share, \\server, \\server\share\*);
		- on ANY drive: Windows, Windows\System32, Windows\SysWOW64, Program Files, Program Files (x86), ProgramData, Users;
		- on this computer: the folders named by %SystemRoot%, %ProgramFiles%, %ProgramFiles(x86)%, %ProgramData% and the
		  current user's profile.
		Folders below those (C:\Windows\Temp, C:\Users\Name\Downloads, C:\Temp\*.tmp, a named program folder) are NOT broad.

		-Kind Extension: an executable or script file type ($BroadExtensions below), with or without a leading dot or wildcard,
		or an empty, whitespace-only or wildcard-only extension.

		-Kind Process: a general interpreter or shell ($BroadProcesses below) by name or by any path, or a wildcard-only name.

		TO REVIEW OR CHANGE WHAT IS BROAD: edit the two lists at the top of this function (one name per entry, lower case,
		no dot, no wildcard). The folder rules are in the Path branch below.

		.PARAMETER Path
		The exclusion as typed (a path, an extension or a process name or path, depending on -Kind).

		.PARAMETER Kind
		Path (default), Extension, Process or IpAddress.

		.OUTPUTS
		System.Boolean
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[AllowEmptyString()][AllowNull()][string]$Path,
		[ValidateSet('Path', 'Extension', 'Process', 'IpAddress')][string]$Kind = 'Path'
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	# EDIT HERE: file types and programs treated as broad (lower case, no dot, no wildcard).
	$BroadExtensions = @('exe', 'dll', 'sys', 'scr', 'com', 'bat', 'cmd', 'ps1', 'psm1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'msi', 'msp', 'lnk', 'hta', 'cpl', 'jar')
	$BroadProcesses  = @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msiexec.exe', 'python.exe')

	try
	{
		if ([string]::IsNullOrWhiteSpace($Path)) { return ($Kind -ne 'Path') }

		if ($Kind -eq 'IpAddress')
		{
			$Ip = $Path.Trim(); $Prefix = $null
			if ($Ip -match '^(.+)/(\d{1,3})$') { $Ip = $Matches[1]; $Prefix = [int]$Matches[2] }
			$Addr = $null
			if (-not [System.Net.IPAddress]::TryParse($Ip, [ref]$Addr)) { return $true }   # not an address at all: never harmless
			if ($Addr.Equals([System.Net.IPAddress]::Any) -or $Addr.Equals([System.Net.IPAddress]::IPv6Any)) { return $true }
			if ($null -ne $Prefix) { return ($Prefix -lt $(if ($Addr.AddressFamily -eq 'InterNetwork') { 8 } else { 16 })) }
			return $false
		}

		if ($Kind -eq 'Extension')
		{
			$E = ($Path.Trim() -replace '^[\s*.]+', '').ToLowerInvariant()
			return ($E -eq '' -or $E -match '[*?]' -or $E -in $BroadExtensions)
		}
		if ($Kind -eq 'Process')
		{
			$Leaf = (($Path.Trim() -split '[\\/]') | Where-Object { $_ -ne '' } | Select-Object -Last 1)
			if (-not $Leaf) { return $false }
			# Any wildcard in the name is broad; the folder part (if any) is judged by the Path rules.
			if ($Leaf -match '[*?]') { return $true }
			$Sep = $Path.LastIndexOfAny([char[]]'\/')
			if ($Sep -gt 0 -and (Test-CDBroadExclusionPath -Path $Path.Substring(0, $Sep) -Kind Path)) { return $true }
			return ($Leaf.ToLowerInvariant() -in $BroadProcesses)
		}

		# --- Path ---
		$P = [Environment]::ExpandEnvironmentVariables($Path.Trim()) -replace '/', '\'
		if ($P -match '^\\\\\?\\UNC\\') { $P = '\\' + $P.Substring(8) }
		elseif ($P -match '^\\\\[?.]\\') { $P = $P.Substring(4) }
		$Lead = ''
		if ($P.StartsWith('\\')) { $Lead = '\\'; $P = $P.Substring(2) }
		$Seg = [System.Collections.Generic.List[string]]::new()
		foreach ($S in ($P -split '\\'))
		{
			if ($S -eq '' -or $S -eq '.') { continue }
			if ($S -eq '..') { if ($Seg.Count -gt 0) { $Seg.RemoveAt($Seg.Count - 1) }; continue }
			$Seg.Add($S)
		}

		$Wild = -1
		for ($i = 0; $i -lt $Seg.Count; $i++) { if ($Seg[$i] -match '[*?]') { $Wild = $i; break } }
		if ($Wild -eq 0 -or $Seg.Count -eq 0) { return $true }
		$Fixed = if ($Wild -gt 0) { $Seg.GetRange(0, $Wild) } else { $Seg }
		$Dir   = $Lead + ($Fixed -join '\')
		# A short (8.3) name such as PROGRA~1 hides the real folder: judge the long form too; one that cannot be resolved counts as broad.
		if ($Fixed | Where-Object { $_ -match '~\d' })
		{
			$LongDir = Get-CDLongPath -Path $Dir
			if (-not $LongDir) { return $true }
			if ($LongDir -ne $Dir -and (Test-CDBroadExclusionPath -Path $LongDir -Kind Path)) { return $true }
		}

		if ($Dir -match '^[A-Za-z]:$') { return $true }
		if ($Dir -match '^Volume\{[0-9A-Fa-f-]+\}$') { return $true }
		if ($Dir -match '^\\\\[^\\]+(\\[^\\]+)?$') { return $true }
		if ($Dir -match '^[A-Za-z]:\\(Users|Windows|Windows\\System32|Windows\\SysWOW64|Program Files|Program Files \(x86\)|ProgramData)$') { return $true }

		$Broad = [System.Collections.Generic.List[string]]::new()
		foreach ($Name in 'SystemRoot', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'USERPROFILE')
		{
			$Value = [Environment]::GetEnvironmentVariable($Name)
			if ($Value) { $Broad.Add($Value.TrimEnd('\')) }
		}
		if ($env:SystemRoot) { $Broad.Add((Join-Path -Path $env:SystemRoot -ChildPath 'System32')) }
		if ($env:SystemDrive) { $Broad.Add(($env:SystemDrive + '\Users')) }
		return ($Dir -in $Broad)
	}
	catch
	{
		Write-MyCatchAudit -Source 'Test-CDBroadExclusionPath: judging how broad an exclusion is' -ErrorRecord $_
		# Fail closed: when the judgement itself fails, treat the entry as broad.
		return $true
	}
}
