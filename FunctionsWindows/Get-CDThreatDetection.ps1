#requires -Version 5.0
Function Get-CDThreatDetection
{
	<#
		.SYNOPSIS
		Returns Defender threat detection history with human-readable fields.

		.DESCRIPTION
		Joins Get-MpThreatDetection with Get-MpThreat to resolve ThreatID to name,
		severity, and category. All numeric status/action/source fields are translated
		to descriptive strings. No elevation required.

		.PARAMETER Since
		Only return detections on or after this date. Defaults to all history.

		.PARAMETER Filter
		Limits results by remediation outcome:
		  All        - all detections (default)
		  Active     - threats currently marked as active
		  Remediated - successfully cleaned, quarantined, or removed
		  Failed     - remediation was attempted but failed
	#>
	[CmdletBinding()]
	param
	(
		[DateTime]$Since,

		[ValidateSet('All', 'Active', 'Remediated', 'Failed')]
		[string]$Filter = 'All'
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$SeverityMap = @{
			0 = 'Unknown'; 1 = 'Low'; 2 = 'Moderate'; 4 = 'High'; 5 = 'Severe'
		}

		$CategoryMap = @{
			# Microsoft's MPTHREAT_CATEGORY values
			0  = 'Invalid';              1  = 'Adware';               2  = 'Spyware';             3  = 'PasswordStealer'
			4  = 'TrojanDownloader';     5  = 'Worm';                 6  = 'Backdoor';            7  = 'RemoteAccessTrojan'
			8  = 'Trojan';               9  = 'EmailFlooder';         10 = 'Keylogger';           11 = 'Dialer'
			12 = 'MonitoringSoftware';   13 = 'BrowserModifier';      14 = 'Cookie';              15 = 'BrowserPlugin'
			16 = 'AolExploit';           17 = 'Nuker';                18 = 'SecurityDisabler';    19 = 'JokeProgram'
			20 = 'HostileActiveXControl'; 21 = 'SoftwareBundler';     22 = 'StealthNotifier';     23 = 'SettingsModifier'
			24 = 'Toolbar';              25 = 'RemoteControlSoftware'; 26 = 'TrojanFtp';          27 = 'PotentiallyUnwantedSoftware'
			28 = 'IcqExploit';           29 = 'TrojanTelnet';         30 = 'Exploit';             31 = 'FilesharingProgram'
			32 = 'MalwareCreationTool';  33 = 'RemoteControlSoftware'; 34 = 'Tool';               36 = 'TrojanDenialOfService'
			37 = 'TrojanDropper';        38 = 'TrojanMassMailer';     39 = 'TrojanMonitoringSoftware'; 40 = 'TrojanProxy'
			42 = 'Virus';                43 = 'Known';                44 = 'Unknown';             45 = 'SPP'
			46 = 'Behavior';             47 = 'Vulnerability';        48 = 'Policy';              49 = 'EnterpriseUnwantedSoftware'
			50 = 'Ransom';               51 = 'AsrRule'
		}

		$SourceMap = @{
			# Microsoft's MSFT_MpThreatDetection DetectionSourceTypeID list; a value not listed there is shown as Unknown (n).
			0 = 'Unknown';  1 = 'User';  2 = 'System';  3 = 'RealTime';  4 = 'IOAV';  5 = 'NIS'
			7 = 'ELAM';  8 = 'LocalAttestation';  9 = 'RemoteAttestation'
		}

		$StatusMap = @{
			0   = 'Unknown';          1   = 'Detected';           2   = 'Cleaned'
			3   = 'Quarantined';      4   = 'Removed';            5   = 'Allowed'
			6   = 'Blocked';          8   = 'BlockedPreExecution'; 102 = 'QuarantineFailed'
			103 = 'RemoveFailed';     104 = 'AllowFailed';        105 = 'Abandoned'
			106 = 'NoActionNeeded';   107 = 'BlockedFailed'
		}

		$ActionMap = @{
			1 = 'Clean'; 2 = 'Quarantine'; 3 = 'Remove'
			6 = 'Allow'; 8 = 'UserDefined'; 9 = 'NoAction'; 10 = 'Block'
		}

		$ExecMap = @{
			0 = 'Unknown'; 1 = 'Blocked'; 2 = 'Allowed'; 3 = 'Executing'; 4 = 'NotExecuting'
		}

		# Build lookup from Get-MpThreat - name, severity, category per ThreatID
		$ThreatInfo = @{}
		$ThreatsFailed = ''
		try { $Threats = @(Get-MpThreat -ErrorAction Stop) }
		catch { $Threats = @(); $ThreatsFailed = $_.Exception.Message; Write-Warning ('Threat details could not be read, so detections show their ID only and it is not known which are active: ' + $ThreatsFailed); Write-MyCatchAudit -Source 'Get-CDThreatDetection: reading threat names' -ErrorRecord $_ }
		$Threats | ForEach-Object {
			# [Int64], not [int]: Defender threat IDs are unsigned 32-bit and routinely exceed [int]::MaxValue
			# (e.g. 2147725502), so an [int] cast threw and lost the whole detection list.
			$ThreatInfo[[Int64]$_.ThreatID] = $_
		}

		# A failed read must not look like "no detections": let it throw (the catch below audits it and the GUI shows the error).
		$Detections = @(Get-MpThreatDetection -ErrorAction Stop)

		if ($Since)
		{ $Detections = $Detections | Where-Object { $_.InitialDetectionTime -ge $Since } }

		$Detections = $Detections | ForEach-Object {
			$TID    = [Int64]$_.ThreatID
			$Info   = $ThreatInfo[$TID]
			$Sid    = [int]$_.ThreatStatusID
			$AId    = [int]$_.CleaningActionID
			$SrcId  = [int]$_.DetectionSourceTypeID
			$EId    = [int]$_.CurrentThreatExecutionStatusID

			[PSCustomObject]@{
				Detected      = if ($_.InitialDetectionTime) { $_.InitialDetectionTime } else { $_.LastThreatStatusChangeTime }
				ThreatName    = if ($Info) { $Info.ThreatName } else { "Unknown (ID $TID)" }
				Severity      = if ($Info -and $SeverityMap.ContainsKey([int]$Info.SeverityID))  { $SeverityMap[[int]$Info.SeverityID]  } else { 'Unknown' }
				Category      = if ($Info -and $CategoryMap.ContainsKey([int]$Info.CategoryID))  { $CategoryMap[[int]$Info.CategoryID]  } else { 'Unknown' }
				IsActive      = if ($Info) { [bool]$Info.IsActive } else { $null }   # $null = not known
				Status        = if ($StatusMap.ContainsKey($Sid))   { $StatusMap[$Sid]   } else { "Unknown ($Sid)" }
				Action        = if ($ActionMap.ContainsKey($AId))   { $ActionMap[$AId]   } else { "Unknown ($AId)" }
				ActionSuccess = $_.ActionSuccess
				Source        = if ($SourceMap.ContainsKey($SrcId)) { $SourceMap[$SrcId] } else { "Unknown ($SrcId)" }
				Execution     = if ($ExecMap.ContainsKey($EId))     { $ExecMap[$EId]     } else { "Unknown ($EId)" }
				Remediated    = $_.RemediationTime
				User          = $_.DomainUser
				ProcessName   = $_.ProcessName
				Resources     = $_.Resources
				ThreatID      = $TID
				DetectionID   = $_.DetectionID
			}
		}

		switch ($Filter)
		{
			# An unknown state stays visible: hiding it would say that nothing is active.
			'Active'
			{
				if ($ThreatsFailed) { throw "Which threats are active could not be read: $ThreatsFailed" }
				$Detections = $Detections | Where-Object { $_.IsActive -ne $false }
			}
			'Remediated' { $Detections = $Detections | Where-Object { $_.Status -in 'Cleaned', 'Quarantined', 'Removed' } }
			'Failed'     { $Detections = $Detections | Where-Object { $_.Status -match 'Failed' } }
		}

		$Detections | Sort-Object Detected -Descending
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-CDThreatDetection: querying/joining threat detection history' -ErrorRecord $_
		throw
	}
}
