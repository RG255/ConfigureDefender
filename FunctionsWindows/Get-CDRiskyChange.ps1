#requires -Version 5.0
Function Get-CDRiskyChange
{
	<#
		.SYNOPSIS
		Returns a short description when setting this Defender preference to this value LOWERS protection; otherwise $null.

		.DESCRIPTION
		Internal helper: the one list of "lowering" preference changes that the elevated process confirms itself (Set-CDSetting,
		Set-CDControlledFolderAccess, Set-CDNetworkProtection). TO REVIEW OR CHANGE THE LIST edit $Rows below.
		A row is either a switch whose TRUE value turns a protection off (the Disable* settings), or a setting with ranked values
		(for example Controlled Folder Access: Disabled < Audit < Enabled). Raising or keeping protection never asks.

		The value is judged the way the Defender call will read it: a number or a numeric string is true when it is not zero, so
		1, 5 and '1' all mean True for a switch; for a ranked setting a Boolean counts as 0 / 1. A value that cannot be read at all
		counts as risky (fail closed).

		.PARAMETER Name
		The MpPreference property name.

		.PARAMETER Value
		The value about to be set.

		.PARAMETER Current
		The value Defender holds now, when known. A change that does not lower anything compared with it (already off, or going from
		Disabled to Audit) does not ask. Leave it out when unknown: the change then asks.

		.OUTPUTS
		System.String
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param
	(
		[Parameter(Mandatory)][string]$Name,
		[AllowNull()]$Value,
		[AllowNull()]$Current
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$Rows = @(
			@{ N = 'DisableRealtimeMonitoring'; T = 'real-time protection' }
			@{ N = 'DisableBehaviorMonitoring'; T = 'behavior monitoring' }
			@{ N = 'DisableIOAVProtection';     T = 'scanning of downloads and attachments (IOAV)' }
			@{ N = 'DisableScriptScanning';     T = 'script scanning' }
			@{ N = 'DisableBlockAtFirstSeen';   T = 'block at first seen' }
			@{ N = 'DisableTamperProtection';   T = 'Tamper Protection' }
			@{ N = 'DisableArchiveScanning';                    T = 'archive scanning' }
			@{ N = 'DisableEmailScanning';                      T = 'email scanning' }
			@{ N = 'DisableRemovableDriveScanning';             T = 'removable drive scanning' }
			@{ N = 'DisableScanningNetworkFiles';               T = 'network file scanning' }
			@{ N = 'DisableScanningMappedNetworkDrivesForFullScan'; T = 'mapped network drive scanning in full scans' }
			@{ N = 'MAPSReporting';              T = 'cloud-delivered protection (MAPS)';              Rank = @{ 0 = 0; 1 = 1; 2 = 2 }; Weak = @(0, 1) }
			@{ N = 'CloudBlockLevel';           T = 'cloud block level';                              Rank = @{ 0 = 0; 1 = 1; 2 = 2; 4 = 3; 6 = 4 }; Weak = @(0, 1, 2, 4) }
			@{ N = 'SubmitSamplesConsent';      T = 'automatic sample submission';                    Rank = @{ 2 = 0; 0 = 1; 1 = 2; 3 = 2 }; Weak = @(2, 0) }
			@{ N = 'PUAProtection';              T = 'potentially unwanted application protection';    Rank = @{ 0 = 0; 2 = 1; 1 = 2 }; Weak = @(0, 2) }
			# 3 and 4 cover changes to disk sectors only, not the files in the protected folders.
			@{ N = 'EnableControlledFolderAccess'; T = 'Controlled Folder Access';                     Rank = @{ 0 = 0; 4 = 1; 2 = 2; 3 = 3; 1 = 4 }; Weak = @(0, 2, 3, 4) }
			@{ N = 'EnableNetworkProtection';    T = 'Network Protection';                            Rank = @{ 0 = 0; 2 = 1; 1 = 2 }; Weak = @(0, 2) }
		)

		# One reading of a value for both kinds: Boolean (true = non-zero) and whole number.
		$ToNumber = {
			param($V)
			if ($V -is [bool]) { return [int64]$(if ($V) { 1 } else { 0 }) }
			if ($V -is [string])
			{
				$S = $V.Trim().TrimStart('$')
				if ($S -ieq 'true') { return [int64]1 }
				if ($S -ieq 'false') { return [int64]0 }
				return [int64]$S
			}
			return [int64]$V
		}

		foreach ($R in $Rows)
		{
			if ($R.N -ne $Name) { continue }
			$NewNum = & $ToNumber $Value
			$OldKnown = $PSBoundParameters.ContainsKey('Current') -and $null -ne $Current
			$OldNum = $null
			if ($OldKnown) { try { $OldNum = & $ToNumber $Current } catch { $OldKnown = $false; Write-MyCatchAudit -Source 'Get-CDRiskyChange: the current value could not be read as a number' -ErrorRecord $_ } }

			if (-not $R.ContainsKey('Rank'))
			{
				# A Disable* switch: true lowers protection, unless it is already true.
				if ($NewNum -ne 0 -and -not ($OldKnown -and $OldNum -ne 0)) { return $R.T }
				return $null
			}
			if ($NewNum -notin $R.Weak) { return $null }
			if (-not $OldKnown) { return $R.T }
			if (-not $R.Rank.ContainsKey([int]$OldNum) -or -not $R.Rank.ContainsKey([int]$NewNum)) { return $R.T }
			if ($R.Rank[[int]$OldNum] -gt $R.Rank[[int]$NewNum]) { return $R.T }
			return $null
		}
		return $null
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-CDRiskyChange: judging whether a change lowers protection' -ErrorRecord $_
		# Fail closed: when the judgement fails, ask.
		return 'a protection setting'
	}
}
