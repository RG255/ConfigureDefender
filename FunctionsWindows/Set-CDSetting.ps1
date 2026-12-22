#requires -Version 5.0
Function Set-CDSetting
{
	<#
		.SYNOPSIS
		Sets a single Defender preference setting by name.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Uses Set-MpPreference with a dynamic parameter name so all settings can be
		changed via a single function.

		.PARAMETER Name
		The MpPreference property name (e.g. 'DisableRealtimeMonitoring'). Only the settings Get-CDSetting offers (and the
		Settings tab shows) are accepted; any other name is rejected before anything is sent to Defender. Keep this list in
		step with Get-CDSetting (a test compares them).

		.PARAMETER Value
		The value to set. Pass $true/$false for Bool settings, an integer for Enum
		or Int settings. Anything else is refused before it reaches Defender.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDSetting writes a single Defender preference - state change is the explicit purpose of this function.')]
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)]
		[ValidateSet(
			'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableArchiveScanning', 'DisableEmailScanning',
			'DisableScriptScanning', 'DisableIOAVProtection', 'DisableRemovableDriveScanning', 'DisableScanningNetworkFiles',
			'DisableScanningMappedNetworkDrivesForFullScan', 'CheckForSignaturesBeforeRunningScan', 'DisableBlockAtFirstSeen',
			'DisableTamperProtection', 'EnableFileHashComputation', 'PUAProtection', 'MAPSReporting', 'SubmitSamplesConsent',
			'CloudBlockLevel', 'CloudExtendedTimeout', 'EnableLowCpuPriority', 'DisableCpuThrottleOnIdleScans',
			'EnableNetworkProtection', 'EnableControlledFolderAccess', 'HideExclusionsFromLocalUsers', 'UILockdown')]
		[string]$Name,

		[Parameter(Mandatory)]
		$Value
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$KnownCause = $false
	try
	{
		# A request string reaches this function as text, and a [bool] Set-MpPreference parameter rejects the
		# strings '$true' / 'true' - turn them into real booleans. Other values (integers, enums) pass through.
		if ($Value -is [string] -and $Value -match '^\s*\$?(true|false)\s*$')
		{ $Value = ($Matches[1] -eq 'true') }
		# Defender settings are booleans or whole numbers; refuse anything else before it reaches Set-MpPreference.
		if ($Value -isnot [bool] -and $Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [uint32] -and $Value -isnot [byte])
		{ throw "Not set: the value for $Name must be True, False or a whole number." }
		# Turning protection OFF is confirmed here, in the elevated process (default No; declined or timed out = refused).
		$Risk = Get-CDRiskyChange -Name $Name -Value $Value
		if ($Risk -and -not (Confirm-CDElevatedAction -Title 'ConfigureDefender - turn protection off' -Message ("Turn off {0} in Microsoft Defender?`r`n`r`nSetting: {1} = {2}`r`n`r`nChoose No unless you asked for this just now." -f $Risk, $Name, $Value)))
		{ $KnownCause = $true; throw "Not set: $Risk was not switched off because the confirmation in the elevated session was declined or timed out." }
		$Params = @{ $Name = $Value }
		# -ErrorAction Stop: Set-MpPreference failures can be non-terminating, which the catch would never
		# see, and the audit entry below would then report a change that never happened.
		Set-MpPreference @Params -ErrorAction Stop

		# Read it back. With Tamper Protection on (or a policy in force) Set-MpPreference returns with NO error and
		# changes nothing - a direct elevated Set-MpPreference does exactly that - so a call that did not throw proves
		# nothing. If the value did not stick, say so instead of reporting success. A property that is absent from the
		# preference object cannot be checked and stays quiet; a value that is present but cannot be COMPARED is reported
		# as unconfirmed, never assumed to match.
		$Pref = Get-MpPreference -ErrorAction Stop
		if ($Pref.PSObject.Properties[$Name])
		{
			$After        = $Pref.$Name
			$Same         = $false
			$CompareError = $null
			try
			{
				if ($Value -is [bool])      { $Same = ([bool]$After -eq $Value) }
				elseif ($Value -is [ValueType]) { $Same = ([int64]$After -eq [int64]$Value) }   # integers and enums
				else                        { $Same = ([string]$After -eq [string]$Value) }
			}
			catch { $CompareError = $_.Exception.Message }
			if ($CompareError)
			{ throw ("Defender accepted the command but {0} could not be confirmed: its value ('{1}') could not be compared with '{2}' ({3})." -f $Name, $After, $Value, $CompareError) }
			if (-not $Same)
			{
				# One setting governing another: Tamper Protection being on is a known, expected reason, so confirm it and name it
				# (and do not audit it as a fault); anything else keeps the generic wording.
				$TamperOn = $false
				try { $TamperOn = [bool](Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected }
				catch { Write-MyCatchAudit -Source 'Set-CDSetting: reading the Tamper Protection state' -ErrorRecord $_ }
				if ($TamperOn)
				{
					$KnownCause = $true
					throw ("Tamper Protection is on and is blocking this change: {0} is still '{1}' (wanted '{2}'). Turn Tamper Protection off in Windows Security > Virus & threat protection > Virus & threat protection settings, then try again." -f $Name, $After, $Value)
				}
				throw ("Defender accepted the command but {0} is still '{1}' (wanted '{2}'). Tamper Protection or a policy is probably blocking the change." -f $Name, $After, $Value)
			}
		}
	}
	catch
	{
		if (-not $KnownCause) { Write-MyCatchAudit -Source 'Set-CDSetting: writing Defender preference' -ErrorRecord $_ }
		throw
	}

	try
	{
		# Write-EventLog does not exist in PowerShell 7, and the ConfigureDefender source was never registered, so
		# this audit entry has not been written on either host. Write-CDAuditEvent works on both.
		Write-CDAuditEvent -EventId 4001 -Message "Defender setting updated: $Name = $Value"
	}
	catch
	{
		Write-MyCatchAudit -Source 'Set-CDSetting: audit EventLog write' -ErrorRecord $_
	}
}
