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
		# Two settings Defender does not let this function change: refuse them before anything is sent.
		if ($Name -eq 'DisableTamperProtection')
		{ throw 'Not set: Tamper Protection cannot be changed here (Defender does not document or honour this setting through Set-MpPreference). Change it in Windows Security > Virus & threat protection > Virus & threat protection settings, or by policy.' }
		if ($Name -eq 'HideExclusionsFromLocalUsers')
		{ throw 'Not set: Hide Exclusions from Local Users cannot be changed here (Set-MpPreference has no such parameter). Change it by policy (Group Policy or Intune), not in this tool.' }

		# A request string reaches this function as text, and a [bool] Set-MpPreference parameter rejects the
		# strings '$true' / 'true' - turn them into real booleans. Other values (integers, enums) pass through.
		if ($Value -is [string] -and $Value -match '^\s*\$?(true|false)\s*$')
		{ $Value = ($Matches[1] -eq 'true') }
		# Defender settings are booleans or whole numbers; refuse anything else before it reaches Set-MpPreference.
		if ($Value -isnot [bool] -and $Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [uint32] -and $Value -isnot [byte])
		{ throw "Not set: the value for $Name must be True, False or a whole number." }
		# A change that LOWERS protection is confirmed here, in the elevated process, before anything is written (default No; declined or
		# timed out = refused). The value Defender holds now is read first so a change that does not lower anything (already off) does not ask.
		$HaveCurrent = $false; $Current = $null
		try
		{
			$Before = Get-MpPreference -ErrorAction Stop
			if ($Before.PSObject.Properties[$Name]) { $Current = $Before.$Name; $HaveCurrent = $true }
		}
		catch { Write-MyCatchAudit -Source 'Set-CDSetting: reading the current value before a change' -ErrorRecord $_ }
		$Risk = if ($HaveCurrent) { Get-CDRiskyChange -Name $Name -Value $Value -Current $Current } else { Get-CDRiskyChange -Name $Name -Value $Value }
		if ($Risk -and -not (Confirm-CDLowering -Lines @(('{0}: {1}  {2} -> {3}' -f $Risk, $Name, $(if ($HaveCurrent) { $Current } else { '(unknown)' }), $Value)) -Title 'ConfigureDefender - turn protection off'))
		{ $KnownCause = $true; throw "Not set: $Risk was not changed because the confirmation in the elevated session was declined or timed out." }
		$Params = @{ $Name = $Value }
		# -ErrorAction Stop: Set-MpPreference failures can be non-terminating, which the catch would never
		# see, and the audit entry below would then report a change that never happened.
		Set-MpPreference @Params -ErrorAction Stop

		# Read it back (up to four tries). With Tamper Protection on (or a policy in force) Set-MpPreference returns with NO error and
		# changes nothing, so a call that did not throw proves nothing. A property absent from the preference object cannot be
		# checked, so it is NOT confirmed; a value present but not comparable fails the check (never assumed to match).
		$Want = $Value; $PropName = $Name
		Confirm-CDChange -Description ("{0} = {1}" -f $Name, $Value) -Check {
			$Pref = Get-MpPreference -ErrorAction Stop
			if (-not $Pref.PSObject.Properties[$PropName]) { return $false }   # Defender does not return it, so nothing can be confirmed
			$After = $Pref.$PropName
			try
			{
				if ($Want -is [bool]) { return ([bool]$After -eq $Want) }
				return ([int64]$After -eq [int64]$Want)
			}
			catch { return $false }   # a value that cannot be compared is never assumed to match
		}
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4001 -Subject ("setting {0} = {1}" -f $Name, $Value) -ErrorMessage $_.Exception.Message)
		if (-not $KnownCause -and $_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDSetting: writing Defender preference' -ErrorRecord $_ }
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
