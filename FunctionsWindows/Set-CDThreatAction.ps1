#requires -Version 5.0
Function Set-CDThreatAction
{
	<#
		.SYNOPSIS
		Sets the default action for a Defender threat severity level.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4008 (default action changed)) with the names or paths involved, never a secret.

		.PARAMETER Level
		The threat severity level: Severe, High, Moderate, Low, or Unknown, or several of them: they are changed in ONE request with ONE confirmation.

		.PARAMETER Action
		The action to take: Clean, Quarantine, Remove, Allow, UserDefined, NoAction, or Block.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDThreatAction writes a threat-action preference - state change is the explicit purpose of this function.')]
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)]
		[ValidateSet('Severe', 'High', 'Moderate', 'Low', 'Unknown')]
		[string[]]$Level,

		[Parameter(Mandatory)]
		[ValidateSet('Default', 'Clean', 'Quarantine', 'Remove', 'Allow', 'UserDefined', 'NoAction', 'Block')]
		[string]$Action
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$PropertyMap = @{
			Severe   = 'SevereThreatDefaultAction'
			High     = 'HighThreatDefaultAction'
			Moderate = 'ModerateThreatDefaultAction'
			Low      = 'LowThreatDefaultAction'
			Unknown  = 'UnknownThreatDefaultAction'
		}

		# Set-MpPreference's -XxxThreatDefaultAction parameters take the action NAME ($Action already matches those names via
		# ValidateSet above). The number used for the read-back comes from the shared table, the same one Get-CDThreatAction reads.
		$Levels = @($Level | Select-Object -Unique)
		$Want   = [int](Get-CDThreatActionValue)[$Action]
		# Allow and NoAction let a detected threat stay: that LOWERS protection, so every level that would be lowered is listed in ONE
		# confirmation before anything is written (default No; No changes none of the levels). A level already at that value asks nothing.
		# Default clears the setting (Remove-MpPreference) and Defender's own default is not known here, so it asks like a lowering change unless the level is already at its default.
		# UserDefined leaves the decision to the user instead of dealing with the threat. Every other action keeps or raises protection.
		if ($Action -in 'Allow', 'NoAction', 'Default', 'UserDefined')
		{
			$Pref = $null
			try { $Pref = Get-MpPreference -ErrorAction Stop }
			catch { Write-MyCatchAudit -Source 'Set-CDThreatAction: reading the current action' -ErrorRecord $_ }
			$Lines = New-Object System.Collections.Generic.List[string]
			foreach ($Lv in $Levels)
			{
				$P = $PropertyMap[$Lv]
				$Old = $null
				if ($Pref -and $Pref.PSObject.Properties[$P]) { $Old = [int]$Pref.$P }
				if ($Old -eq $Want) { continue }
				if ($Action -eq 'UserDefined' -and $Old -in 6, 9) { continue }   # from Allow or NoAction this raises protection
				$OldText = if ($null -ne $Old) { (Get-CDThreatActionValue).GetEnumerator() | Where-Object { [int]$_.Value -eq $Old } | Select-Object -First 1 -ExpandProperty Key } else { '(unknown)' }
				$Effect = if ($Action -eq 'UserDefined') { 'a detected threat waits for a decision by the user' } else { 'a detected threat is left in place' }
				$Lines.Add(('{0}-severity threat action ({1}): {2} -> {3}, {4}' -f $Lv, $P, $(if ($OldText) { $OldText } else { $Old }), $Action, $Effect))
			}
			if (-not (Confirm-CDLowering -Lines $Lines.ToArray() -Title 'ConfigureDefender - lower protection'))
			{ throw "Not set: the $($Levels -join ', ')-severity threat action was not changed to $Action because the confirmation in the elevated session was declined or timed out." }
		}
		$Params = @{}
		foreach ($Lv in $Levels) { $Params[$PropertyMap[$Lv]] = $(if ($Action -eq 'Default') { $true } else { $Action }) }
		# Defender has no "Default" value to set: the level is cleared with Remove-MpPreference (its switch parameter), then read back as 0.
		if ($Action -eq 'Default') { Remove-MpPreference @Params -ErrorAction Stop }
		else { Set-MpPreference @Params -ErrorAction Stop }
		# Every level is read back; a level that cannot be confirmed does not stop the others being checked, so the event and the
		# message can say which levels were confirmed and which were not.
		$Confirmed = New-Object System.Collections.Generic.List[string]
		$Unconfirmed = New-Object System.Collections.Generic.List[string]
		$FirstFailure = $null
		foreach ($Lv in $Levels)
		{
			$Prop = $PropertyMap[$Lv]
			try
			{
				Confirm-CDChange -Description "$Lv-severity default action set to $Action" -Check { [int](Get-MpPreference -ErrorAction Stop).$Prop -eq $Want }
				$Confirmed.Add($Lv)
			}
			catch
			{
				if ($_.Exception.Message -notlike 'Not confirmed:*') { throw }
				$Unconfirmed.Add($Lv)
				if (-not $FirstFailure) { $FirstFailure = $_.Exception.Message }
			}
		}
		if ($Unconfirmed.Count -gt 0)
		{
			$Summary = ('Confirmed: {0}. NOT confirmed: {1}.' -f $(if ($Confirmed.Count) { $Confirmed -join ', ' } else { 'none' }), ($Unconfirmed -join ', '))
			throw ($FirstFailure + ' ' + $Summary)
		}
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4008 -Subject ("{0}-severity threat default action set to {1}" -f ($Levels -join ', '), $Action) -ErrorMessage $_.Exception.Message -Detail $(if ($Unconfirmed -and $Unconfirmed.Count) { 'Confirmed levels: ' + $(if ($Confirmed.Count) { $Confirmed -join ', ' } else { 'none' }) + '. NOT confirmed levels: ' + ($Unconfirmed -join ', ') + '.' } else { '' }))
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDThreatAction: writing threat-action preference' -ErrorRecord $_ }
		throw
	}
	Write-CDAuditEvent -EventId 4008 -Message ("Defender {0}-severity threat default action set to {1}" -f ($Levels -join ', '), $Action)
}
