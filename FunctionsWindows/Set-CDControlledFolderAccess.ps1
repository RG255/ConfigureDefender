#requires -Version 5.0
Function Set-CDControlledFolderAccess
{
	<#
		.SYNOPSIS
		Enables, audits, or disables Controlled Folder Access.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4004 (mode changed)) with the names or paths involved, never a secret.
		Values: 0=Disabled, 1=Enabled, 2=Audit, 3=BlockDiskModification, 4=AuditDiskModification.

		.PARAMETER Enable
		Enable Controlled Folder Access (value 1).

		.PARAMETER Audit
		Set Controlled Folder Access to Audit mode (value 2).

		.PARAMETER Disable
		Disable Controlled Folder Access (value 0).
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDControlledFolderAccess toggles the CFA feature state - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Enable')]
	param
	(
		[Parameter(ParameterSetName = 'Enable')]
		[switch]$Enable,

		[Parameter(ParameterSetName = 'Audit')]
		[switch]$Audit,

		[Parameter(ParameterSetName = 'Disable')]
		[switch]$Disable
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Mode = $PSCmdlet.ParameterSetName
	try
	{
		Assert-CDSwitchTrue -Bound $PSBoundParameters -Name 'Enable', 'Audit', 'Disable'
		$Value = switch ($Mode) { 'Enable' { 1 } 'Audit' { 2 } 'Disable' { 0 } }
		# Disable and Audit LOWER protection unless it is already that low: the elevated process asks Yes / No itself (default No)
		# before writing. Enable never asks.
		$HaveCurrent = $false; $Current = $null
		try { $Current = (Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess; $HaveCurrent = ($null -ne $Current) }
		catch { Write-MyCatchAudit -Source 'Set-CDControlledFolderAccess: reading the current state' -ErrorRecord $_ }
		$Risk = if ($HaveCurrent) { Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value $Value -Current $Current } else { Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value $Value }
		if ($Risk -and -not (Confirm-CDLowering -Lines @(('Controlled Folder Access: {0} -> {1}' -f $(if ($HaveCurrent) { $Current } else { '(unknown)' }), $Value)) -Title 'ConfigureDefender - lower protection'))
		{ throw "Not set: Controlled Folder Access was not changed to $Mode because the confirmation in the elevated session was declined or timed out." }
		Set-MpPreference -EnableControlledFolderAccess $Value -ErrorAction Stop
		Confirm-CDChange -Description "Controlled Folder Access set to $Mode" -Check { [int](Get-MpPreference -ErrorAction Stop).EnableControlledFolderAccess -eq $Value }
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4004 -Subject ("Controlled Folder Access set to {0}" -f $Mode) -ErrorMessage $_.Exception.Message)
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDControlledFolderAccess: writing Controlled Folder Access state' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4004 -Message ("Defender Controlled Folder Access set to {0}" -f $Mode)
}
