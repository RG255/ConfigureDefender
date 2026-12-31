#requires -Version 5.0
Function Set-CDNetworkProtection
{
	<#
		.SYNOPSIS
		Enables, audits, or disables Network Protection.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4007 (mode changed)) with the names or paths involved, never a secret.
		Values: 0=Disabled, 1=Enabled, 2=Audit.

		.PARAMETER Enable
		Enable Network Protection (value 1).

		.PARAMETER Audit
		Set Network Protection to Audit mode (value 2).

		.PARAMETER Disable
		Disable Network Protection (value 0).
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDNetworkProtection toggles the Network Protection feature state - state change is the explicit purpose of this function.')]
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
		try { $Current = (Get-MpPreference -ErrorAction Stop).EnableNetworkProtection; $HaveCurrent = ($null -ne $Current) }
		catch { Write-MyCatchAudit -Source 'Set-CDNetworkProtection: reading the current state' -ErrorRecord $_ }
		$Risk = if ($HaveCurrent) { Get-CDRiskyChange -Name 'EnableNetworkProtection' -Value $Value -Current $Current } else { Get-CDRiskyChange -Name 'EnableNetworkProtection' -Value $Value }
		if ($Risk -and -not (Confirm-CDLowering -Lines @(('Network Protection: {0} -> {1}' -f $(if ($HaveCurrent) { $Current } else { '(unknown)' }), $Value)) -Title 'ConfigureDefender - lower protection'))
		{ throw "Not set: Network Protection was not changed to $Mode because the confirmation in the elevated session was declined or timed out." }
		Set-MpPreference -EnableNetworkProtection $Value -ErrorAction Stop
		Confirm-CDChange -Description "Network Protection set to $Mode" -Check { [int](Get-MpPreference -ErrorAction Stop).EnableNetworkProtection -eq $Value }
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4007 -Subject ("Network Protection set to {0}" -f $Mode) -ErrorMessage $_.Exception.Message)
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDNetworkProtection: writing Network Protection state' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4007 -Message ("Defender Network Protection set to {0}" -f $Mode)
}
