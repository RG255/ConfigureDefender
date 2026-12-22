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
		The threat severity level: Severe, High, Moderate, Low, or Unknown.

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
		[string]$Level,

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
		$Prop = $PropertyMap[$Level]
		$Want = [int](Get-CDThreatActionValue)[$Action]
		$Params = @{ $Prop = $Action }
		Set-MpPreference @Params -ErrorAction Stop
		Confirm-CDChange -Description "$Level-severity default action set to $Action" -Check { [int](Get-MpPreference -ErrorAction Stop).$Prop -eq $Want }
	}
	catch
	{
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDThreatAction: writing threat-action preference' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4008 -Message ("Defender {0}-severity threat default action set to {1}" -f $Level, $Action)
}
