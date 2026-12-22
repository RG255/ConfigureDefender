#requires -Version 5.0
Function Get-CDThreatAction
{
	<#
		.SYNOPSIS
		Returns the default action configured for each Defender threat severity level.

		.DESCRIPTION
		Returns an array of PSCustomObjects with Level, Property, Value (int), and
		Action (string label) for each of the five threat severity levels. The numbers are Microsoft's:
		0 = Default (the security-intelligence default), 1 Clean, 2 Quarantine, 3 Remove, 6 Allow, 8 UserDefined, 9 NoAction, 10 Block.
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject[]])]
	param()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$Pref = Get-MpPreference

		# number -> label, from the one shared table (Get-CDThreatActionValue)
		$ActionMap = @{}
		$Table     = Get-CDThreatActionValue
		foreach ($Name in $Table.Keys) { $ActionMap[[int]$Table[$Name]] = $Name }

		# One loop over the five severity levels instead of five copies of the same object literal
		foreach ($Level in 'Severe', 'High', 'Moderate', 'Low', 'Unknown')
		{
			$Prop = '{0}ThreatDefaultAction' -f $Level
			$Raw  = $Pref.$Prop
			[PSCustomObject]@{
				Level    = $Level
				Property = $Prop
				Value    = $Raw
				Action   = if ($ActionMap.ContainsKey([int]$Raw)) { $ActionMap[[int]$Raw] } else { "Unknown ($Raw)" }
			}
		}
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-CDThreatAction: querying threat-action defaults' -ErrorRecord $_
		throw
	}
}
