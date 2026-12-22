#requires -Version 5.0
Function Get-CDThreatActionValue
{
	<#
		.SYNOPSIS
		The one table of default-action names and their Microsoft numbers.

		.DESCRIPTION
		Internal helper shared by Get-CDThreatAction (number to label) and Set-CDThreatAction (name to number, for the read-back),
		so reading and writing cannot disagree. Microsoft's values: 0 Default (the security-intelligence default), 1 Clean,
		2 Quarantine, 3 Remove, 6 Allow, 8 UserDefined, 9 NoAction, 10 Block.

		.OUTPUTS
		System.Collections.Specialized.OrderedDictionary
	#>
	[CmdletBinding()]
	[OutputType([System.Collections.Specialized.OrderedDictionary])]
	param()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		[ordered]@{ Default = 0; Clean = 1; Quarantine = 2; Remove = 3; Allow = 6; UserDefined = 8; NoAction = 9; Block = 10 }
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-CDThreatActionValue: building the action table' -ErrorRecord $_
		throw
	}
}
