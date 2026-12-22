#requires -Version 5.0
Function Confirm-CDChange
{
	<#
		.SYNOPSIS
		The read-back step every Set-CD* function runs after it changes Defender, before it reports or audits success.

		.DESCRIPTION
		Internal helper. A thin seam over Invoke-CDReadBack (the tests replace this one). Throws 'Not confirmed: ...' when the
		change is not visible, so the caller reports the failure and writes no success event.

		.PARAMETER Description
		What was wanted, in words.

		.PARAMETER Check
		Scriptblock returning True when Defender now shows the wanted state.
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)][string]$Description,
		[Parameter(Mandatory)][scriptblock]$Check
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try { Invoke-CDReadBack -Description $Description -Check $Check }
	catch
	{
		if ($_.Exception.Message -notlike 'Not confirmed:*') { Write-MyCatchAudit -Source 'Confirm-CDChange: confirming a change' -ErrorRecord $_ }
		throw
	}
}
