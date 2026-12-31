#requires -Version 5.0
Function Test-CDWindowsClient
{
	<#
		.SYNOPSIS
		True on Windows 10 / 11, False on Windows Server.

		.DESCRIPTION
		Internal helper. Reads the product type from the registry. When it cannot be read the answer is True.

		.OUTPUTS
		System.Boolean
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param ()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		return ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -Name ProductType -ErrorAction Stop).ProductType -eq 'WinNT')
	}
	catch
	{
		Write-MyCatchAudit -Source 'Test-CDWindowsClient: reading the product type' -ErrorRecord $_
		return $true
	}
}