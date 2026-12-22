#requires -Version 5.0
Function Test-CDRequestPolicyPresent
{
	<#
		.SYNOPSIS
		True when RequestPolicy.psd1 exists as a file in the given ConfigureDefender module folder.

		.DESCRIPTION
		Internal helper for Open-CDPipeSession. NamedPipe runs the elevated server with no request restrictions when the
		module's policy file is missing, so the session is refused before any UAC prompt instead. Uses a .NET file test so
		it does not depend on Test-Path.

		.PARAMETER ModuleBase
		The folder of the installed module version (the folder that holds ConfigureDefender.psd1).

		.OUTPUTS
		System.Boolean
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[Parameter(Mandatory)]
		[AllowEmptyString()]
		[string]$ModuleBase
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if ([string]::IsNullOrWhiteSpace($ModuleBase)) { return $false }
		return [System.IO.File]::Exists([System.IO.Path]::Combine($ModuleBase, 'RequestPolicy.psd1'))
	}
	catch
	{
		Write-MyCatchAudit -Source 'Test-CDRequestPolicyPresent: looking for RequestPolicy.psd1' -ErrorRecord $_
		return $false
	}
}
