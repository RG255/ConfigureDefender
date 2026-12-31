function Invoke-CDGuiProcess
{
	<#
		.SYNOPSIS
		Runs a GUI script in a PowerShell process of its own and waits until it ends.

		.DESCRIPTION
		Uses the same PowerShell as this session, in the same console, so warnings stay visible. Throws when the script ends with an error.

		.PARAMETER ScriptPath
		Full path of the script to run.
	#>
	[CmdletBinding()]
	Param ([Parameter(Mandatory)][String]$ScriptPath)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$HostName = If ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } Else { 'powershell.exe' }
		# Toolbars and status bars leave Windows event listeners in the process that nothing removes. In the user's console they
		# fail later, in whatever runs next (CHANGELOG 0.6, "own process").
		& (Join-Path -Path $PSHOME -ChildPath $HostName) -NoLogo -NoProfile -STA -File $ScriptPath
		If ($LASTEXITCODE -ne 0) { throw ('The window ended with an error (exit code {0}); the reason is shown above.' -f $LASTEXITCODE) }
	}
	catch
	{
		Write-MyCatchAudit -Source 'Invoke-CDGuiProcess: running the GUI script' -ErrorRecord $_
		throw
	}
}