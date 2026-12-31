function Start-ConfigureDefenderGUI
{
	<#
	.SYNOPSIS
	Launches the ConfigureDefender graphical interface.

	.DESCRIPTION
	Resolves the GUI entry point from the module's installed location and
	runs it, ensuring all dot-sourced tab files are loaded from the same
	deployed module directory rather than any development source tree.

	The GUI runs in a PowerShell process of its own. The prompt comes back
	when the window is closed.

	.PARAMETER EnableCatchAudit
	2026-08-20, user-requested: shorthand for calling Enable-MyCatchAudit first, so a single command
	launches the GUI with catch auditing already on for this process - see Write-MyCatchAudit /
	Enable-MyCatchAudit for what that means. Only covers catches that fire in THIS (GUI) process; the
	elevated NamedPipe server Set-CDSetting/Set-CDCIVerbose run in is a SEPARATE process that inherits
	the setting when it spawns (on first admin operation from the GUI), but has no visible console of
	its own to show the resulting Write-Warning output.

	Catch auditing is turned off again when the window closes. Without this switch, auditing that was
	turned on earlier with Enable-MyCatchAudit is left alone.

	.EXAMPLE
	Start-ConfigureDefenderGUI -EnableCatchAudit
	Launches the GUI with catch auditing on; auto-disables again when the GUI window is closed.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Launching the GUI window is the explicit purpose of this function - there is no state to confirm before doing the one thing it does.')]
	[CmdletBinding()]
	Param ([Switch]$EnableCatchAudit)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	If ($EnableCatchAudit)
	{
		$null = Enable-MyCatchAudit   # an environment variable, so the GUI process inherits it
	}

	try
	{
		$ModuleBase = $MyInvocation.MyCommand.Module.ModuleBase
		Invoke-CDGuiProcess -ScriptPath (Join-Path -Path $ModuleBase -ChildPath 'Scripts\ConfigureDefenderGUI.ps1')
	}
	catch
	{
		# A failure of the audit must never replace the real launch error the user needs to see.
		$LaunchError = $_
		if (Get-Command -Name Write-MyCatchAudit -ErrorAction SilentlyContinue) { Write-MyCatchAudit -Source 'Start-ConfigureDefenderGUI: launching GUI script' -ErrorRecord $LaunchError }
		throw $LaunchError
	}
	finally
	{
		If ($EnableCatchAudit) { $null = Disable-MyCatchAudit }
	}
}
