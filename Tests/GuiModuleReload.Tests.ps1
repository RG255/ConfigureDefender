#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    .SYNOPSIS
    Start-ConfigureDefenderGUI runs Scripts\ConfigureDefenderGUI.ps1 from inside the module, and that script removes and re-imports the
    module. The re-import must be global, or the console is left without a working ConfigureDefender when the GUI closes (commands typed
    afterwards, such as Enable-MyFunctionTrace, then run without the module's own helper functions).

    .DESCRIPTION
    No window is opened. The module-load region of the real script is copied into a throwaway copy of the module and run the way the
    launcher runs it (a script called from a module function), in a child process of the same PowerShell host with ProgramData
    redirected to a scratch folder.
#>
BeforeAll {
	$Script:ModulePath = Split-Path -Parent $PSScriptRoot
	$Script:Exe = (Get-Process -Id $PID).Path

	# Throwaway copy: manifest, loader, function folders; the module-load region of the GUI script becomes Scripts\Probe.ps1.
	Function Script:New-ModuleCopy
	{
		[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper that builds a scratch folder.')]
		Param ([Switch]$WithoutGlobal)
		$Base = Join-Path -Path $TestDrive -ChildPath ('m' + [Guid]::NewGuid().ToString('N'))
		$Copy = Join-Path -Path $Base -ChildPath 'ConfigureDefender\0.6'
		$null = New-Item -ItemType Directory -Path (Join-Path $Copy 'Scripts') -Force
		Copy-Item -LiteralPath (Join-Path $Script:ModulePath 'ConfigureDefender.psd1'), (Join-Path $Script:ModulePath 'InitialiseModule.psm1') -Destination $Copy
		foreach ($Folder in 'Functions', 'FunctionsWindows') { Copy-Item -LiteralPath (Join-Path $Script:ModulePath $Folder) -Destination $Copy -Recurse }
		$Text = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1') -Raw
		$Region = [regex]::Match($Text, '(?s)#region Module Load\r?\n(.*?)#endregion').Groups[1].Value
		if ($WithoutGlobal) { $Region = $Region -replace ' -Global', '' }
		Set-Content -LiteralPath (Join-Path $Copy 'Scripts\Probe.ps1') -Value $Region
		return [PSCustomObject]@{ Base = $Base; Copy = $Copy }
	}

	Function Script:Invoke-Probe
	{
		Param ($Where)
		$Command = ('$env:ProgramData = ''{0}''; $env:MyFunctionTraceNoAclWarning = ''1''; $WarningPreference = ''SilentlyContinue''; ' -f $Where.Base) +
		('Import-Module ''{0}\ConfigureDefender.psd1'' -Force; ' -f $Where.Copy) +
		('& (Get-Module ConfigureDefender) {{ & ''{0}\Scripts\Probe.ps1'' }}; ' -f $Where.Copy) +
		'''LOADED='' + @(Get-Module ConfigureDefender).Count; ' +
		'try { $R = Enable-MyFunctionTrace -Option 3 -NewSession 2>&1 | Out-String; ''ENABLE-OK='' + ($R -notmatch ''not recognized''); Disable-MyFunctionTrace 2>&1 | Out-Null } catch { ''ENABLE-OK=False'' }'
		return (& $Script:Exe -NoProfile -Command $Command 2>&1 | Out-String)
	}
}

Describe 'GUI script module reload' {
	It 'keeps a working ConfigureDefender in the console after the script has run from inside the module' {
		$Out = Invoke-Probe -Where (New-ModuleCopy)
		$Out | Should -Match 'LOADED=1'
		$Out | Should -Match 'ENABLE-OK=True'
		$Out | Should -Not -Match 'not recognized'
	}

	It 'the same probe fails when the re-import is not global (proves the test can fail)' {
		$Out = Invoke-Probe -Where (New-ModuleCopy -WithoutGlobal)
		$Out | Should -Match 'LOADED=0'
		$Out | Should -Match 'ENABLE-OK=False'
	}

	It 'the GUI script imports the module with -Global' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1') -Raw
		$Text | Should -Match "Import-Module \(Join-Path \(Split-Path -Parent \`$PSScriptRoot\) 'ConfigureDefender\.psd1'\) -Force -Global"
	}
}
