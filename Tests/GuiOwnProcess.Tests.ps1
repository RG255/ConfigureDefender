#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
	.SYNOPSIS
	Start-ConfigureDefenderGUI runs the window in a process of its own, waits for it and reports its errors.

	.DESCRIPTION
	The GUI itself is never started: the process helper runs harmless scratch scripts. ProgramData is redirected, so the
	catch-audit writers cannot reach the real log.
#>
BeforeAll {
	$Script:RealProgramData = $env:ProgramData
	$env:ProgramData = Join-Path -Path $TestDrive -ChildPath 'ProgramData'
	$null = New-Item -ItemType Directory -Path $env:ProgramData -Force
	$Script:ModulePath = Split-Path -Parent $PSScriptRoot
	Import-Module (Join-Path -Path $Script:ModulePath -ChildPath 'ConfigureDefender.psd1') -Force -WarningAction SilentlyContinue
}

AfterAll {
	$env:ProgramData = $Script:RealProgramData
	Remove-Module ConfigureDefender -Force -ErrorAction SilentlyContinue
}

Describe 'Invoke-CDGuiProcess' {
	It 'runs the script in another process of the same PowerShell, single-threaded apartment, and waits for it' {
		$OutFile = Join-Path -Path $TestDrive -ChildPath 'out.txt'
		$File = Join-Path -Path $TestDrive -ChildPath 'with space.ps1'
		Set-Content -LiteralPath $File -Value ('Start-Sleep -Milliseconds 300; Set-Content -LiteralPath ''{0}'' -Value $PID, $PSVersionTable.PSVersion.ToString(), ([Threading.Thread]::CurrentThread.GetApartmentState())' -f $OutFile)
		InModuleScope ConfigureDefender -Parameters @{ File = $File } { Param ($File) Invoke-CDGuiProcess -ScriptPath $File }
		$Lines = @(Get-Content -LiteralPath $OutFile)
		$Lines[0] | Should -Not -Be ([String]$PID)
		$Lines[1] | Should -Be $PSVersionTable.PSVersion.ToString()
		$Lines[2] | Should -Be 'STA'
	}

	It 'throws when the script ends with an error' {
		$File = Join-Path -Path $TestDrive -ChildPath 'fails.ps1'
		Set-Content -LiteralPath $File -Value 'exit 3'
		{ InModuleScope ConfigureDefender -Parameters @{ File = $File } { Param ($File) Invoke-CDGuiProcess -ScriptPath $File } } | Should -Throw '*exit code 3*'
	}
}

Describe 'Start-ConfigureDefenderGUI' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Enable-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Disable-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Invoke-CDGuiProcess {}
	}

	It 'hands the GUI script of this module to the process helper and leaves catch auditing alone' {
		Start-ConfigureDefenderGUI
		$Expected = Join-Path -Path $Script:ModulePath -ChildPath 'Scripts\ConfigureDefenderGUI.ps1'
		Should -Invoke -ModuleName ConfigureDefender Invoke-CDGuiProcess -Times 1 -Exactly -ParameterFilter { $ScriptPath -eq $Expected }
		Should -Invoke -ModuleName ConfigureDefender Disable-MyCatchAudit -Times 0 -Exactly
	}

	It 'turns catch auditing off again after -EnableCatchAudit, also when the window failed' {
		Mock -ModuleName ConfigureDefender Invoke-CDGuiProcess { throw 'window failed' }
		{ Start-ConfigureDefenderGUI -EnableCatchAudit } | Should -Throw '*window failed*'
		Should -Invoke -ModuleName ConfigureDefender Enable-MyCatchAudit -Times 1 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Disable-MyCatchAudit -Times 1 -Exactly
	}
}
