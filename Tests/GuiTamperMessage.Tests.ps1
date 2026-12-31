#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
	.SYNOPSIS
	The Settings tab recognises the Tamper Protection message Set-CDSetting raises (even when the server's error report wraps it
	across lines) and shows only that sentence, instead of the full error report.
#>
BeforeAll {
	$Script:ModulePath = Split-Path -Parent $PSScriptRoot
	# Isolation: catch-audit paths come from $env:ProgramData; point it at a scratch folder so nothing here can reach the real CatchAudit folder.
	$Script:RealProgramData = $env:ProgramData
	$Script:FakeProgramData = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('CDTestProgramData-' + [guid]::NewGuid().ToString('N'))
	New-Item -ItemType Directory -Path $Script:FakeProgramData -Force | Out-Null
	$env:ProgramData = $Script:FakeProgramData
	Import-Module (Join-Path $Script:ModulePath 'ConfigureDefender.psd1') -Force
	$Script:GuiText = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-Settings.ps1') -Raw
	$Script:Pattern = '(Tamper Protection is on and is blocking this change.*?then try again\.)'
}

AfterAll {
	Remove-Module ConfigureDefender -Force -ErrorAction SilentlyContinue
	$env:ProgramData = $Script:RealProgramData
	if ($Script:FakeProgramData -and (Test-Path -LiteralPath $Script:FakeProgramData)) { Remove-Item -LiteralPath $Script:FakeProgramData -Recurse -Force -ErrorAction SilentlyContinue }
}

Describe 'Settings tab Tamper Protection message' {
	It 'the tab uses the pattern tested here' {
		$Script:GuiText.Contains($Script:Pattern) | Should -BeTrue
	}

	It 'the pattern finds the sentence in a wrapped error report and nothing else' {
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $true }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}   # without it every run left an entry in the real event log
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableRealtimeMonitoring = $false } }
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $true } }
		$Message = try { Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value $true } catch { $_.Exception.Message }
		# the report wraps long lines at the console width and indents the continuation
		$Report = "Error No1`n     Message           : " + ($Message -replace '(.{60}) ', "`$1`n                         ") + "`n`n_______`nError No2`n     Message : Exception calling Invoke"
		(($Report -replace '\s+', ' ') -match $Script:Pattern) | Should -BeTrue
		$Matches[1] | Should -Be ($Message -replace '^Not confirmed: ', '')   # the read-back wording starts with "Not confirmed: "
	}

	It 'the pattern does not match the generic wording' {
		(('Defender accepted the command but X is still False (wanted True). Tamper Protection or a policy is probably blocking the change.') -match $Script:Pattern) | Should -BeFalse
	}
}
