#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
	.SYNOPSIS
	Tests for the findings of the second repo review (309 to 316).

	.NOTES
	Every Defender, dialog, scheduled-task and event-log call is mocked; ProgramData is redirected so that the catch-audit
	writers never touch the real log. Nothing here shows a window or asks for elevation.
#>

BeforeAll {
	$Script:ModulePath = Split-Path -Parent $PSScriptRoot
	$Script:RealProgramData = $env:ProgramData
	$Script:FakeProgramData = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('CDTestProgramData-' + [guid]::NewGuid().ToString('N'))
	New-Item -ItemType Directory -Path $Script:FakeProgramData -Force | Out-Null
	$env:ProgramData = $Script:FakeProgramData
	Remove-Module -Name ConfigureDefender -Force -ErrorAction SilentlyContinue
	Import-Module "$Script:ModulePath\ConfigureDefender.psd1" -Force

	Mock -ModuleName ConfigureDefender Write-CDAuditEvent { $global:CDTestAudit = $Message }
	Mock -ModuleName ConfigureDefender Write-CDUnconfirmedEvent {}
	Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
	Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { throw 'TEST GUARD: a question was asked' }
	Mock -ModuleName ConfigureDefender Confirm-CDLowering { $global:CDTestLines = @($Lines | Where-Object { $_ }); $true }
	Mock -ModuleName ConfigureDefender Set-MpPreference {}
	Mock -ModuleName ConfigureDefender Add-MpPreference {}
	Mock -ModuleName ConfigureDefender Remove-MpPreference {}

	# The text of one function or statement of a GUI script.
	$Script:GetText = {
		param([string]$File, [string]$Name)
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath "Scripts\$File"), [ref]$null, [ref]$null)
		$Fn  = $Ast.Find({ param($N) $N -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $N.Name -eq $Name }, $true)
		if (-not $Fn) { throw "function $Name not found in $File" }
		$Fn.Extent.Text
	}
	$Script:Webshell = 'a8f5898e-1dc8-49a9-9878-85004b8a61e6'
	$Script:Office   = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
}

AfterAll {
	$env:ProgramData = $Script:RealProgramData
	Remove-Variable -Name CDTestLines, CDTestAudit, CDTestStored -Scope Global -ErrorAction SilentlyContinue
	Remove-Item -LiteralPath $Script:FakeProgramData -Recurse -Force -ErrorAction SilentlyContinue
}

Describe '309: threat action UserDefined' {
	BeforeEach {
		$global:CDTestLines = @()
		Mock -ModuleName ConfigureDefender Confirm-CDChange {}
	}

	It 'from <Name> it lists <Count> lowering change(s)' -TestCases @(
		@{ Name = 'Quarantine'; Old = 2; Count = 1 }, @{ Name = 'Remove'; Old = 3; Count = 1 }, @{ Name = 'Default'; Old = 0; Count = 1 }
		@{ Name = 'Allow'; Old = 6; Count = 0 }, @{ Name = 'NoAction'; Old = 9; Count = 0 }, @{ Name = 'UserDefined'; Old = 8; Count = 0 }
	) {
		param($Old, $Count)
		$global:CDTestStored = $Old
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ SevereThreatDefaultAction = $global:CDTestStored } }
		Set-CDThreatAction -Level Severe -Action UserDefined
		$global:CDTestLines.Count | Should -Be $Count
		if ($Count) { $global:CDTestLines[0] | Should -Match 'waits for a decision' }
	}
}

Describe '310: the ASR rule for Windows Server only' {
	BeforeEach {
		# Defender on a client: everything is set except the server rule.
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('d4f940ab-401b-4efc-aadc-ad5f3c50688a'); AttackSurfaceReductionRules_Actions = @(2) } }
		Mock -ModuleName ConfigureDefender Confirm-CDChange { if (-not (& $Check)) { throw 'Not confirmed: x' } }
		$global:CDTestAudit = ''
	}

	It 'on a client a selection with that rule is confirmed by the other rules' {
		Mock -ModuleName ConfigureDefender Test-CDWindowsClient { $true }
		{ Set-CDASRRule -GUID $Script:Office, $Script:Webshell -Action Audit } | Should -Not -Throw
		$global:CDTestAudit | Should -Match 'server-only rule was skipped'
		$global:CDTestAudit | Should -Not -Match $Script:Webshell
	}

	It 'on a client that stores the rule the event names it and does not say skipped' {
		Mock -ModuleName ConfigureDefender Test-CDWindowsClient { $true }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('d4f940ab-401b-4efc-aadc-ad5f3c50688a', 'a8f5898e-1dc8-49a9-9878-85004b8a61e6'); AttackSurfaceReductionRules_Actions = @(2, 2) } }
		{ Set-CDASRRule -GUID $Script:Office, $Script:Webshell -Action Audit } | Should -Not -Throw
		$global:CDTestAudit | Should -Match $Script:Webshell
		$global:CDTestAudit | Should -Not -Match 'skipped'
	}

	It 'on a client that rule alone says why nothing changed' {
		Mock -ModuleName ConfigureDefender Test-CDWindowsClient { $true }
		{ Set-CDASRRule -GUID $Script:Webshell -Action Audit } | Should -Throw 'Not changed: this rule works only on Windows Server*'
	}

	It 'on a server that rule must show up in the read-back' {
		Mock -ModuleName ConfigureDefender Test-CDWindowsClient { $false }
		{ Set-CDASRRule -GUID $Script:Office, $Script:Webshell -Action Audit } | Should -Throw 'Not confirmed*'
	}
}

Describe '311: which threats are active is not known' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Get-MpThreatDetection {
			foreach ($Id in 1, 2, 3) { [PSCustomObject]@{ ThreatID = $Id; InitialDetectionTime = (Get-Date).AddDays(-$Id); ThreatStatusID = 1; CleaningActionID = 2; DetectionSourceTypeID = 3; CurrentThreatExecutionStatusID = 1 } }
		}
	}

	It 'a failed read: Active throws, All shows every row as not known' {
		Mock -ModuleName ConfigureDefender Get-MpThreat { throw 'service stopped' }
		{ Get-CDThreatDetection -Filter Active -WarningAction SilentlyContinue } | Should -Throw '*could not be read: service stopped*'
		$Rows = @(Get-CDThreatDetection -Filter All -WarningAction SilentlyContinue)
		$Rows.Count | Should -Be 3
		@($Rows | Where-Object { $null -eq $_.IsActive }).Count | Should -Be 3
	}

	It 'a detection without details stays in the Active list; one that is not active does not' {
		Mock -ModuleName ConfigureDefender Get-MpThreat {
			[PSCustomObject]@{ ThreatID = 1; ThreatName = 'A'; SeverityID = 5; CategoryID = 8; IsActive = $true }
			[PSCustomObject]@{ ThreatID = 2; ThreatName = 'B'; SeverityID = 5; CategoryID = 8; IsActive = $false }
		}
		@(Get-CDThreatDetection -Filter Active).ThreatID | Should -Be 1, 3
	}
}

Describe '312: Controlled Folder Access modes' {
	It 'from <Old> to <New> asks: <Asks>' -TestCases @(
		@{ Old = 1; New = 3; Asks = $true }, @{ Old = 3; New = 1; Asks = $false }, @{ Old = 3; New = 2; Asks = $true }
		@{ Old = 2; New = 4; Asks = $true }, @{ Old = 0; New = 3; Asks = $false }
	) {
		param($Old, $New, $Asks)
		[bool](& (Get-Module ConfigureDefender) { param($V, $C) Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value $V -Current $C } $New $Old) | Should -Be $Asks
	}
}

Describe '313: an earlier capture in the Verbose log' {
	It '<Case> gives <Expected>' -TestCases @(
		@{ Case = 'an event'; Reader = { [PSCustomObject]@{ Id = 1 } }; Expected = $true }
		@{ Case = 'an empty log'; Reader = { Write-Error -Message 'none' -ErrorId 'NoMatchingEventsFound' -ErrorAction Stop }; Expected = $false }
		@{ Case = 'a log that cannot be read'; Reader = { throw 'denied' }; Expected = $true }
	) {
		param($Reader, $Expected)
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\Trace-SmartAppControl.ps1'), [ref]$null, [ref]$null)
		$If  = $Ast.Find({ param($N) $N -is [System.Management.Automation.Language.IfStatementAst] -and $N.Extent.Text -match '^if \(\$Enabled -eq \$false\)' }, $true)
		$If.Extent.Text | Should -Match '-Oldest'
		Set-Item -Path Function:Get-WinEvent -Value $Reader
		$Channel = 'x'; $Enabled = $false; $HasEvents = $null
		. ([scriptblock]::Create($If.Extent.Text))
		$HasEvents | Should -Be $Expected
		$Channel | Should -Be 'x'
	}
}

Describe '314 to 316: what the status bar says' {
	BeforeAll {
		. ([scriptblock]::Create((& $Script:GetText 'GUI-Helpers.ps1' 'Get-CDStatusKind')))
		. ([scriptblock]::Create((& $Script:GetText 'GUI-Helpers.ps1' 'Get-CDRemoveSummary')))
		. ([scriptblock]::Create((& $Script:GetText 'GUI-Tab-ThreatEvents.ps1' 'Invoke-SacLoggingOff')))
		function Get-CDSRP { @{ DataObject = $null } }
		function Write-MyCatchAudit { }
	}

	It 'a failed removal names the entry and the reason, in red' {
		$Text = Get-CDRemoveSummary -Removed 0 -Failure "'C:\x': Tamper Protection is on", "'C:\y': z"
		$Text | Should -Be "Removed 0, 2 error(s). First one: 'C:\x': Tamper Protection is on"
		Get-CDStatusKind $Text | Should -Be 'Error'
		Get-CDRemoveSummary -Removed 2 -What ' missing application(s)' | Should -Be 'Removed 2 missing application(s).'
	}

	It 'no tab counts errors without keeping their text' {
		foreach ($File in 'GUI-Tab-Exclusions.ps1', 'GUI-Tab-CFA.ps1')
		{ [System.IO.File]::ReadAllText((Join-Path $Script:ModulePath "Scripts\$File")) | Should -Not -Match '\$ErrCount' }
	}

	It 'red: <_>' -ForEach @('Half-finished edit: the new entry was added', 'Edit stopped at the first step (x)', 'NOT confirmed: x') {
		Get-CDStatusKind $_ | Should -Be 'Error'
	}

	It 'an auto-off task that is still there is reported (Watchdog <Watchdog>)' -TestCases @(@{ Watchdog = 'NOT removed'; Left = $true }, @{ Watchdog = 'removed'; Left = $false }) {
		param($Watchdog, $Left)
		$Script:Answer = [PSCustomObject]@{ Error = $null; Result = [PSCustomObject]@{ Channel = 'x'; Watchdog = $Watchdog } }
		function Invoke-CDRequest { $Script:Answer }
		$Off = Invoke-SacLoggingOff
		$Off.Ok | Should -BeTrue
		[bool]$Off.Note | Should -Be $Left
		Get-CDStatusKind ('SAC allow logging turned OFF.' + $Off.Note) | Should -Be $(if ($Left) { 'Error' } else { 'Success' })
	}

	It 'all three places that switch it off show that note' {
		$Text = [System.IO.File]::ReadAllText((Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1'))
		[regex]::Matches($Text, 'Off\.Note').Count | Should -Be 3
	}
}
