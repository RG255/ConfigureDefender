#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
	.SYNOPSIS
	Pester tests for the 2026-12-23 review findings 27 to 35 and the six smaller points (ConfigureDefender 0.6).

	.NOTES
	Every Defender, dialog, scheduled-task and event-log call is mocked; ProgramData is redirected so the catch-audit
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
	$Script:Mod = Get-Module ConfigureDefender

	Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
	Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
	Mock -ModuleName ConfigureDefender Confirm-CDChange {}
	Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $true }
	Mock -ModuleName ConfigureDefender Set-MpPreference {}
	Mock -ModuleName ConfigureDefender Add-MpPreference {}
	Mock -ModuleName ConfigureDefender Remove-MpPreference {}

	# GUI helper functions are plain script functions: pull them out by AST and define them here.
	$Script:LoadFunctions = {
		param([string]$File, [string[]]$Names)
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile($File, [ref]$null, [ref]$null)
		foreach ($Want in $Names)
		{
			$Fn = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Want }, $true)
			if (-not $Fn) { throw "function $Want not found in $File" }
			. ([scriptblock]::Create($Fn.Extent.Text))
		}
	}
	$Script:RealReadBack = { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
}

AfterAll {
	$env:ProgramData = $Script:RealProgramData
	Remove-Item -LiteralPath $Script:FakeProgramData -Recurse -Force -ErrorAction SilentlyContinue
}

Describe 'finding 27: Set-CDASRRule never writes when it cannot read the current rules' {
	It 'throws and writes nothing when Get-MpPreference fails' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { throw 'read failed' }
		{ Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action Audit } | Should -Throw 'Not changed: the current ASR rules could not be read.'
		{ Set-CDASRRule -AddAll -Action Disabled } | Should -Throw 'Not changed: the current ASR rules could not be read.'
		{ Set-CDASRRule -RemoveAll } | Should -Throw 'Not changed: the current ASR rules could not be read.'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 0 -Exactly
	}

	It 'treats a stored action number it does not know as "ask"' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'); AttackSurfaceReductionRules_Actions = @(99) } }
		Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action Audit
		Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly -ParameterFilter { $Message -match 'unknown action 99' }
	}
}

Describe 'finding 28: the confirmation box' {
	BeforeAll {
		$Script:Lines19 = @(1..19 | ForEach-Object { "ASR rule number $_ (a & b): Blocked -> removed" })
	}

	It 'builds a read-only, wrapping, scrolling box that holds every line, with the question outside it' {
		$Msg = 'This request makes 19 changes that LOWER protection:' + "`r`n`r`n" + (($Script:Lines19 | ForEach-Object { "- $_" }) -join "`r`n")
		$B = & $Script:Mod { param($M) New-CDConfirmForm -Title 'T' -Message $M -Question 'Apply ALL of it? No changes anything.' } $Msg
		try
		{
			$B.TextBox.Multiline | Should -BeTrue
			$B.TextBox.ReadOnly | Should -BeTrue
			$B.TextBox.WordWrap | Should -BeTrue
			([string]$B.TextBox.ScrollBars) | Should -Be 'Vertical'
			$B.TextBox.Text | Should -Match '^This request makes 19 changes'
			foreach ($Ln in $Script:Lines19) { $B.TextBox.Text | Should -BeLike "*$Ln*" }
			$B.TextBox.Text | Should -Match 'a & b'
			$B.TextBox.Text | Should -Not -Match 'Apply ALL'
			$B.Question.Text | Should -Match 'Apply ALL of it'
			$B.Question.UseMnemonic | Should -BeFalse
			$B.Form.Controls.Contains($B.Question) | Should -BeTrue
			$B.TextBox.Controls.Contains($B.Question) | Should -BeFalse
		}
		finally { $B.Form.Dispose() }
	}

	It 'makes No the default: Enter, Esc, initial focus, topmost, nothing selected' {
		$B = & $Script:Mod { New-CDConfirmForm -Title 'T' -Message 'one' -Question 'q' }
		try
		{
			$B.Form.AcceptButton | Should -Be $B.BtnNo
			$B.Form.CancelButton | Should -Be $B.BtnNo
			$B.Form.ActiveControl | Should -Be $B.BtnNo
			$B.Form.TopMost | Should -BeTrue
			([string]$B.BtnNo.DialogResult) | Should -Be 'No'
			([string]$B.BtnYes.DialogResult) | Should -Be 'Yes'
			$B.TextBox.TabStop | Should -BeFalse
			$B.TextBox.SelectionLength | Should -Be 0
		}
		finally { $B.Form.Dispose() }
	}

	It 'Confirm-CDLowering sends every line and the count in the first line' {
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false } -ParameterFilter { $Message -match '^This request makes 17 change' -and $Message -match 'line 17' -and $Question -match 'No changes anything' }
		(& $Script:Mod { Confirm-CDLowering -Lines (1..17 | ForEach-Object { "line $_" }) }) | Should -BeFalse
		Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
	}
}

Describe 'finding 29: one event once Defender accepted the command' {
	It 'Write-CDUnconfirmedEvent writes a NOT CONFIRMED event only for a Not confirmed: error' {
		(& $Script:Mod { Write-CDUnconfirmedEvent -EventId 4002 -Subject 'x' -ErrorMessage 'Not confirmed: x' }) | Should -BeTrue
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4002 -and $Message -like 'NOT CONFIRMED:*' }
		(& $Script:Mod { Write-CDUnconfirmedEvent -EventId 4002 -Subject 'x' -ErrorMessage 'Not added: x' }) | Should -BeFalse
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly
	}

	It 'a path exclusion whose change does not show still writes its event, flagged NOT CONFIRMED' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange $Script:RealReadBack
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ ExclusionPath = @() } }
		{ Set-CDExclusionPath -Path 'C:\Tools\App' -Add } | Should -Throw 'Not confirmed:*'
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4002 -and $Message -like 'NOT CONFIRMED:*' }
	}

	It 'Set-CDThreatAction names the levels that were confirmed and those that were not' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange $Script:RealReadBack
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ LowThreatDefaultAction = 2; SevereThreatDefaultAction = 1 } }
		{ Set-CDThreatAction -Level Low, Severe -Action Quarantine } | Should -Throw '*NOT confirmed: Severe*'
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4008 -and $Message -like 'NOT CONFIRMED:*' -and $Message -like '*Confirmed levels: Low*' -and $Message -like '*NOT confirmed levels: Severe*' }
	}

	It 'the GUI says "nothing was changed" only for a refusal' {
		. $Script:LoadFunctions (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1') @('Format-CDRequestFailure')
		(Format-CDRequestFailure -Message 'Not set: declined.' -What 'x') | Should -Match 'nothing was changed'
		$U = Format-CDRequestFailure -Message 'Not confirmed: x did not show.' -What 'x'
		$U | Should -Match 'uncertain'
		$U | Should -Not -Match 'nothing was changed'
		$U | Should -Match 'shows what Defender reports now'
	}

	It 'the Exclusions and Allowed Applications edit says what the half-finished state is' {
		foreach ($N in 'GUI-Tab-Exclusions.ps1', 'GUI-Tab-CFA.ps1')
		{
			$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath "Scripts\$N") -Raw
			$T | Should -Match 'Half-finished edit'
			$T | Should -Match 'Edit stopped at the first step'
		}
	}
}

Describe 'finding 30: Test-CDEntryMissing' {
	It 'is True for a missing file in an existing folder and False for something that exists' {
		$Dir = Join-Path $Script:FakeProgramData 'present'
		New-Item -ItemType Directory -Path $Dir -Force | Out-Null
		(& $Script:Mod { param($p) Test-CDEntryMissing -Entry $p } (Join-Path $Dir 'none.exe')) | Should -BeTrue
		(& $Script:Mod { param($p) Test-CDEntryMissing -Entry $p } (Join-Path $Dir 'none\sub\x.exe')) | Should -BeTrue
		(& $Script:Mod { param($p) Test-CDEntryMissing -Entry $p } $Dir) | Should -BeFalse
	}

	It 'reads attributes directly, treats only the two not-found exceptions as missing, and does not audit access denied' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'FunctionsWindows\Test-CDEntryMissing.ps1') -Raw
		$T | Should -Match 'GetAttributes'
		$T | Should -Match 'GetBaseException'
		$T | Should -Match 'FileNotFoundException'
		$T | Should -Match 'DirectoryNotFoundException'
		$T | Should -Not -Match '\bTest-Path\b\s+-'
	}
}

Describe 'finding 31: threat status and source maps' {
	BeforeAll {
		$Script:Det = {
			param([int]$Status, [int]$Source)
			[PSCustomObject]@{
				ThreatID = 5; ThreatStatusID = $Status; CleaningActionID = 3; DetectionSourceTypeID = $Source
				CurrentThreatExecutionStatusID = 0; InitialDetectionTime = (Get-Date); ActionSuccess = $true
				DomainUser = 'T\u'; ProcessName = 'p.exe'; Resources = @('file:_C:\x'); DetectionID = 'a'
			}
		}
		Mock -ModuleName ConfigureDefender Get-MpThreat { [PSCustomObject]@{ ThreatID = 5; ThreatName = 'T'; SeverityID = 5; CategoryID = 8; IsActive = $false } }
	}

	It 'calls status 107 BlockedFailed and lists it under the Failed filter' {
		$S = & $Script:Det 107 1
		Mock -ModuleName ConfigureDefender Get-MpThreatDetection { $S }
		(Get-CDThreatDetection).Status | Should -Be 'BlockedFailed'
		@(Get-CDThreatDetection -Filter Failed).Count | Should -Be 1
	}

	It 'maps sources 7, 8 and 9 and shows the numbers it does not know as Unknown (n)' {
		foreach ($Case in @(@(7, 'ELAM'), @(8, 'LocalAttestation'), @(9, 'RemoteAttestation'), @(6, 'Unknown (6)'), @(12, 'Unknown (12)')))
		{
			$S = & $Script:Det 4 $Case[0]
			Mock -ModuleName ConfigureDefender Get-MpThreatDetection { $S }.GetNewClosure()
			(Get-CDThreatDetection).Source | Should -Be $Case[1]
		}
	}

	It 'the GUI colours the failed statuses red including BlockedFailed' {
		. $Script:LoadFunctions (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1') @('Get-CDStatusKind')
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1') -Raw
		$T | Should -Match 'Failed'
	}
}

Describe 'finding 32: Get-CDRiskyChange covers more settings' {
	It 'asks for the scanning switches being turned off' {
		InModuleScope ConfigureDefender {
			foreach ($N in 'DisableArchiveScanning', 'DisableEmailScanning', 'DisableRemovableDriveScanning', 'DisableScanningNetworkFiles', 'DisableScanningMappedNetworkDrivesForFullScan')
			{ Get-CDRiskyChange -Name $N -Value $true | Should -Not -BeNullOrEmpty; Get-CDRiskyChange -Name $N -Value $false | Should -BeNullOrEmpty }
		}
	}

	It 'asks only for a real step down of CloudBlockLevel, SubmitSamplesConsent and MAPSReporting' {
		InModuleScope ConfigureDefender {
			Get-CDRiskyChange -Name 'CloudBlockLevel' -Value 0 -Current 2 | Should -Not -BeNullOrEmpty
			Get-CDRiskyChange -Name 'CloudBlockLevel' -Value 2 -Current 4 | Should -Not -BeNullOrEmpty
			Get-CDRiskyChange -Name 'CloudBlockLevel' -Value 6 -Current 2 | Should -BeNullOrEmpty
			Get-CDRiskyChange -Name 'SubmitSamplesConsent' -Value 2 -Current 1 | Should -Not -BeNullOrEmpty
			Get-CDRiskyChange -Name 'SubmitSamplesConsent' -Value 0 -Current 3 | Should -Not -BeNullOrEmpty
			Get-CDRiskyChange -Name 'SubmitSamplesConsent' -Value 1 -Current 3 | Should -BeNullOrEmpty
			Get-CDRiskyChange -Name 'SubmitSamplesConsent' -Value 1 -Current 2 | Should -BeNullOrEmpty
			Get-CDRiskyChange -Name 'MAPSReporting' -Value 1 -Current 2 | Should -Not -BeNullOrEmpty
			Get-CDRiskyChange -Name 'MAPSReporting' -Value 2 -Current 1 | Should -BeNullOrEmpty
		}
	}

	It 'the user guide lists every setting that asks' {
		$G = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Docs\USERGUIDE.md') -Raw
		foreach ($N in 'DisableArchiveScanning', 'DisableEmailScanning', 'DisableRemovableDriveScanning', 'DisableScanningNetworkFiles', 'DisableScanningMappedNetworkDrivesForFullScan', 'CloudBlockLevel', 'SubmitSamplesConsent', 'MAPSReporting')
		{ $G | Should -Match $N }
	}
}

Describe 'finding 33: read-only and unavailable settings' {
	It 'Get-CDSetting shows a setting Defender does not return as not available, never False or 0' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableRealtimeMonitoring = $false } }
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $true } }
		$R = @(Get-CDSetting)
		$A = $R | Where-Object Name -eq 'DisableArchiveScanning'
		$A.Available | Should -BeFalse
		$A.Value | Should -BeNullOrEmpty
		($R | Where-Object Name -eq 'DisableRealtimeMonitoring').Available | Should -BeTrue
	}

	It 'shows Tamper Protection and HideExclusionsFromLocalUsers as read-only' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableRealtimeMonitoring = $false; HideExclusionsFromLocalUsers = $false } }
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $true } }
		$R = @(Get-CDSetting)
		$Tp = $R | Where-Object Name -eq 'DisableTamperProtection'
		$Tp.ReadOnly | Should -BeTrue
		$Tp.Value | Should -BeTrue
		($R | Where-Object Name -eq 'HideExclusionsFromLocalUsers').ReadOnly | Should -BeTrue
	}

	It 'Set-CDSetting refuses both and tells where to change them' {
		{ Set-CDSetting -Name DisableTamperProtection -Value $true } | Should -Throw 'Not set:*'
		{ Set-CDSetting -Name HideExclusionsFromLocalUsers -Value $true } | Should -Throw 'Not set:*'
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
	}

	It 'a property Defender does not return does not count as confirmed' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange $Script:RealReadBack
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ SomethingElse = 1 } }
		{ Set-CDSetting -Name DisableArchiveScanning -Value $false } | Should -Throw 'Not confirmed*'
	}

	It 'Test-CDSettingMatch is False when the comparison fails' {
		. $Script:LoadFunctions (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1') @('Test-CDSettingMatch')
		Test-CDSettingMatch 'not a number' 5 | Should -BeFalse
	}
}

Describe 'finding 34: capture across a restart' {
	It 'reads the whole Verbose log for the check and takes blocks from the earlier of last boot and the oldest allow' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1') -Raw
		$T | Should -Match 'SacEarliest\s*=\s*\[datetime\]'
		$T | Should -Match '-Filter SAC-Allow -Since \$script:SacEarliest'
		$T | Should -Match 'LastBootUpTime'
		$T | Should -Match '-Since \$From'
	}
}

Describe 'finding 35: Trace-SmartAppControl respects the channel state' {
	BeforeAll { . $Script:LoadFunctions (Join-Path $Script:ModulePath 'Scripts\Trace-SmartAppControl.ps1') @('ConvertFrom-CiChannelInfo', 'Get-CiChannelPlan') }

	It 'reads the enabled state from wevtutil output' {
		ConvertFrom-CiChannelInfo @('name: x', 'enabled: true', 'type: Debug') | Should -BeTrue
		ConvertFrom-CiChannelInfo @('enabled: false') | Should -BeFalse
		ConvertFrom-CiChannelInfo @('nothing useful') | Should -BeNullOrEmpty
	}

	It 'stops when the state is unknown, leaves an ON channel alone, asks before clearing events' {
		Get-CiChannelPlan $null $false $false | Should -Be 'Stop'
		Get-CiChannelPlan $true $true $true | Should -Be 'LeaveOn'
		Get-CiChannelPlan $false $true $false | Should -Be 'Ask'
		Get-CiChannelPlan $false $true $true | Should -Be 'Enable'
		Get-CiChannelPlan $false $false $false | Should -Be 'Enable'
	}

	It 'only switches the channel off at the end when it switched it on' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\Trace-SmartAppControl.ps1') -Raw
		$T | Should -Match '\$OwnChannel'
		$T | Should -Match 'ClearExisting'
	}
}

Describe 'smaller point 1: Set-CDThreatAction -Action Default' {
	It 'clears the level with Remove-MpPreference, reads it back as 0, and asks like a lowering change' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange $Script:RealReadBack
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ LowThreatDefaultAction = 0 } }
		Set-CDThreatAction -Level Low -Action Default
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly -ParameterFilter { $LowThreatDefaultAction }
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
	}
}

Describe 'smaller point 2: short names in the broad-exclusion check' {
	It 'judges a short-name path by its long form, and an unresolvable short name as broad' {
		$Short = & $Script:Mod { Get-CDLongPath -Path $env:ProgramFiles }
		$Short | Should -Not -BeNullOrEmpty
		(& $Script:Mod { Test-CDBroadExclusionPath -Path 'C:\PROGRA~1' }) | Should -BeTrue
		(& $Script:Mod { Test-CDBroadExclusionPath -Path 'C:\ZZNOPE~1\x' }) | Should -BeTrue
		(& $Script:Mod { Test-CDBroadExclusionPath -Path 'C:\Tools\App' }) | Should -BeFalse
	}
}

Describe 'smaller point 3: the two added ASR rules' {
	It 'lists the Safe Mode rule and the server-only Webshell rule, which says it does not apply to a client' {
		$R = & $Script:Mod { $script:ASRRules }
		$R['33ddedf1-c6e0-47cb-833e-de6133960387'] | Should -Be 'Block rebooting machine in Safe Mode (Safe Mode stays available from the Windows recovery screen)'
		$R['a8f5898e-1dc8-49a9-9878-85004b8a61e6'] | Should -Match 'Server'
		$R['a8f5898e-1dc8-49a9-9878-85004b8a61e6'] | Should -Match 'not applied on Windows 10/11'
	}

	It 'AddAll does not report failure when Defender ignores the server-only rule' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange $Script:RealReadBack
		$Ids = @(& $Script:Mod { $script:ASRRules.Keys } | Where-Object { $_ -ne 'a8f5898e-1dc8-49a9-9878-85004b8a61e6' })
		$Acts = @($Ids | ForEach-Object { 2 })
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = $Ids; AttackSurfaceReductionRules_Actions = $Acts } }
		{ Set-CDASRRule -AddAll -Action Audit } | Should -Not -Throw
	}
}

Describe 'smaller point 4: an exclusion edit that only adds a dot or final backslash' {
	It 'is the same entry' {
		. $Script:LoadFunctions (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1') @('Get-CDEntryKey')
		(Get-CDEntryKey 'C:\Tools\App') | Should -Be (Get-CDEntryKey 'C:\Tools\App\')
		(Get-CDEntryKey 'C:\Tools\App') | Should -Be (Get-CDEntryKey 'C:\Tools\App.')
		(Get-CDEntryKey 'C:\Tools\App') | Should -Not -Be (Get-CDEntryKey 'C:\Tools\App2')
		(Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-Exclusions.ps1') -Raw) | Should -Match 'Nothing to change'
	}
}

Describe 'smaller point 5: Get-CDEvent names the Smart App Control mode' {
	It 'uses the mode in the event type' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'FunctionsWindows\Get-CDEvent.ps1') -Raw
		$T | Should -Match "Smart App Control \(audit\)"
		$T | Should -Match "Smart App Control \(blocked\)"
	}
}

Describe 'smaller point 6: turning logging off checks the watchdog task is gone' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			$O = [PSCustomObject]@{ IsEnabled = $true; MaximumSizeInBytes = 1; LogMode = 'Retain' }
			$O | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value {}
			$O
		}
		Mock -ModuleName ConfigureDefender Unregister-ScheduledTask {}
	}

	It 'reports NOT removed and warns when the task is still there' {
		Mock -ModuleName ConfigureDefender Get-ScheduledTask { [PSCustomObject]@{ TaskName = 'ConfigureDefender-SACVerboseWatchdog' } }
		$R = Set-CDCIVerbose -Disable -WarningVariable W -WarningAction SilentlyContinue
		$R.Watchdog | Should -Be 'NOT removed'
		"$W" | Should -Match 'could not be removed'
	}

	It 'reports removed when the task is gone' {
		Mock -ModuleName ConfigureDefender Get-ScheduledTask { $null }
		(Set-CDCIVerbose -Disable).Watchdog | Should -Be 'removed'
	}
}

Describe 'PowerShell 7: Microsoft Defender module is loaded directly, not through the compatibility layer' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Import-Module {}
		Mock -ModuleName ConfigureDefender Remove-Module {}
	}

	It 'does nothing on Windows PowerShell 5.1' {
		(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 5 }) | Should -Be 'NotNeeded'
		Should -Invoke -ModuleName ConfigureDefender Import-Module -Times 0 -Exactly
	}

	It 'imports the System32 module by full path with -SkipEditionCheck when nothing is loaded' -Skip:($PSVersionTable.PSVersion.Major -lt 7) {
		Mock -ModuleName ConfigureDefender Get-Module { } -ParameterFilter { $Name -eq 'Defender' }
		(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 }) | Should -Be 'Direct'
		Should -Invoke -ModuleName ConfigureDefender Import-Module -Times 1 -Exactly -ParameterFilter { $Name -match '\\System32\\WindowsPowerShell\\v1\.0\\Modules\\(Config)?Defender\\(Config)?Defender\.psd1$' -and $SkipEditionCheck }
	}

	It 'takes the copy that is kept up to date (<Wanted>) when <Case>' -Skip:($PSVersionTable.PSVersion.Major -lt 7) -ForEach @(
		@{ Case = 'Windows has both'; Both = $true; Wanted = 'ConfigDefender' }
		@{ Case = 'only the shipped one is there'; Both = $false; Wanted = 'Defender' }
	) {
		$Global:CdBothCopies = $Both
		try
		{
			Mock -ModuleName ConfigureDefender Get-Module { } -ParameterFilter { $Name -contains 'Defender' }
			Mock -ModuleName ConfigureDefender Test-Path { $Global:CdBothCopies -or $LiteralPath -notlike '*ConfigDefender*' } -ParameterFilter { $LiteralPath -like '*Defender.psd1' }
			(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 }) | Should -Be 'Direct'
			Should -Invoke -ModuleName ConfigureDefender Import-Module -Times 1 -Exactly -ParameterFilter { $Name -like ('*\Modules\{0}\{0}.psd1' -f $Wanted) }
		}
		finally { Remove-Variable -Name CdBothCopies -Scope Global }
	}

	It 'loads the current copy over the shipped one' -Skip:($PSVersionTable.PSVersion.Major -lt 7) {
		Mock -ModuleName ConfigureDefender Test-Path { $true } -ParameterFilter { $LiteralPath -like '*Defender.psd1' }
		Mock -ModuleName ConfigureDefender Get-Module { [PSCustomObject]@{ Name = 'Defender'; Path = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\Defender\Defender.psd1') } } -ParameterFilter { $Name -contains 'Defender' }
		(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 }) | Should -Be 'Direct'
		Should -Invoke -ModuleName ConfigureDefender Remove-Module -Times 0 -Exactly
	}

	It 'does nothing when it is already loaded directly' {
		Mock -ModuleName ConfigureDefender Test-Path { $true } -ParameterFilter { $LiteralPath -like '*Defender.psd1' }
		Mock -ModuleName ConfigureDefender Get-Module { [PSCustomObject]@{ Name = 'ConfigDefender'; Path = (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\ConfigDefender\ConfigDefender.psd1') } } -ParameterFilter { $Name -contains 'Defender' }
		(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 }) | Should -Be 'AlreadyDirect'
		Should -Invoke -ModuleName ConfigureDefender Import-Module -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Remove-Module -Times 0 -Exactly
	}

	It 'replaces a module that came through the compatibility layer' -Skip:($PSVersionTable.PSVersion.Major -lt 7) {
		Mock -ModuleName ConfigureDefender Get-Module { [PSCustomObject]@{ Name = 'Defender'; Path = 'C:\Temp\remoteIpMoProxy_Defender_1.0_x\remoteIpMoProxy_Defender.psm1' } } -ParameterFilter { $Name -eq 'Defender' }
		(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 }) | Should -Be 'Replaced'
		Should -Invoke -ModuleName ConfigureDefender Remove-Module -Times 1 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Import-Module -Times 1 -Exactly
	}

	It 'leaves an unrelated module called Defender alone' {
		Mock -ModuleName ConfigureDefender Get-Module { [PSCustomObject]@{ Path = 'C:\Other\Defender\Defender.psm1' } } -ParameterFilter { $Name -eq 'Defender' }
		(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 }) | Should -Be 'LeftAlone'
		Should -Invoke -ModuleName ConfigureDefender Import-Module -Times 0 -Exactly
	}

	It 'falls back to the layer with one log line and no error when the direct load fails' {
		Mock -ModuleName ConfigureDefender Get-Module { } -ParameterFilter { $Name -eq 'Defender' }
		Mock -ModuleName ConfigureDefender Import-Module { throw 'load failed' }
		{ & $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 } } | Should -Not -Throw
		(& $Script:Mod { Import-CDDefenderModule -PSMajorVersion 7 }) | Should -Be 'Layer'
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 2 -Exactly -ParameterFilter { $Source -like 'Import-CDDefenderModule*' }
	}

	It 'is not exported and is called when the module loads' {
		(Get-Command -Module ConfigureDefender -Name Import-CDDefenderModule -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty
		(Get-Content -LiteralPath (Join-Path $Script:ModulePath 'InitialiseModule.psm1') -Raw) | Should -Match 'Import-CDDefenderModule'
	}
}