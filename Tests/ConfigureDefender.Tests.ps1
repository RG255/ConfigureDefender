#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
	.SYNOPSIS
	Pester tests for the ConfigureDefender module v0.1

	.DESCRIPTION
	Unit test suite for ConfigureDefender module v0.1 including:
	- Module import and manifest verification
	- Data structure verification (ASR rule table, bidirectional option lookups)
	- Get-CD* function behaviour with mocked Get-MpPreference
	- Set-CD* function behaviour with mocked Set/Add/Remove-MpPreference
	- Parameter validation

	Tests do NOT require Defender to be running and do NOT modify system configuration.
	All Defender cmdlets are mocked.

	.NOTES
	Version: 1.0 2026-03-11
	Run with: Invoke-Pester -Path .\ConfigureDefender.Tests.ps1 -Output Detailed
#>

BeforeAll {
	$Script:ModulePath = Split-Path -Parent $PSScriptRoot
	# Isolation: the vendored catch-audit writers build their log and spill paths from $env:ProgramData, so point it at a scratch
	# folder for the whole run (restored in AfterAll). A test that reaches a catch block can then never touch the machine's real
	# CatchAudit folder. The hygiene tests below still compare the REAL folder (found through the API, not the variable).
	$Script:RealProgramData = $env:ProgramData
	$Script:FakeProgramData = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('CDTestProgramData-' + [guid]::NewGuid().ToString('N'))
	New-Item -ItemType Directory -Path $Script:FakeProgramData -Force | Out-Null
	$env:ProgramData = $Script:FakeProgramData
	Remove-Module -Name ConfigureDefender -Force -ErrorAction SilentlyContinue
	Import-Module "$Script:ModulePath\ConfigureDefender.psd1" -Force

	# Fingerprint of the machine's real persisted catch-audit log; the last Describe fails if the suite changed it.
	$Script:CatchAuditPath = Join-Path -Path ([Environment]::GetFolderPath('CommonApplicationData')) -ChildPath 'CatchAudit\CatchAudit.jsonl'
	$Script:CatchAuditHashBefore = if (Test-Path -LiteralPath $Script:CatchAuditPath) { (Get-FileHash -LiteralPath $Script:CatchAuditPath -Algorithm SHA256).Hash } else { 'ABSENT' }

	# Same idea for the spill folder and the Application event log: the suite must write to neither.
	$Script:SpillPath = Join-Path -Path ([Environment]::GetFolderPath('CommonApplicationData')) -ChildPath 'CatchAudit\Spill'
	$Script:GetSpillList = { if (Test-Path -LiteralPath $Script:SpillPath) { (@(Get-ChildItem -LiteralPath $Script:SpillPath -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object { '{0}|{1}|{2}' -f $_.FullName, $_.Length, $_.LastWriteTimeUtc.Ticks } | Sort-Object) -join "`n") } else { 'ABSENT' } }
	$Script:SpillBefore = & $Script:GetSpillList
	$Script:GetAuditEventCount = { try { @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'ConfigureDefender' } -ErrorAction Stop).Count } catch { 0 } }
	$Script:AuditEventsBefore = & $Script:GetAuditEventCount

	# No test may reach the real Application event log (the audit source is registered on first write). Tests of the audit
	# calls themselves re-mock this inside their own Describe and assert on it.
	Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}

	# The read-back after each change and the elevated confirmation dialog are mocked for every test: no test may poll Defender
	# or show a real dialog. Tests of those helpers re-mock them (or call them with their own mocks) inside their own Describe.
	Mock -ModuleName ConfigureDefender Confirm-CDChange {}
	Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $true }

	# Shared mock MpPreference used across multiple test blocks
	$Script:MpPref = [PSCustomObject]@{
		AttackSurfaceReductionRules_Ids               = @('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550')
		AttackSurfaceReductionRules_Actions           = @(1)  # Blocked
		EnableNetworkProtection                       = 2     # Audit
		EnableControlledFolderAccess                  = 1     # Enabled
		ControlledFolderAccessProtectedFolders        = @('C:\Users\Documents', 'C:\Users\Pictures')
		AttackSurfaceReductionOnlyExclusions          = @('C:\MyApp\', 'C:\Tools\helper.exe')
		ControlledFolderAccessAllowedApplications     = @('C:\Windows\notepad.exe', 'C:\fake\missing.exe')
	}
}

AfterAll {
	Remove-Module -Name ConfigureDefender -Force -ErrorAction SilentlyContinue
	$env:ProgramData = $Script:RealProgramData
	if ($Script:FakeProgramData -and (Test-Path -LiteralPath $Script:FakeProgramData)) { Remove-Item -LiteralPath $Script:FakeProgramData -Recurse -Force -ErrorAction SilentlyContinue }
}

# ============================================================
Describe 'Module Import' {
	It 'Should import without errors' {
		Get-Module -Name ConfigureDefender | Should -Not -BeNullOrEmpty
	}

	It 'Should be version 0.6' {
		(Get-Module -Name ConfigureDefender).Version.ToString() | Should -Be '0.6'
	}

	It 'requires the live NamedPipe version exactly (Modules\NamedPipe\LiveVersion.psd1)' {
		$Req = @((Import-PowerShellDataFile (Join-Path $Script:ModulePath 'ConfigureDefender.psd1')).RequiredModules)
		$Req.Count | Should -Be 1
		$Req[0].ModuleName | Should -BeExactly 'NamedPipe'
		$Live = (Import-PowerShellDataFile -LiteralPath (Join-Path (Split-Path (Split-Path $Script:ModulePath)) 'NamedPipe\LiveVersion.psd1')).LiveVersion
		$Req[0].RequiredVersion | Should -BeExactly $Live
	}

	It 'Should have the correct GUID' {
		(Get-Module -Name ConfigureDefender).Guid.ToString() | Should -Be 'b4ddb8e6-c93f-4879-9209-31f600ad2a36'
	}

	It 'Should export exactly the expected public functions' {
		$Expected = @(
			'Get-CDASRRule', 'Get-CDEvent', 'Get-CDControlledFolder',
			'Get-CDNetworkProtection', 'Get-CDControlledFolderAccess',
			'Get-CDASRExclusion', 'Get-CDExclusionProcess',
			'Get-CDExclusionPath', 'Get-CDExclusionExtension',
			'Get-CDExclusionIpAddress', 'Get-CDAllowedApplication',
			'Get-CDSetting', 'Get-CDThreatAction', 'Get-CDThreatDetection', 'Get-CDSendRequestParam',
			'Set-CDASRRule', 'Set-CDASRExclusion', 'Set-CDExclusionProcess',
			'Set-CDExclusionPath', 'Set-CDExclusionExtension',
			'Set-CDExclusionIpAddress', 'Set-CDSetting', 'Set-CDThreatAction',
			'Set-CDControlledFolder', 'Set-CDAllowedApplication',
			'Set-CDControlledFolderAccess', 'Set-CDNetworkProtection', 'Set-CDCIVerbose',
			'Open-CDPipeSession', 'Close-CDPipeSession', 'Start-ConfigureDefenderGUI', 'Test-CDPipeSession',
			'Enable-MyCatchAudit', 'Disable-MyCatchAudit', 'Get-MyCatchAuditLog', 'Show-MyCatchAuditSummary',
			'Clear-MyCatchAuditLog', 'Invoke-MyCatchAuditTriage',
			'Clear-MyCatchAuditArchive', # 2026-09-16: archive-housekeeping addition (Invoke-FileManagement stays internal)
			'Enable-MyFunctionTrace', 'Disable-MyFunctionTrace', 'Clear-MyFunctionTraceLog', 'Clear-MyFunctionTraceArchive', # 2026-09-16: function-trace facility rollout
			'Protect-MyFunctionTraceFolder' # 2026-09-21: locks the trace folder ACL (or -Check); Enable-MyFunctionTrace warns when it is loose
		)
		$Exported = (Get-Module -Name ConfigureDefender).ExportedFunctions.Keys | Sort-Object
		Compare-Object -ReferenceObject ($Expected | Sort-Object) -DifferenceObject $Exported |
			Should -BeNullOrEmpty
	}
}

# ============================================================
Describe 'Data Structures' {
	It 'ASRRules should contain exactly 19 entries' {
		$Rules = (Get-Module ConfigureDefender).Invoke({ $script:ASRRules })
		$Rules.Count | Should -Be 19
	}

	It 'ASRRules keys should all be lowercase GUIDs' {
		$Rules = (Get-Module ConfigureDefender).Invoke({ $script:ASRRules })
		foreach ($Key in $Rules.Keys)
		{
			$Key | Should -Match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
		}
	}

	It 'ASRRules values should be non-empty strings' {
		$Rules = (Get-Module ConfigureDefender).Invoke({ $script:ASRRules })
		foreach ($Val in $Rules.Values)
		{
			$Val | Should -Not -BeNullOrEmpty
		}
	}

	It 'ASROptions: integer to string lookup' {
		$Opts = (Get-Module ConfigureDefender).Invoke({ $script:ASROptions })
		$Opts[0] | Should -Be 'Disabled'
		$Opts[1] | Should -Be 'Blocked'
		$Opts[2] | Should -Be 'Audit'
		$Opts[6] | Should -Be 'Warn'
	}

	It 'ASROptions: string to integer lookup (bidirectional)' {
		$Opts = (Get-Module ConfigureDefender).Invoke({ $script:ASROptions })
		$Opts['Disabled'] | Should -Be 0
		$Opts['Blocked']  | Should -Be 1
		$Opts['Audit']    | Should -Be 2
		$Opts['Warn']     | Should -Be 6
	}

	It 'NPOptions: integer to string lookup' {
		$Opts = (Get-Module ConfigureDefender).Invoke({ $script:NPOptions })
		$Opts[0] | Should -Be 'Disabled'
		$Opts[1] | Should -Be 'Enabled'
		$Opts[2] | Should -Be 'Audit'
	}

	It 'NPOptions: string to integer lookup (bidirectional)' {
		$Opts = (Get-Module ConfigureDefender).Invoke({ $script:NPOptions })
		$Opts['Disabled'] | Should -Be 0
		$Opts['Enabled']  | Should -Be 1
		$Opts['Audit']    | Should -Be 2
	}

	It 'ASREventID should be 1121' {
		(Get-Module ConfigureDefender).Invoke({ $script:ASREventID }) | Should -Be '1121'
	}

	It 'CFEventID should be 1123' {
		(Get-Module ConfigureDefender).Invoke({ $script:CFEventID }) | Should -Be '1123'
	}
}

# ============================================================
Describe 'Get-CDThreatDetection' {
	# Regression (2026-09-21): [int]$ThreatID threw for any ID above [int]::MaxValue, and Defender's IDs do
	# exceed it (a real detection had ID 2147725502), so the whole detection list was lost to the catch audit.
	BeforeAll {
		$Script:BigId = [Int64]2147725502
		Mock -ModuleName ConfigureDefender Get-MpThreat {
			return [PSCustomObject]@{ ThreatID = 2147725502; ThreatName = 'Test:Big.ID'; SeverityID = 5; CategoryID = 8; IsActive = $false }
		}
		Mock -ModuleName ConfigureDefender Get-MpThreatDetection {
			return [PSCustomObject]@{
				ThreatID = 2147725502; ThreatStatusID = 4; CleaningActionID = 3; DetectionSourceTypeID = 1
				CurrentThreatExecutionStatusID = 0; InitialDetectionTime = (Get-Date); ActionSuccess = $true
				DomainUser = 'TEST\user'; ProcessName = 'test.exe'; Resources = @('file:_C:\x'); DetectionID = 'abc'
			}
		}
	}

	It 'returns a detection whose ThreatID is above the 32-bit integer range, instead of throwing' {
		$Result = @(Get-CDThreatDetection)
		$Result.Count | Should -Be 1
		$Result[0].ThreatID | Should -Be $Script:BigId
	}

	It 'still resolves the threat name for that large ID (lookup key and detection ID use the same type)' {
		(Get-CDThreatDetection)[0].ThreatName | Should -Be 'Test:Big.ID'
	}

	It 'writes nothing to the catch audit for a large ID' {
		# In-memory list only. Clear-MyCatchAuditLog would MOVE the machine's real persisted CatchAudit.jsonl to an archive.
		$null = Get-MyCatchAuditLog -Clear
		$null = Get-CDThreatDetection
		@(Get-MyCatchAuditLog | Where-Object { $_.Source -like '*Get-CDThreatDetection*' }).Count | Should -Be 0
	}
}

# ============================================================
Describe 'Get-CDASRRule' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return $Script:MpPref }
	}

	It 'Should return exactly 19 objects' {
		@(Get-CDASRRule).Count | Should -Be 19
	}

	It 'Each object should have GUID, Action, Description properties' {
		Get-CDASRRule | ForEach-Object {
			$_.PSObject.Properties.Name | Should -Contain 'GUID'
			$_.PSObject.Properties.Name | Should -Contain 'Action'
			$_.PSObject.Properties.Name | Should -Contain 'Description'
		}
	}

	It 'Configured rule with action 1 should return Blocked' {
		$Rule = Get-CDASRRule | Where-Object { $_.GUID -eq 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' }
		$Rule.Action | Should -Be 'Blocked'
	}

	It 'Unconfigured rules should return Not Set' {
		$Unconfigured = Get-CDASRRule | Where-Object { $_.GUID -ne 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' }
		$Unconfigured | ForEach-Object { $_.Action | Should -Be 'Not Set' }
	}

	It 'Should return Not Set for all rules when Ids is null' {
		Mock -ModuleName ConfigureDefender Get-MpPreference {
			return [PSCustomObject]@{
				AttackSurfaceReductionRules_Ids     = $null
				AttackSurfaceReductionRules_Actions = $null
			}
		}
		Get-CDASRRule | ForEach-Object { $_.Action | Should -Be 'Not Set' }
	}

	It 'Should return Unknown for an unrecognised action value' {
		Mock -ModuleName ConfigureDefender Get-MpPreference {
			return [PSCustomObject]@{
				AttackSurfaceReductionRules_Ids     = @('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550')
				AttackSurfaceReductionRules_Actions = @(99)
			}
		}
		$Rule = Get-CDASRRule | Where-Object { $_.GUID -eq 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' }
		$Rule.Action | Should -Be 'Unknown (99)'
	}

	It 'Description should match the known rule table entry' {
		$Rule = Get-CDASRRule | Where-Object { $_.GUID -eq 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' }
		$Rule.Description | Should -Be 'Block executable content from email client and webmail'
	}
}

# ============================================================
Describe 'Get-CDNetworkProtection' {
	It 'Should return Value and Description properties' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableNetworkProtection = 0 } }
		$Result = Get-CDNetworkProtection
		$Result.PSObject.Properties.Name | Should -Contain 'Value'
		$Result.PSObject.Properties.Name | Should -Contain 'Description'
	}

	It 'Value 0 -> Disabled' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableNetworkProtection = 0 } }
		$Result = Get-CDNetworkProtection
		$Result.Value       | Should -Be 0
		$Result.Description | Should -Be 'Disabled'
	}

	It 'Value 1 -> Enabled' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableNetworkProtection = 1 } }
		$Result = Get-CDNetworkProtection
		$Result.Value       | Should -Be 1
		$Result.Description | Should -Be 'Enabled'
	}

	It 'Value 2 -> Audit' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableNetworkProtection = 2 } }
		$Result = Get-CDNetworkProtection
		$Result.Value       | Should -Be 2
		$Result.Description | Should -Be 'Audit'
	}

	It 'Unknown value -> Unknown description' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableNetworkProtection = 7 } }
		(Get-CDNetworkProtection).Description | Should -Be 'Unknown (7)'
	}
}

# ============================================================
Describe 'Get-CDControlledFolderAccess' {
	It 'Should return Value, Enabled, and Description properties' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableControlledFolderAccess = 0 } }
		$Result = Get-CDControlledFolderAccess
		$Result.PSObject.Properties.Name | Should -Contain 'Value'
		$Result.PSObject.Properties.Name | Should -Contain 'Enabled'
		$Result.PSObject.Properties.Name | Should -Contain 'Description'
	}

	It 'Value 0 -> Disabled, Enabled=$false' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableControlledFolderAccess = 0 } }
		$Result = Get-CDControlledFolderAccess
		$Result.Value       | Should -Be 0
		$Result.Enabled     | Should -BeFalse
		$Result.Description | Should -Be 'Disabled'
	}

	It 'Value 1 -> Enabled, Enabled=$true' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableControlledFolderAccess = 1 } }
		$Result = Get-CDControlledFolderAccess
		$Result.Value       | Should -Be 1
		$Result.Enabled     | Should -BeTrue
		$Result.Description | Should -Be 'Enabled'
	}

	It 'Value 2 -> Audit Mode, Enabled=$false' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableControlledFolderAccess = 2 } }
		$Result = Get-CDControlledFolderAccess
		$Result.Value       | Should -Be 2
		$Result.Enabled     | Should -BeFalse
		$Result.Description | Should -Be 'Audit Mode'
	}

	It 'Value 3 -> Block Disk Modification, Enabled=$true' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableControlledFolderAccess = 3 } }
		$Result = Get-CDControlledFolderAccess
		$Result.Value       | Should -Be 3
		$Result.Enabled     | Should -BeTrue
		$Result.Description | Should -Be 'Block Disk Modification'
	}

	It 'Value 4 -> Audit Disk Modification, Enabled=$false' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return [PSCustomObject]@{ EnableControlledFolderAccess = 4 } }
		$Result = Get-CDControlledFolderAccess
		$Result.Value       | Should -Be 4
		$Result.Enabled     | Should -BeFalse
		$Result.Description | Should -Be 'Audit Disk Modification'
	}
}

# ============================================================
Describe 'Get-CDControlledFolder' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return $Script:MpPref }
	}

	It 'Should return all protected folders' {
		@(Get-CDControlledFolder).Count | Should -Be 2
	}

	It 'Like filter should narrow results' {
		$Result = Get-CDControlledFolder -Like 'Documents'
		@($Result).Count | Should -Be 1
		$Result          | Should -Be 'C:\Users\Documents'
	}

	It 'Like filter with no match should return empty' {
		@(Get-CDControlledFolder -Like 'NoMatch').Count | Should -Be 0
	}

	It 'Should return empty when list is null' {
		Mock -ModuleName ConfigureDefender Get-MpPreference {
			return [PSCustomObject]@{ ControlledFolderAccessProtectedFolders = $null }
		}
		Get-CDControlledFolder | Should -BeNullOrEmpty
	}
}

# ============================================================
Describe 'Get-CDASRExclusion' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return $Script:MpPref }
	}

	It 'Should return all exclusion paths' {
		@(Get-CDASRExclusion).Count | Should -Be 2
	}

	It 'Like filter should narrow results' {
		$Result = Get-CDASRExclusion -Like 'MyApp'
		@($Result).Count | Should -Be 1
		$Result          | Should -Be 'C:\MyApp\'
	}

	It 'Like filter with no match should return empty' {
		@(Get-CDASRExclusion -Like 'NoMatch').Count | Should -Be 0
	}
}

# ============================================================
Describe 'Get-CDAllowedApplication' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Get-MpPreference { return $Script:MpPref }
		# notepad.exe exists; missing.exe does not
		$Script:RealExe = Join-Path $TestDrive 'realapp.exe'
		Set-Content -LiteralPath $Script:RealExe -Value 'x'
	}

	It 'Should return all allowed apps with no filter' {
		@(Get-CDAllowedApplication).Count | Should -Be 2
	}

	It 'Like filter should narrow results' {
		$Result = Get-CDAllowedApplication -Like 'notepad'
		@($Result).Count | Should -Be 1
		$Result          | Should -Be 'C:\Windows\notepad.exe'
	}

	It 'CheckMissing should return only paths that do not exist on disk' {
		$Result = Get-CDAllowedApplication -CheckMissing
		@($Result).Count | Should -Be 1
		$Result          | Should -Be 'C:\fake\missing.exe'
	}
}

# ============================================================
Describe 'Set-CDASRRule' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference {
			return [PSCustomObject]@{
				AttackSurfaceReductionRules_Ids     = @('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550')
				AttackSurfaceReductionRules_Actions = @(1)
			}
		}
	}

	It 'Change: should call Add-MpPreference with correct GUID and numeric action' {
		Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action Blocked
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$AttackSurfaceReductionRules_Ids -eq 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -and
			$AttackSurfaceReductionRules_Actions -eq 1
		}
	}

	It 'Add: should call Add-MpPreference' {
		Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action Audit -Add
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 1
	}

	It 'AddAll: should call Add-MpPreference ONCE, with all 19 rules (was one call per rule)' {
		Set-CDASRRule -AddAll -Action Disabled
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 1 -Exactly
	}

	It 'Remove: should call Remove-MpPreference with the given GUID' {
		Set-CDASRRule -RemoveGUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'
		Should -Invoke Remove-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$AttackSurfaceReductionRules_Ids -eq 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'
		}
	}

	It 'RemoveAll: should call Remove-MpPreference for each configured rule' {
		Set-CDASRRule -RemoveAll
		Should -Invoke Remove-MpPreference -ModuleName ConfigureDefender -Times 1
	}

	It 'Should reject an invalid Action value' {
		{ Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action 'Invalid' } |
			Should -Throw
	}
}

# ============================================================
Describe 'Set-CDControlledFolderAccess' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
	}

	It 'Enable should call Set-MpPreference with value 1' {
		Set-CDControlledFolderAccess -Enable
		Should -Invoke Set-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$EnableControlledFolderAccess -eq 1
		}
	}

	It 'Audit should call Set-MpPreference with value 2' {
		Set-CDControlledFolderAccess -Audit
		Should -Invoke Set-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$EnableControlledFolderAccess -eq 2
		}
	}

	It 'Disable should call Set-MpPreference with value 0' {
		Set-CDControlledFolderAccess -Disable
		Should -Invoke Set-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$EnableControlledFolderAccess -eq 0
		}
	}
}

# ============================================================
Describe 'Set-CDNetworkProtection' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
	}

	It 'Enable should call Set-MpPreference with value 1' {
		Set-CDNetworkProtection -Enable
		Should -Invoke Set-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$EnableNetworkProtection -eq 1
		}
	}

	It 'Audit should call Set-MpPreference with value 2' {
		Set-CDNetworkProtection -Audit
		Should -Invoke Set-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$EnableNetworkProtection -eq 2
		}
	}

	It 'Disable should call Set-MpPreference with value 0' {
		Set-CDNetworkProtection -Disable
		Should -Invoke Set-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$EnableNetworkProtection -eq 0
		}
	}
}

# ============================================================
Describe 'Set-CDASRExclusion' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
	}

	It 'Add should call Add-MpPreference with the path' {
		Set-CDASRExclusion -Path 'C:\MyApp\'
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$AttackSurfaceReductionOnlyExclusions -eq 'C:\MyApp\'
		}
	}

	It 'Remove should call Remove-MpPreference with the path' {
		Set-CDASRExclusion -Path 'C:\MyApp\' -Remove
		Should -Invoke Remove-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$AttackSurfaceReductionOnlyExclusions -eq 'C:\MyApp\'
		}
	}
}

# ============================================================
Describe 'Set-CDASRExclusion validates a path on Add only, with the same rule as Set-CDExclusionPath' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
	}

	It 'Add refuses <Name> and never calls Defender' -ForEach @(
		@{ Name = 'a whitespace-only path'; Path = '   ' }
		@{ Name = 'a path with <';          Path = 'C:\a<b' }
		@{ Name = 'a path with >';          Path = 'C:\a>b' }
		@{ Name = 'a path with a quote';    Path = 'C:\a"b' }
		@{ Name = 'a path with |';          Path = 'C:\a|b' }
	) {
		{ Set-CDASRExclusion -Path $Path -Add } | Should -Throw
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 0 -Exactly
		Should -Invoke Write-CDAuditEvent -ModuleName ConfigureDefender -Times 0 -Exactly
	}

	It 'Add accepts a good path, a wildcard path and a UNC path' -ForEach @(
		@{ Path = 'C:\MyApp\' }
		@{ Path = 'C:\Temp\*.tmp' }
		@{ Path = '\\nas\share\tool' }
	) {
		Set-CDASRExclusion -Path $Path -Add
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 1 -Exactly -ParameterFilter { $AttackSurfaceReductionOnlyExclusions -eq $Path }
	}

	It 'Remove still works for an entry the add checks would refuse' -ForEach @(
		@{ Path = '   ' }
		@{ Path = 'C:\a<b' }
		@{ Path = 'C:\a"b|c>d' }
	) {
		{ Set-CDASRExclusion -Path $Path -Remove } | Should -Not -Throw
		Should -Invoke Remove-MpPreference -ModuleName ConfigureDefender -Times 1 -Exactly -ParameterFilter { $AttackSurfaceReductionOnlyExclusions -eq $Path }
	}

	It 'both exclusion functions use the one shared helper, not a copy of the rule' {
		foreach ($Name in 'Set-CDASRExclusion', 'Set-CDExclusionPath')
		{
			$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath "FunctionsWindows\$Name.ps1"), [ref]$null, [ref]$null)
			$Cmds = $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() }
			$Cmds | Should -Contain 'Assert-CDExclusionPath'
		}
	}

	It 'Set-CDExclusionPath refuses the same bad forms through the helper' {
		{ Set-CDExclusionPath -Path 'C:\a|b' -Add } | Should -Throw
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 0 -Exactly
	}
}

# ============================================================
Describe 'Set-CDControlledFolder' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
	}

	It 'Add should call Add-MpPreference with the folder' {
		Set-CDControlledFolder -Folder 'C:\MyData'
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$ControlledFolderAccessProtectedFolders -eq 'C:\MyData'
		}
	}

	It 'Remove should call Remove-MpPreference with the folder' {
		Set-CDControlledFolder -Folder 'C:\MyData' -Remove
		Should -Invoke Remove-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$ControlledFolderAccessProtectedFolders -eq 'C:\MyData'
		}
	}
}

# ============================================================
Describe 'Set-CDAllowedApplication' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference {
			return [PSCustomObject]@{
				ControlledFolderAccessAllowedApplications = @('C:\Windows\notepad.exe', 'C:\fake\gone.exe')
			}
		}
		$Script:RealExe = Join-Path $TestDrive 'realapp.exe'
		Set-Content -LiteralPath $Script:RealExe -Value 'x'
	}

	It 'Add should call Add-MpPreference with the path' {
		Set-CDAllowedApplication -Path $Script:RealExe
		Should -Invoke Add-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$ControlledFolderAccessAllowedApplications -eq $Script:RealExe
		}
	}

	It 'Remove should call Remove-MpPreference with the path' {
		Set-CDAllowedApplication -Path 'C:\MyApp\app.exe' -Remove
		Should -Invoke Remove-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$ControlledFolderAccessAllowedApplications -eq 'C:\MyApp\app.exe'
		}
	}

	It 'RemoveMissing should call Remove-MpPreference only for paths that do not exist' {
		Set-CDAllowedApplication -RemoveMissing
		Should -Invoke Remove-MpPreference -ModuleName ConfigureDefender -Times 1 -ParameterFilter {
			$ControlledFolderAccessAllowedApplications -eq 'C:\fake\gone.exe'
		}
	}
}

# ============================================================
Describe 'Parameter Validation' {
	It 'Get-CDEvent -Filter only accepts All, ASR, CFA' {
		{ Get-CDEvent -Filter 'Invalid' } | Should -Throw
	}

	It 'Set-CDASRRule -Action only accepts Disabled, Audit, Blocked, Warn' {
		{ Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action 'NotValid' } |
			Should -Throw
	}

	It 'Get-CDAllowedApplication Like and CheckMissing are mutually exclusive parameter sets' {
		{ Get-CDAllowedApplication -Like 'foo' -CheckMissing } | Should -Throw
	}
}

# ============================================================
Describe 'Pipe session close / reuse use the inner PipeInfo' {
	# Regression (2026-10-12): $script:CDPipeInfo holds the whole ServerClientParams. Test-PipeSession and
	# Stop-PipeSession need its inner 'PipeInfo'. Passing the outer object made Test-PipeSession return $false
	# every time, so no ExitPipe was sent and the hidden elevated server was left running after the GUI closed.
	BeforeEach {
		InModuleScope ConfigureDefender {
			$script:CDPipeInfo          = [ordered]@{ PipeInfo = [PSCustomObject]@{ Marker = 'inner' }; Other = 1 }
			$script:CDSendRequestParams = [ordered]@{ NoExitOnError = $true }
		}
	}

	AfterEach {
		InModuleScope ConfigureDefender {
			$script:CDPipeInfo          = $null
			$script:CDSendRequestParams = $null
		}
	}

	It 'Close-CDPipeSession tests the inner PipeInfo and sends a normal exit when healthy' {
		Mock -ModuleName ConfigureDefender Test-PipeSession { $true }
		Mock -ModuleName ConfigureDefender Stop-PipeSession {}
		Close-CDPipeSession
		Should -Invoke -ModuleName ConfigureDefender Test-PipeSession -Times 1 -Exactly -ParameterFilter { $PipeInfo.Marker -eq 'inner' }
		Should -Invoke -ModuleName ConfigureDefender Stop-PipeSession -Times 1 -Exactly -ParameterFilter { $PipeInfo.Marker -eq 'inner' -and -not $Force }
	}

	It 'Close-CDPipeSession force-stops through the inner PipeInfo when the normal exit cannot be delivered' {
		Mock -ModuleName ConfigureDefender Test-PipeSession { $false }
		Mock -ModuleName ConfigureDefender Stop-PipeSession {}
		Close-CDPipeSession
		Should -Invoke -ModuleName ConfigureDefender Stop-PipeSession -Times 1 -Exactly -ParameterFilter { $PipeInfo.Marker -eq 'inner' -and $Force }
	}

	It 'Close-CDPipeSession does not throw when the force-stop itself fails' {
		Mock -ModuleName ConfigureDefender Test-PipeSession { $false }
		Mock -ModuleName ConfigureDefender Stop-PipeSession { throw 'server unreachable' }
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		{ Close-CDPipeSession } | Should -Not -Throw
	}

	It 'Close-CDPipeSession clears the stored session state' {
		Mock -ModuleName ConfigureDefender Test-PipeSession { $true }
		Mock -ModuleName ConfigureDefender Stop-PipeSession {}
		Close-CDPipeSession
		InModuleScope ConfigureDefender {
			$script:CDPipeInfo          | Should -BeNullOrEmpty
			$script:CDSendRequestParams | Should -BeNullOrEmpty
		}
	}

	It 'Close-CDPipeSession with no session does nothing and does not throw' {
		InModuleScope ConfigureDefender { $script:CDPipeInfo = $null }
		Mock -ModuleName ConfigureDefender Test-PipeSession { $true }
		Mock -ModuleName ConfigureDefender Stop-PipeSession {}
		{ Close-CDPipeSession } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Stop-PipeSession -Times 0 -Exactly
	}

	It 'Open-CDPipeSession reuses a healthy session instead of starting another server' {
		Mock -ModuleName ConfigureDefender Test-PipeSession { $PipeInfo.Marker -eq 'inner' }
		Mock -ModuleName ConfigureDefender Start-PipeSession { throw 'must not start a second server' }
		{ Open-CDPipeSession } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 0 -Exactly
	}
}

# ============================================================
Describe 'Invoke-CDRequest (GUI function-call helper)' {
	BeforeAll {
		$Tokens = $null; $Errors = $null
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$Tokens, [ref]$Errors)
		$Fn  = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-CDRequest' }, $true)
		. ([scriptblock]::Create($Fn.Extent.Text))
		function Write-MyCatchAudit { param($Source, $ErrorRecord) $Script:Audited = $Source }
		# stand-in for NamedPipe's Send-Request: records what a real one would put on the wire and hands the data object back
		function Send-Request
		{
			param([Parameter(ValueFromPipeline)]$Request, $Type, $PipeInfo, $DataObject, [switch]$NoExitOnError)
			process { $Script:Seen = @{ Request = $Request; Type = $Type; Parameters = $DataObject.Parameters }; $DataObject }
		}
	}
	BeforeEach {
		$Script:Seen = $null; $Script:Audited = $null
		$Script:Srp = @{ Type = 'ScriptBlock'; PipeInfo = @{ Marker = 1 }; DataObject = @{ Parameters = $null }; NoExitOnError = $true }
	}

	It 'sends the function name as the request text and the parameters as data, with the FunctionCall type' {
		$null = Invoke-CDRequest -SRP $Script:Srp -Function 'Set-CDExclusionPath' -Parameters @{ Path = 'C:\Apps\x.exe'; Add = $true }
		$Script:Seen.Type | Should -BeExactly 'FunctionCall'
		$Script:Seen.Request | Should -BeExactly 'Set-CDExclusionPath'
		$Script:Seen.Parameters.Path | Should -BeExactly 'C:\Apps\x.exe'
		$Script:Seen.Parameters.Add | Should -BeTrue
	}

	It 'leaves the session''s own stored Type alone' {
		$null = Invoke-CDRequest -SRP $Script:Srp -Function 'Get-CDAllowedApplication'
		$Script:Srp.Type | Should -BeExactly 'ScriptBlock'
	}

	It 'passes a hostile value through as data, never into the request text' {
		$Evil = "x'; Get-Process; '" + [char]0x2019 + '$(calc)'
		$null = Invoke-CDRequest -SRP $Script:Srp -Function 'Set-CDExclusionProcess' -Parameters @{ Process = $Evil; Add = $true }
		$Script:Seen.Request | Should -BeExactly 'Set-CDExclusionProcess'
		$Script:Seen.Parameters.Process | Should -BeExactly $Evil
	}

	It 'refuses a function name that is not a plain name, before anything is sent' {
		{ Invoke-CDRequest -SRP $Script:Srp -Function 'Get-Process; calc' } | Should -Throw
		{ Invoke-CDRequest -SRP $Script:Srp -Function '& calc' } | Should -Throw
		$Script:Seen | Should -BeNullOrEmpty
	}

	It 'works when the previous response object is a PSCustomObject with no Parameters member (the second and later requests)' {
		$Script:Srp.DataObject = [PSCustomObject]@{ Error = $null; Result = $null }
		{ $null = Invoke-CDRequest -SRP $Script:Srp -Function 'Get-CDAllowedApplication' -Parameters @{ CheckMissing = $true } } | Should -Not -Throw
		$Script:Seen.Parameters.CheckMissing | Should -BeTrue
	}

	It 'works when the previous response object is an ordered dictionary, as NamedPipe returns it' {
		$Script:Srp.DataObject = [ordered]@{ Error = $null; Result = $null }
		$null = Invoke-CDRequest -SRP $Script:Srp -Function 'Get-CDAllowedApplication'
		$Script:Seen.Request | Should -BeExactly 'Get-CDAllowedApplication'
	}

	It 'returns the response object for the caller to read .Error and .Result from' {
		$R = Invoke-CDRequest -SRP $Script:Srp -Function 'Get-CDAllowedApplication'
		$R | Should -Not -BeNullOrEmpty
		$R.ContainsKey('Parameters') | Should -BeTrue
	}
}

# ============================================================
Describe 'Set-CDSetting' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		# Default: Defender "accepts" every change, so Get-MpPreference reads back whatever Set-MpPreference was given.
		# Tests of a change that does NOT stick define their own Set-/Get-MpPreference mocks.
		$Script:Applied = @{}
		Mock -ModuleName ConfigureDefender Set-MpPreference { foreach ($k in $PSBoundParameters.Keys) { if ($k -ne 'ErrorAction') { $Script:Applied[$k] = $PSBoundParameters[$k] } } }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]$Script:Applied }
	}

	It 'turns the request text $false into a real boolean False' {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value '$false'
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -is [bool] -and -not $DisableRealtimeMonitoring }
	}

	It 'turns the request text $true into a real boolean True' {
		Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value '$true'
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -is [bool] -and $DisableRealtimeMonitoring }
	}

	It 'passes a real boolean through unchanged' {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value $false
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 1 -Exactly -ParameterFilter { $DisableRealtimeMonitoring -is [bool] -and -not $DisableRealtimeMonitoring }
	}

	It 'passes an integer through unchanged' {
		Set-CDSetting -Name 'CloudExtendedTimeout' -Value 20
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 1 -Exactly -ParameterFilter { $CloudExtendedTimeout -eq 20 }
	}

	It 'writes the audit event after a successful change' {
		Set-CDSetting -Name 'CloudExtendedTimeout' -Value 20
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly
	}

	It 'throws and writes no audit event when Set-MpPreference fails' {
		Mock -ModuleName ConfigureDefender Set-MpPreference { throw 'Defender refused the change' }
		{ Set-CDSetting -Name 'CloudExtendedTimeout' -Value 20 } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly
	}

	It 'names Tamper Protection as the cause when it is on and the value does not change, writes a NOT CONFIRMED event and no catch-audit' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableArchiveScanning = $false } }
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $true } }
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		{ Set-CDSetting -Name 'DisableArchiveScanning' -Value $true } | Should -Throw -ExpectedMessage '*Tamper Protection is on and is blocking this change*try again.'
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $Message -like 'NOT CONFIRMED:*' }
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
	}

	It 'keeps the generic wording and audits it when Tamper Protection is off and the value does not change' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableArchiveScanning = $false } }
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		{ Set-CDSetting -Name 'DisableArchiveScanning' -Value $true } | Should -Throw -ExpectedMessage 'Not confirmed*Group Policy is probably blocking*'
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
	}

	It 'fails loudly for the request text $true when the value does not change' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableArchiveScanning = $false } }
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		{ Set-CDSetting -Name 'DisableArchiveScanning' -Value '$true' } | Should -Throw -ExpectedMessage 'Not confirmed*'
	}

	It 'succeeds and audits when the boolean change sticks' {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableArchiveScanning = $true } }
		{ Set-CDSetting -Name 'DisableArchiveScanning' -Value $true } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly
	}

	It 'fails loudly when an integer setting does not change' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ CloudExtendedTimeout = 10 } }
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		{ Set-CDSetting -Name 'CloudExtendedTimeout' -Value 20 } | Should -Throw -ExpectedMessage 'Not confirmed*'
	}

	It 'accepts an integer that matches an enum value read back' {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ PUAProtection = [System.DayOfWeek]::Tuesday } }
		{ Set-CDSetting -Name 'PUAProtection' -Value 2 } | Should -Not -Throw
	}

	It 'stays quiet when the setting cannot be read back (property absent)' {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ SomethingElse = 1 } }
		{ Set-CDSetting -Name 'DisableArchiveScanning' -Value $true } | Should -Not -Throw
	}

	It 'asks Set-MpPreference to stop on error so a non-terminating failure is not reported as success' {
		# A NON-terminating error from Set-MpPreference must become terminating, otherwise the catch never runs
		# and the audit entry reports a change that did not happen. Pester mocks do not carry -ErrorAction into
		# the mock body, so this checks the call itself rather than its behaviour.
		$Path = Join-Path $Script:ModulePath 'FunctionsWindows\Set-CDSetting.ps1'
		$Ast  = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
		$Call = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Set-MpPreference' }, $true)
		$Call | Should -Not -BeNullOrEmpty
		$Els = @($Call.CommandElements)
		$Idx = -1
		for ($i = 0; $i -lt $Els.Count; $i++)
		{ if ($Els[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $Els[$i].ParameterName -eq 'ErrorAction') { $Idx = $i } }
		$Idx | Should -BeGreaterThan -1
		# the value is either attached (-ErrorAction:Stop) or the next element (-ErrorAction Stop)
		$ValueAst = if ($Els[$Idx].Argument) { $Els[$Idx].Argument } else { $Els[$Idx + 1] }
		$ValueAst.Extent.Text | Should -BeExactly 'Stop'
	}
}

# ============================================================
Describe 'Open-CDPipeSession replaces a stale session cleanly' {
	BeforeEach {
		InModuleScope ConfigureDefender {
			$script:CDPipeInfo          = [ordered]@{ PipeInfo = [PSCustomObject]@{ Marker = 'stale' } }
			$script:CDSendRequestParams = [ordered]@{ NoExitOnError = $true }
		}
	}

	AfterEach {
		InModuleScope ConfigureDefender {
			$script:CDPipeInfo          = $null
			$script:CDSendRequestParams = $null
		}
	}

	It 'closes the stale session before it starts a replacement' {
		$Script:CallOrder = [System.Collections.Generic.List[string]]::new()
		Mock -ModuleName ConfigureDefender Test-PipeSession { $false }
		Mock -ModuleName ConfigureDefender Close-CDPipeSession { $Script:CallOrder.Add('close') }
		Mock -ModuleName ConfigureDefender Start-PipeSession {
			$Script:CallOrder.Add('start')
			[PSCustomObject]@{
				ServerClientParams = [ordered]@{ PipeInfo = [PSCustomObject]@{ Marker = 'new' } }
				SendRequestParams  = [ordered]@{}
			}
		}
		Open-CDPipeSession
		($Script:CallOrder -join ',') | Should -BeExactly 'close,start'
		InModuleScope ConfigureDefender { $script:CDPipeInfo.PipeInfo.Marker } | Should -BeExactly 'new'
	}

	It 'leaves a healthy session alone' {
		Mock -ModuleName ConfigureDefender Test-PipeSession { $true }
		Mock -ModuleName ConfigureDefender Close-CDPipeSession {}
		Mock -ModuleName ConfigureDefender Start-PipeSession { throw 'must not start a second server' }
		{ Open-CDPipeSession } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Close-CDPipeSession -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 0 -Exactly
	}
}

# ============================================================
Describe 'Open-CDPipeSession start failures' {
	BeforeEach {
		InModuleScope ConfigureDefender { $script:CDPipeInfo = $null; $script:CDSendRequestParams = $null }
	}

	It 'rethrows a declined UAC prompt with its message and does not write a catch-audit entry' {
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Start-PipeSession { throw 'Failed to start server process: The operation was canceled by the user.' }
		{ Open-CDPipeSession } | Should -Throw -ExpectedMessage '*operation was canceled by the user*'
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
	}

	It 'still writes a catch-audit entry and rethrows for any other start failure' {
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Start-PipeSession { throw 'pipe server failed for another reason' }
		{ Open-CDPipeSession } | Should -Throw -ExpectedMessage '*another reason*'
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 1 -Exactly
	}
}

# ============================================================
Describe 'GUI scripts - regression guards' {
	BeforeAll {
		$Script:GuiDir = Join-Path $Script:ModulePath 'Scripts'
	}

	It 'closes the pipe in FormClosed, not FormClosing, so the later "SAC logging off" handler still has a session' {
		$Path = Join-Path $Script:GuiDir 'ConfigureDefenderGUI.ps1'
		$Ast  = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
		$Calls = $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -like 'Add_Form*' }, $true)
		$Closer = @($Calls | Where-Object { $_.Extent.Text -match 'Close-CDPipeSession' })
		$Closer.Count | Should -Be 1
		$Closer[0].Member.Value | Should -BeExactly 'Add_FormClosed'
	}

	It 'sends Boolean settings as $true / $false, not the backtick-escaped text' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-Settings.ps1') -Raw
		$Text | Should -Not -Match '`\$(true|false)'
	}

	It 'builds no command string from a value escaped with the ASCII-only -replace' {
		foreach ($File in Get-ChildItem -LiteralPath $Script:GuiDir -Filter 'GUI-Tab-*.ps1')
		{
			$Text = Get-Content -LiteralPath $File.FullName -Raw
			($File.Name + ': ' + ($Text -match '-replace\s+"''"\s*,\s*"''''"')) | Should -BeExactly ($File.Name + ': False')
		}
	}

	It 'adds the new entry before removing the old one when editing an exclusion or allowed application' {
		foreach ($Name in 'GUI-Tab-CFA.ps1')
		{
			$Text  = Get-Content -LiteralPath (Join-Path $Script:GuiDir $Name) -Raw
			$Pairs = [regex]::Matches($Text, 'Path = \[string\]\$(Old|New)Path; (Add|Remove) = \$true')
			$Pairs.Count | Should -BeGreaterThan 0
			# every edit handler must read "add NEW, then remove OLD", repeated once per handler
			$Seq = ($Pairs | ForEach-Object { $_.Groups[1].Value + $_.Groups[2].Value }) -join ' '
			$Seq | Should -Match '^NewAdd OldRemove( NewAdd OldRemove)*$'
		}
	}
}

# ============================================================
Describe 'Vendored dependencies are all present' {
	It 'has Write-MyLog, which the vendored Invoke-FileManagement calls' {
		Test-Path -LiteralPath (Join-Path $Script:ModulePath 'Functions\vendored\Write-MyLog.ps1') | Should -BeTrue
		Test-Path -LiteralPath (Join-Path $Script:ModulePath 'Functions\vendored\Invoke-FileManagement.ps1') | Should -BeTrue
	}

	It 'loads Write-MyLog inside the module without exporting it' {
		(Get-Module ConfigureDefender).ExportedFunctions.ContainsKey('Write-MyLog') | Should -BeFalse
		& (Get-Module ConfigureDefender) { [bool](Get-Command Write-MyLog -ErrorAction SilentlyContinue) } | Should -BeTrue
	}
}

# ============================================================
Describe 'Get-CDStatusSummary (keeps the GUI status bar to one line)' {
	BeforeAll {
		$Tokens = $null; $Errors = $null
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$Tokens, [ref]$Errors)
		$Fn  = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-CDStatusSummary' }, $true)
		. ([scriptblock]::Create($Fn.Extent.Text))

		# Shape of the error text a failed server request returns (several errors, wrapped messages, long stack traces)
		$Script:Dump = @"
Error No1
     Line No.          : 44
     Line              : [void][Convert]::FromBase64String(`$Value)
     Message           : Exception calling "FromBase64String" with "1" argument(s): "The input is not a valid Base-64
                         string as it contains a non-base 64 character."
     Command Path      : C:\Modules\NamedPipe\0.16\Functions\Test-Base64String.ps1
     Exception Type    : System.Management.Automation.MethodInvocationException
     Stack Trace       : at Test-Base64String, C:\Modules\NamedPipe\0.16\Functions\Test-Base64String.ps1: line 44

_______________________

Error No2
     Line No.          : 29
     Message           : UNC paths not allowed for exclusions
     Command Path      : C:\Modules\ConfigureDefender\0.4\FunctionsWindows\Set-CDExclusionPath.ps1
     Exception Type    : System.Management.Automation.RuntimeException

_______________________

Error No3
     Line No.          : 1
     Message           : Cannot validate argument on parameter 'Path'. UNC paths not allowed for exclusions
     Exception Type    : System.Management.Automation.ParameterBindingValidationException

_______________________

Error No4

_______________________

Error No5
     Line No.          : 338
     Message           : Exception calling "Invoke" with "0" argument(s): "Cannot validate argument on parameter
                         'Path'. UNC paths not allowed for exclusions"
     Exception Type    : System.Management.Automation.MethodInvocationException
"@
		# make it long the way the real one is
		$Script:BigDump = "Error adding new path (old entry left as it was): `r`n" + $Script:Dump + ("`r`n" + ("     Stack Trace       : at Something, C:\Modules\X\Y.ps1: line 1`r`n" * 100))
	}

	It 'returns short single-line text unchanged' {
		Get-CDStatusSummary 'Loading...' | Should -BeExactly 'Loading...'
		Get-CDStatusSummary 'Exclusion Paths loaded (3 entries).' | Should -BeExactly 'Exclusion Paths loaded (3 entries).'
	}

	It 'returns an empty string for empty or null input' {
		Get-CDStatusSummary '' | Should -BeExactly ''
		Get-CDStatusSummary $null | Should -BeExactly ''
	}

	It 'cuts a long multi-line error dump to one short line' {
		$Summary = Get-CDStatusSummary $Script:BigDump
		$Script:BigDump.Length | Should -BeGreaterThan 3000
		$Summary | Should -Not -Match "[\r\n]"
		$Summary.Length | Should -BeLessOrEqual 220
	}

	It 'keeps the caller''s own prefix and the real cause, not the wrapper messages' {
		$Summary = Get-CDStatusSummary $Script:BigDump
		$Summary | Should -Match '^Error adding new path \(old entry left as it was\):'
		$Summary | Should -Match "UNC paths not allowed"
		$Summary | Should -Not -Match 'Exception calling'
	}

	It 'handles multi-line text that has no Message lines' {
		$Summary = Get-CDStatusSummary "Error: something failed`r`nsecond line of detail`r`nthird line"
		$Summary | Should -Not -Match "[\r\n]"
		$Summary | Should -Match '^Error: something failed'
	}

	It 'truncates a very long single line' {
		$Summary = Get-CDStatusSummary ('x' * 1000)
		$Summary.Length | Should -Be 220
		$Summary | Should -Match '\.\.\.$'
	}
}

# ============================================================
Describe 'GUI status bar is wired to the summariser' {
	It 'hooks StatusLabel.TextChanged and calls Get-CDStatusSummary' {
		$Path = Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1'
		$Ast  = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
		$Hook = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq 'Add_TextChanged' -and $n.Expression.Extent.Text -eq '$StatusLabel' }, $true))
		$Hook.Count | Should -Be 1
		$Hook[0].Extent.Text | Should -Match 'Get-CDStatusSummary'
	}
}

# ============================================================
Describe 'Settings tab never trusts the value it typed' {
	BeforeAll {
		$Tokens = $null; $Errors = $null
		$Script:SetPath = Join-Path $Script:ModulePath 'Scripts\GUI-Tab-Settings.ps1'
		$HAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$Tokens, [ref]$Errors)
		$Fn   = $HAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-CDSettingMatch' }, $true)
		. ([scriptblock]::Create($Fn.Extent.Text))
	}

	It 'Test-CDSettingMatch compares booleans as booleans' {
		Test-CDSettingMatch $true  $true  | Should -BeTrue
		Test-CDSettingMatch $false $true  | Should -BeFalse
		Test-CDSettingMatch $false $false | Should -BeTrue
		Test-CDSettingMatch 1      $true  | Should -BeTrue
	}

	It 'Test-CDSettingMatch compares integers and enums as integers' {
		Test-CDSettingMatch 20 20 | Should -BeTrue
		Test-CDSettingMatch 10 20 | Should -BeFalse
		Test-CDSettingMatch ([System.DayOfWeek]::Tuesday) 2 | Should -BeTrue
		Test-CDSettingMatch ([System.DayOfWeek]::Monday)  2 | Should -BeFalse
	}

	It 'Test-CDSettingMatch counts an uncomparable value as NOT matching (no silent success)' {
		Test-CDSettingMatch 'not a number' 5 | Should -BeFalse
	}

	It 'the edit handler re-reads Defender after the request and no longer writes the typed value into the cache' {
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile($Script:SetPath, [ref]$null, [ref]$null)
		$Hdl = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq 'Add_DoubleClick' }, $true))
		$Hdl.Count | Should -Be 1
		$Hdl[0].Extent.Text | Should -Match 'Get-CDSetting'
		$Hdl[0].Extent.Text | Should -Match 'Test-CDSettingMatch'
		$Hdl[0].Extent.Text | Should -Not -Match '\$Setting\.Value\s*=\s*\$NewVal'
	}
}

# ============================================================
Describe 'Status bar hover detail' {
	BeforeAll {
		$Tokens = $null; $Errors = $null
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$Tokens, [ref]$Errors)
		foreach ($Name in 'Get-CDStatusSummary', 'Get-CDStatusDetail')
		{
			$Fn = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
			. ([scriptblock]::Create($Fn.Extent.Text))
		}
		$Script:Dump2 = @"
Error adding new path (old entry left as it was):
Error No1
     Line No.          : 62
     Message           : Defender accepted the command but DisableArchiveScanning is still 'False' (wanted 'True'). Tamper
                         Protection or a policy is probably blocking the change.
     Command Path      : C:\Modules\ConfigureDefender\0.4\FunctionsWindows\Set-CDSetting.ps1
     Stack Trace       : at Set-CDSetting, C:\Modules\ConfigureDefender\0.4\FunctionsWindows\Set-CDSetting.ps1: line 62
_______________________
Error No2
     Line No.          : 338
     Message           : Exception calling "Invoke" with "0" argument(s): "Defender accepted the command but
                         DisableArchiveScanning is still 'False' (wanted 'True')."
     Stack Trace       : at Get-SBResult, C:\Modules\NamedPipe\0.16\Functions\Get-SBResult.ps1: line 338
"@
	}

	It 'ShortenTo makes the summary shorter while a single line up to MaxLength is still left alone' {
		$Short = Get-CDStatusSummary $Script:Dump2 -MaxLength 220 -ShortenTo 90
		$Short.Length | Should -BeLessOrEqual 90
		$Short | Should -Not -Match "[\r\n]"
		$Line = 'x' * 200
		Get-CDStatusSummary $Line -MaxLength 220 -ShortenTo 90 | Should -BeExactly $Line
	}

	It 'the detail lists every error message, numbered, without the stack traces' {
		$Detail = Get-CDStatusDetail $Script:Dump2
		$Detail | Should -Match '1\. Defender accepted the command'
		$Detail | Should -Match '2\. Exception calling "Invoke"'
		$Detail | Should -Not -Match 'Stack Trace'
		$Detail | Should -Not -Match 'Get-SBResult'
		$Detail | Should -Match '^Error adding new path'
	}

	It 'the detail is capped at 3000 characters' {
		$Many = 'Error adding new path: ' + "`r`n" + ((1..400 | ForEach-Object { "Error No$_`r`n     Message           : message number $_ " + ('y' * 60) + "`r`n     Command Path      : C:\x" }) -join "`r`n")
		(Get-CDStatusDetail $Many).Length | Should -BeLessOrEqual 3000
	}

	It 'the detail of text without Message lines is the text itself, cut to 3000 characters' {
		Get-CDStatusDetail 'plain text' | Should -BeExactly 'plain text'
		(Get-CDStatusDetail ('z' * 5000)).Length | Should -Be 3000
		Get-CDStatusDetail '' | Should -BeExactly ''
	}

	It 'the GUI hook uses the detail as the tooltip and adds the hover hint to the shortened text' {
		$Path = Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1'
		$Text = Get-Content -LiteralPath $Path -Raw
		$Text | Should -Match 'ToolTipText\s*=\s*Get-CDStatusDetail'
		$Text | Should -Match 'hover here for the full error list'
	}
}

# ============================================================
Describe 'Set-CDExclusionPath validates on Add only and allows UNC paths' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
	}

	It 'adds a UNC path' {
		Set-CDExclusionPath -Path '\\server\share\tools\*' -Add
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { $ExclusionPath -eq '\\server\share\tools\*' }
	}

	It 'adds a drive path and a wildcard path with ?' {
		Set-CDExclusionPath -Path 'C:\Temp\file?.tmp' -Add
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly
	}

	It 'rejects invalid characters on Add - also when the path contains a wildcard (the old rule let < through then)' {
		{ Set-CDExclusionPath -Path 'C:\a|b' -Add } | Should -Throw -ExpectedMessage '*Invalid characters*'
		{ Set-CDExclusionPath -Path 'C:\a<b\*' -Add } | Should -Throw -ExpectedMessage '*Invalid characters*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
	}

	It 'adds a path longer than 260 characters (a long entry already in the list can be added again)' {
		Set-CDExclusionPath -Path ('C:\' + ('a' * 300)) -Add
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly
	}

	It 'rejects a path over the 32767-character extended-path maximum on Add' {
		{ Set-CDExclusionPath -Path ('C:\' + ('a' * 33000)) -Add } | Should -Throw -ExpectedMessage '*32767*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
	}

	It 'removes a UNC entry' {
		Set-CDExclusionPath -Path '\\server\share\x' -Remove
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly -ParameterFilter { $ExclusionPath -eq '\\server\share\x' }
	}

	It 'removes an entry that Add would refuse (so a bad entry can never be stuck in the list)' {
		Set-CDExclusionPath -Path 'C:\odd<name\*' -Remove
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly
	}
}

# ============================================================
Describe 'Test-CDEntryMissing (the one rule behind Missing / -RemoveMissing)' {
	BeforeAll {
		$Script:Mod = Get-Module ConfigureDefender
		$Script:Real = Join-Path $TestDrive 'real.exe'
		Set-Content -LiteralPath $Script:Real -Value 'x'
		$Bracket = Join-Path $TestDrive 'Tool[1]'
		New-Item -ItemType Directory -Path $Bracket | Out-Null
		$Script:BracketFile = Join-Path $Bracket 'tool.exe'
		Set-Content -LiteralPath $Script:BracketFile -Value 'x'
		$env:CD_TEST_DIR = $TestDrive
	}
	AfterAll { Remove-Item Env:\CD_TEST_DIR -ErrorAction SilentlyContinue }

	It 'is false for a file that exists' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } $Script:Real | Should -BeFalse
	}

	It 'is true for a file that does not exist' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } (Join-Path $TestDrive 'gone.exe') | Should -BeTrue
	}

	It 'is false for an existing file in a folder whose name has [ ] (-Path read it as a wildcard set)' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } $Script:BracketFile | Should -BeFalse
	}

	It 'is true for a missing file in a [ ] folder' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } (Join-Path (Join-Path $TestDrive 'Tool[1]') 'nope.exe') | Should -BeTrue
	}

	It 'is false for wildcard entries (they cannot be tested, so they are never removed)' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } 'C:\NoSuchFolder\*' | Should -BeFalse
		& $Script:Mod { param($p) Test-CDEntryMissing $p } 'C:\NoSuchFolder\app?.exe' | Should -BeFalse
	}

	It 'expands environment variables: an existing target is not missing, a missing one is' {
		& $Script:Mod { Test-CDEntryMissing '%CD_TEST_DIR%\real.exe' } | Should -BeFalse
		& $Script:Mod { Test-CDEntryMissing '%CD_TEST_DIR%\gone.exe' } | Should -BeTrue
	}

	It 'is false when a variable cannot be expanded (doubt never deletes)' {
		& $Script:Mod { Test-CDEntryMissing '%CD_NO_SUCH_VARIABLE_XYZ%\app.exe' } | Should -BeFalse
	}

	It 'is false for empty or null input' {
		& $Script:Mod { Test-CDEntryMissing '' } | Should -BeFalse
		& $Script:Mod { Test-CDEntryMissing $null } | Should -BeFalse
	}
}

# ============================================================
Describe 'Allowed applications: -RemoveMissing and -CheckMissing use the cautious rule' {
	BeforeAll {
		$Script:Dir = Join-Path $TestDrive 'apps'
		New-Item -ItemType Directory -Path (Join-Path $Script:Dir 'Tool[1]') -Force | Out-Null
		$Script:Present  = Join-Path $Script:Dir 'present.exe'
		$Script:Brackets = Join-Path (Join-Path $Script:Dir 'Tool[1]') 'tool.exe'
		Set-Content -LiteralPath $Script:Present -Value 'x'
		Set-Content -LiteralPath $Script:Brackets -Value 'x'
		$Script:Gone = Join-Path $Script:Dir 'gone.exe'
		$Script:List = @($Script:Present, $Script:Brackets, $Script:Gone, 'C:\NoSuchFolder\*')
	}
	BeforeEach {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ ControlledFolderAccessAllowedApplications = $Script:List } }
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
	}

	It '-RemoveMissing removes only the entry that is really gone' {
		Set-CDAllowedApplication -RemoveMissing
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly -ParameterFilter { $ControlledFolderAccessAllowedApplications -eq $Script:Gone }
	}

	It '-CheckMissing lists only the entry that is really gone' {
		$Missing = @(Get-CDAllowedApplication -CheckMissing)
		$Missing.Count | Should -Be 1
		$Missing[0] | Should -BeExactly $Script:Gone
	}
}

# ============================================================
Describe 'Invoke-SacLoggingOff reports whether the disable really worked' {
	BeforeAll {
		$Tokens = $null; $Errors = $null
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1'), [ref]$Tokens, [ref]$Errors)
		$Fn  = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SacLoggingOff' }, $true)
		. ([scriptblock]::Create($Fn.Extent.Text))
		function Get-CDSRP { @{ Type = 'ScriptBlock'; PipeInfo = @{}; DataObject = @{ Parameters = $null } } }
		# the module's catch-audit function lives in the module; the extracted function needs a stand-in here
		function Write-MyCatchAudit { param($Source, $ErrorRecord) $Script:Audited = $Source }
		function Send-Request { param([Parameter(ValueFromPipeline)]$In, $Type, $PipeInfo, $DataObject, [switch]$NoExitOnError) process { if ($Script:FakeThrow) { throw $Script:FakeThrow }; [PSCustomObject]@{ Error = $Script:FakeError; Result = $null } } }
		$HelpersAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		. ([scriptblock]::Create($HelpersAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-CDRequest' }, $true).Extent.Text))
	}
	BeforeEach { $Script:FakeError = ''; $Script:FakeThrow = $null; $Script:Audited = $null }

	It 'is Ok when the server returns no error' {
		$R = Invoke-SacLoggingOff
		$R.Ok | Should -BeTrue
		$R.Why | Should -BeExactly ''
	}

	It 'is NOT Ok when the server returns an error (it does not throw)' {
		$Script:FakeError = 'channel is locked by another process'
		$R = Invoke-SacLoggingOff
		$R.Ok | Should -BeFalse
		$R.Why | Should -Match 'locked'
	}

	It 'is NOT Ok when the request itself throws' {
		$Script:FakeThrow = 'pipe is gone'
		$R = Invoke-SacLoggingOff
		$R.Ok | Should -BeFalse
		$R.Why | Should -Match 'pipe is gone'
		$Script:Audited | Should -Match 'Invoke-SacLoggingOff'   # the failure is recorded, not just returned
	}

	It 'is used by the manual-off and startup paths as well as the definition' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1') -Raw
		([regex]::Matches($Text, 'Invoke-SacLoggingOff')).Count | Should -BeGreaterOrEqual 3
	}
}

# ============================================================
Describe 'One exclusion-path rule for typed and Browse input' {
	BeforeAll {
		$Tokens = $null; $Errors = $null
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$Tokens, [ref]$Errors)
		$Fn  = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-CDExclusionPath' }, $true)
		. ([scriptblock]::Create($Fn.Extent.Text))
	}

	It 'the GUI rule accepts drive, UNC and environment-variable paths and rejects relative and bad ones' {
		Test-CDExclusionPath 'C:\Apps\x.exe'       | Should -BeTrue
		Test-CDExclusionPath '\\server\share\x'    | Should -BeTrue
		Test-CDExclusionPath '%APPDATA%\x'         | Should -BeTrue
		Test-CDExclusionPath 'relative\x'          | Should -BeFalse
		Test-CDExclusionPath 'C:\a|b'              | Should -BeFalse
	}

	It 'the Browse-button check defers to that rule and no longer carries its own UNC ban' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1') -Raw
		$Text | Should -Not -Match 'UNC paths not allowed'
		$Text | Should -Match 'if \(-not \(Test-CDExclusionPath \$Path\)\)'
	}
}

# ============================================================
Describe 'Enum edit dialog does not preselect the first option for an unlisted live value' {
	It 'selects nothing when the live value is not a choice, and treats OK with no choice as no change' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-Settings.ps1') -Raw
		$Text | Should -Match '\$CurrentIdx\s*=\s*-1'
		$Text | Should -Match 'if \(\$SelIdx -ge 0\)'
		$Text | Should -Match 'not one of these choices'
		$Text | Should -Not -Match '\$CurrentIdx\s*=\s*0;'
	}
}

# ============================================================
Describe 'GUI event handlers cannot throw into WinForms, and the auto-off timer does not outlive its window' {
	BeforeAll {
		$Script:GuiAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1'), [ref]$null, [ref]$null)
		$Script:TabAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1'), [ref]$null, [ref]$null)
		function Get-HandlerBodyStatement ($Ast, [string]$Member, [string]$Target)
		{
			$Call = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq $Member -and $n.Expression.Extent.Text -eq $Target }, $true)
			if (-not $Call) { return $null }
			@($Call.Arguments[0].ScriptBlock.EndBlock.Statements)
		}
	}

	It 'the SAC auto-off Tick handler body is a single try/catch, so nothing can escape it' {
		$S = Get-HandlerBodyStatement $Script:TabAst 'Add_Tick' '$script:LogAllowsTimer'
		$S | Should -Not -BeNullOrEmpty
		$S.Count | Should -Be 1
		$S[0] | Should -BeOfType ([System.Management.Automation.Language.TryStatementAst])
		$S[0].CatchClauses.Count | Should -BeGreaterThan 0
	}

	It 'the Tick handler turns logging off through Invoke-SacLoggingOff (so it checks the result)' {
		$Call = $Script:TabAst.Find({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq 'Add_Tick' }, $true)
		$Call.Extent.Text | Should -Match 'Invoke-SacLoggingOff'
	}

	It 'the status-bar TextChanged hook body is a single try/catch' {
		$S = Get-HandlerBodyStatement $Script:GuiAst 'Add_TextChanged' '$StatusLabel'
		$S | Should -Not -BeNullOrEmpty
		$S.Count | Should -Be 1
		$S[0] | Should -BeOfType ([System.Management.Automation.Language.TryStatementAst])
	}

	It 'closing the window stops and disposes the auto-off timer' {
		$Call = $Script:GuiAst.Find({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Member.Value -eq 'Add_FormClosed' -and $n.Expression.Extent.Text -eq '$Form' }, $true)
		$Call | Should -Not -BeNullOrEmpty
		$Call.Extent.Text | Should -Match 'LogAllowsTimer\.Stop\(\)'
		$Call.Extent.Text | Should -Match 'LogAllowsTimer\.Dispose\(\)'
	}
}

# ============================================================
Describe 'Set-CDCIVerbose records only unexpected LogMode failures' {
	BeforeEach {
		$Script:SaveMsg = 'The parameter is incorrect.'
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Unregister-ScheduledTask {}
		Mock -ModuleName ConfigureDefender Register-ScheduledTask { [PSCustomObject]@{} }
	}

	It 'enable: the channel refusing Circular (always, on this build) is NOT recorded' {
		# a fresh channel object per call; only a SaveChanges made while LogMode is Circular fails
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			$o = [PSCustomObject]@{ IsEnabled = $false; MaximumSizeInBytes = 1052672; LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Retain }
			$o | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value { if ($this.LogMode -eq [System.Diagnostics.Eventing.Reader.EventLogMode]::Circular) { throw $Script:SaveMsg } }
			$o
		}
		$R = Set-CDCIVerbose -WatchdogMinutes 0
		$R.Enabled | Should -BeFalse   # the mock never really enables anything; what matters is that it did not throw
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly -ParameterFilter { $Source -like '*LogMode*' }
	}

	It 'enable: a DIFFERENT failure setting the mode is still recorded' {
		$Script:SaveMsg = 'Access is denied.'
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			$o = [PSCustomObject]@{ IsEnabled = $false; MaximumSizeInBytes = 1052672; LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Retain }
			$o | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value { if ($this.LogMode -eq [System.Diagnostics.Eventing.Reader.EventLogMode]::Circular) { throw $Script:SaveMsg } }
			$o
		}
		$null = Set-CDCIVerbose -WatchdogMinutes 0
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 1 -Exactly -ParameterFilter { $Source -like '*set LogMode Circular*' }
	}

	It 'disable: the known refusal restoring the default mode is NOT recorded' {
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			$o = [PSCustomObject]@{ IsEnabled = $true; MaximumSizeInBytes = 134217728; LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Circular }
			$o | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value { if ($this.LogMode -eq [System.Diagnostics.Eventing.Reader.EventLogMode]::Retain) { throw $Script:SaveMsg } }
			$o
		}
		$null = Set-CDCIVerbose -Disable
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly -ParameterFilter { $Source -like '*restore default LogMode*' }
	}

	It 'disable: a DIFFERENT failure restoring the default mode is still recorded' {
		$Script:SaveMsg = 'The log file is in use.'
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			$o = [PSCustomObject]@{ IsEnabled = $true; MaximumSizeInBytes = 134217728; LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Circular }
			$o | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value { if ($this.LogMode -eq [System.Diagnostics.Eventing.Reader.EventLogMode]::Retain) { throw $Script:SaveMsg } }
			$o
		}
		$null = Set-CDCIVerbose -Disable
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 1 -Exactly -ParameterFilter { $Source -like '*restore default LogMode*' }
	}
}

# ============================================================
Describe 'GUI scripts only call functions the GUI can actually see' {
	# ConfigureDefenderGUI.ps1 re-imports the module first, so the GUI scope sees only EXPORTED functions. A call to an internal one
	# fails at run time with "The term ... is not recognized" - which is how Test-CDEntryMissing broke the Allowed Applications list.
	BeforeAll {
		$Parse = { param($p) [System.Management.Automation.Language.Parser]::ParseFile($p, [ref]$null, [ref]$null) }
		$FuncDefs = { param($ast) $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) }
		$ModFiles = Get-ChildItem (Join-Path $Script:ModulePath 'Functions'), (Join-Path $Script:ModulePath 'FunctionsWindows') -Recurse -Filter *.ps1
		$Script:ModDefined = @($ModFiles | ForEach-Object { & $FuncDefs (& $Parse $_.FullName) } | ForEach-Object { $_.Name } | Sort-Object -Unique)
		$Script:Exported   = @((Import-PowerShellDataFile (Join-Path $Script:ModulePath 'ConfigureDefender.psd1')).FunctionsToExport)
		$Script:GuiFiles   = @(Get-ChildItem (Join-Path $Script:ModulePath 'Scripts') -Filter *.ps1)
		$Script:HelpersAst = & $Parse (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1')
		$Script:Forwarders = @(& $FuncDefs $Script:HelpersAst | ForEach-Object { $_.Name })
		$Script:InternalCalls = @(& { foreach ($F in $Script:GuiFiles)
				{
					(& $Parse $F.FullName).FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object {
						$Name = $_.GetCommandName()
						if ($Name -and $Name -in $Script:ModDefined -and $Name -notin $Script:Exported) { $Name }
					}
				} } | Sort-Object -Unique)
	}

	It 'every module-internal function a GUI script calls has a forwarder defined in GUI-Helpers.ps1' {
		$Missing = @($Script:InternalCalls | Where-Object { $_ -notin $Script:Forwarders })
		($Missing -join ', ') | Should -BeExactly ''
	}

	It 'the GUI really does call internal functions that way (so the check above is not vacuous)' {
		$Script:InternalCalls | Should -Contain 'Write-MyCatchAudit'
		$Script:InternalCalls | Should -Contain 'Test-CDEntryMissing'
	}

	It 'each forwarder reaches the module through Get-Module ConfigureDefender' {
		foreach ($Name in $Script:InternalCalls)
		{
			$Def = $Script:HelpersAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
			$Def.Extent.Text | Should -Match 'Get-Module ConfigureDefender'
		}
	}

	Context 'the forwarders work against the real module' {
		BeforeAll {
			foreach ($Name in 'Write-MyCatchAudit', 'Test-CDEntryMissing')
			{
				$Def = $Script:HelpersAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
				. ([scriptblock]::Create($Def.Extent.Text))
			}
			$Script:Present = Join-Path $TestDrive 'present.exe'
			Set-Content -LiteralPath $Script:Present -Value 'x'
		}

		It 'Test-CDEntryMissing forwards: an existing file is not missing, a missing one is' {
			Test-CDEntryMissing $Script:Present | Should -BeFalse
			Test-CDEntryMissing (Join-Path $TestDrive 'gone.exe') | Should -BeTrue
		}

		It 'Test-CDEntryMissing forwards: a wildcard entry is never missing' {
			Test-CDEntryMissing 'C:\NoSuchFolder\*' | Should -BeFalse
		}

		It 'Write-MyCatchAudit forwards into the module with the same source and error' {
			Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
			try { throw 'boom for the forwarder test' } catch { Write-MyCatchAudit -Source 'forwarder test' -ErrorRecord $_ }
			Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 1 -Exactly -ParameterFilter { $Source -eq 'forwarder test' -and $ErrorRecord.Exception.Message -eq 'boom for the forwarder test' }
		}

		It 'Write-MyFunctionTrace forwards into the module and names the GUI function that called it' {
			$Def = $Script:HelpersAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Write-MyFunctionTrace' }, $true)
			. ([scriptblock]::Create($Def.Extent.Text))
			$Saved = $env:ProgramData, $env:MyFunctionTraceSessionId, $env:MyFunctionTraceFilter
			try
			{
				# The log path is built from ProgramData at call time, so the real trace log is never touched.
				$env:ProgramData = Join-Path $TestDrive 'trace'
				$env:MyFunctionTraceSessionId = 'fwdtest'
				$env:MyFunctionTraceFilter = $null
				function Test-GuiTraceCaller { Write-MyFunctionTrace }
				Test-GuiTraceCaller
				$Lines = @(Get-Content -LiteralPath (Join-Path $env:ProgramData 'FunctionTrace\FunctionTrace-Session-fwdtest.log'))
				$Lines.Count | Should -Be 1
				$Lines[0] | Should -Match 'Function:\[Test-GuiTraceCaller\]'
			}
			finally { $env:ProgramData, $env:MyFunctionTraceSessionId, $env:MyFunctionTraceFilter = $Saved }
		}

		It 'Write-MyCatchAudit forwards -Teardown too' {
			Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
			try { throw 'x' } catch { Write-MyCatchAudit -Source 'teardown test' -ErrorRecord $_ -Teardown }
			Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 1 -Exactly -ParameterFilter { $Source -eq 'teardown test' -and $Teardown }
		}
	}
}

# ============================================================
Describe 'Read-CDEventLog: no match is empty, a real failure is an error' {
	BeforeAll { $Script:Mod = Get-Module ConfigureDefender }

	It 'returns nothing, without error, when no event matches (real log, real Get-WinEvent)' {
		$R = @(& $Script:Mod { Read-CDEventLog -FilterHashtable @{ LogName = 'Application'; Id = 65500; StartTime = (Get-Date) } })
		$R.Count | Should -Be 0
	}

	It 'returns nothing, without error, when the log does not exist (real Get-WinEvent)' {
		$R = @(& $Script:Mod { Read-CDEventLog -FilterHashtable @{ LogName = 'No-Such-Log-For-Test-XYZ'; StartTime = (Get-Date) } })
		$R.Count | Should -Be 0
	}

	It 'throws, and records it, when the failure is anything else (access denied)' {
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			throw ([System.Management.Automation.ErrorRecord]::new([System.UnauthorizedAccessException]::new('Attempted to perform an unauthorized operation.'), 'System.UnauthorizedAccessException,Microsoft.PowerShell.Commands.GetWinEventCommand', 'PermissionDenied', $null))
		}
		{ & $Script:Mod { Read-CDEventLog -FilterHashtable @{ LogName = 'Application' } } } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 1 -Exactly -ParameterFilter { $Source -like 'Read-CDEventLog*' }
	}

	It 'passes -Oldest through and always passes the filter to the log service (never reads the whole log)' {
		Mock -ModuleName ConfigureDefender Get-WinEvent {}
		$null = & $Script:Mod { Read-CDEventLog -FilterHashtable @{ LogName = 'Application'; Id = 1 } -Oldest }
		Should -Invoke -ModuleName ConfigureDefender Get-WinEvent -Times 1 -Exactly -ParameterFilter { $Oldest -and $FilterHashtable.Id -eq 1 }
	}
}

# ============================================================
Describe 'Get-CDEvent: message decoding and server-side filtering' {
	BeforeAll {
		$Script:Since = (Get-Date).AddDays(-1)
		$Script:Accent = [string][char]0xE9
		$Script:Curly  = [string][char]0x2019
		$Script:Dir    = 'C:\Users\Jos' + $Script:Accent + '\Bob' + $Script:Curly + 's'
		$Script:Msg = "Microsoft Defender Exploit Guard has blocked an operation that is not allowed by your IT administrator.`r`n" +
		"For more information please contact your IT administrator.`r`n" +
		" ID: be9ba2d9-53ea-4cdc-84e5-9b1eeee46550`r`n" +
		" Detection time: 2026-10-18T10:00:00.000Z`r`n" +
		" User: HOST\someone`r`n" +
		" Path: $($Script:Dir)\a.exe`r`n" +
		" Process Name: $($Script:Dir)\p.exe`r`n"
		$Script:Event = [PSCustomObject]@{ Id = 1121; TimeCreated = (Get-Date).AddHours(-1); Message = $Script:Msg }
	}

	It 'keeps a non-ASCII path exactly as logged (the old byte round-trip turned e-acute into two wrong characters)' {
		Mock -ModuleName ConfigureDefender Get-WinEvent { $Script:Event }
		$R = @(Get-CDEvent -Filter ASR -Since $Script:Since)
		$R.Count | Should -Be 1
		$R[0].Path | Should -BeExactly ($Script:Dir + '\a.exe')
		$R[0].ProcessName | Should -BeExactly ($Script:Dir + '\p.exe')
		$R[0].ID | Should -BeExactly 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'
	}

	It 'does not throw for an event whose message is missing' {
		Mock -ModuleName ConfigureDefender Get-WinEvent { [PSCustomObject]@{ Id = 1121; TimeCreated = (Get-Date); Message = $null } }
		{ Get-CDEvent -Filter ASR -Since $Script:Since } | Should -Not -Throw
	}

	It 'asks the log service for just the wanted event IDs since the start time (no read-everything-then-filter)' {
		Mock -ModuleName ConfigureDefender Get-WinEvent {}
		$null = Get-CDEvent -Filter CFA -Since $Script:Since
		Should -Invoke -ModuleName ConfigureDefender Get-WinEvent -Times 1 -Exactly -ParameterFilter { $FilterHashtable.StartTime -eq $Script:Since -and ($FilterHashtable.Id -contains 1123) -and ($FilterHashtable.Id -contains 1128) -and -not ($FilterHashtable.Id -contains 1121) }
		Should -Invoke -ModuleName ConfigureDefender Get-WinEvent -Times 0 -Exactly -ParameterFilter { -not $FilterHashtable }
	}

	It 'lets a real read failure through instead of reporting an empty list' {
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			throw ([System.Management.Automation.ErrorRecord]::new([System.UnauthorizedAccessException]::new('Attempted to perform an unauthorized operation.'), 'System.UnauthorizedAccessException,Microsoft.PowerShell.Commands.GetWinEventCommand', 'PermissionDenied', $null))
		}
		{ Get-CDEvent -Filter ASR -Since $Script:Since } | Should -Throw
	}

	It 'still returns an empty list when nothing matched' {
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			throw ([System.Management.Automation.ErrorRecord]::new([System.Exception]::new('No events were found that match the specified selection criteria.'), 'NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand', 'ObjectNotFound', $null))
		}
		@(Get-CDEvent -Filter ASR -Since $Script:Since).Count | Should -Be 0
	}
}

# ============================================================
Describe 'Get-CDASRRule lists configured rules this module does not know' {
	It 'matches a configured id regardless of case' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550'); AttackSurfaceReductionRules_Actions = @(1) } }
		$R = @(Get-CDASRRule)
		$R.Count | Should -Be 19
		($R | Where-Object GUID -eq 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550').Action | Should -BeExactly 'Blocked'
	}

	It 'adds an extra row for a configured rule that is not in the table' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', '11111111-2222-3333-4444-555555555555'); AttackSurfaceReductionRules_Actions = @(1, 2) } }
		$R = @(Get-CDASRRule)
		$R.Count | Should -Be 20
		$Extra = $R | Where-Object GUID -eq '11111111-2222-3333-4444-555555555555'
		$Extra | Should -Not -BeNullOrEmpty
		$Extra.Action | Should -BeExactly 'Audit'
		$Extra.Description | Should -Match '^Unknown rule'
		$R[-1].GUID | Should -BeExactly '11111111-2222-3333-4444-555555555555'   # the unknown ones come after the known ones
	}

	It 'still returns exactly the 19 known rules, all Not Set, when nothing is configured' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = $null; AttackSurfaceReductionRules_Actions = $null } }
		$R = @(Get-CDASRRule)
		$R.Count | Should -Be 19
		@($R | Where-Object Action -ne 'Not Set').Count | Should -Be 0
	}
}

# ============================================================
Describe 'Set-CDASRRule: GUID validation and one-call add / remove' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
	}

	It 'refuses a GUID that is not a GUID (including an injection attempt)' {
		{ Set-CDASRRule -GUID 'not-a-guid' -Action Blocked } | Should -Throw
		{ Set-CDASRRule -GUID "x'; Get-Process; '" -Action Blocked } | Should -Throw
		{ Set-CDASRRule -RemoveGUID 'also not a guid' } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 0 -Exactly
	}

	It 'accepts a real GUID in either case' {
		Set-CDASRRule -GUID 'BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550' -Action Blocked
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly
	}

	It 'AddAll makes ONE call with all 19 ids and a matching action for each' {
		Set-CDASRRule -AddAll -Action Audit
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { @($AttackSurfaceReductionRules_Ids).Count -eq 19 -and @($AttackSurfaceReductionRules_Actions).Count -eq 19 -and (@($AttackSurfaceReductionRules_Actions | Where-Object { [int]$_ -eq 2 }).Count -eq 19) }
	}

	It 'RemoveAll makes ONE call with every configured id' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550', '3b576869-a4ec-4529-8536-b80a7769e899') } }
		Set-CDASRRule -RemoveAll
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly -ParameterFilter { @($AttackSurfaceReductionRules_Ids).Count -eq 2 }
	}

	It 'RemoveAll with nothing configured makes no call' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = $null } }
		Set-CDASRRule -RemoveAll
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 0 -Exactly
	}
}

# ============================================================
Describe 'GUI: ASR tab, Allowed Applications list and filters' {
	BeforeAll {
		$Script:GuiDir = Join-Path $Script:ModulePath 'Scripts'
		$Script:AsrText = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-ASR.ps1') -Raw
		$Script:CfaText = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-CFA.ps1') -Raw
	}

	It 'the ASR action handler skips the placeholder row and sends the GUID as data in a function-call request' {
		$Script:AsrText | Should -Match "Where-Object \{ \`$_\.Tag -ne '\`$placeholder' \}"
		$Script:AsrText | Should -Match "Invoke-CDRequest -SRP \`$SRP -Function 'Set-CDASRRule' -Parameters @\{ GUID = \[string\[\]\]\`$Guids; Action = \[string\]\`$Action \}"
	}

	It 'the Allowed Applications view reads a cached existence map instead of testing paths on every filter keystroke' {
		$Ast  = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:GuiDir 'GUI-Tab-CFA.ps1'), [ref]$null, [ref]$null)
		$View = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Update-AllowedAppsView' }, $true)
		$View.Extent.Text | Should -Not -Match 'Test-CDEntryMissing'
		$View.Extent.Text | Should -Match 'AllowedAppsMissing'
		$Script:CfaText | Should -Match 'AllowedAppsMissing\[\[string\]\$AppPath\] = \[bool\]\(Test-CDEntryMissing \$AppPath\)'
	}

	It 'typed filters match literally, so a [ in the box no longer raises a wildcard error' {
		foreach ($Name in 'GUI-Tab-CFA.ps1', 'GUI-Tab-ThreatEvents.ps1', 'GUI-Tab-Exclusions.ps1', 'GUI-Helpers.ps1')
		{
			$Text = Get-Content -LiteralPath (Join-Path $Script:GuiDir $Name) -Raw
			($Name + ': ' + ($Text -match '-ilike\s+"\*\$')) | Should -BeExactly ($Name + ': False')
		}
		# and the literal form really does cope with the characters that broke the wildcard form
		[bool]('C:\Apps\Tool[1]\tool.exe'.IndexOf('Tool[1', [StringComparison]::OrdinalIgnoreCase) -ge 0) | Should -BeTrue
		{ 'C:\Apps\Tool[1]\tool.exe' -ilike '*[*' } | Should -Throw
	}
}

# ============================================================
Describe 'GUI script does not hardcode a module version' {
	BeforeAll { $Script:GuiText = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1') -Raw }

	It 'imports the module that sits next to it, not a named version' {
		$Script:GuiText | Should -Not -Match 'Import-Module ConfigureDefender -RequiredVersion'
		$Script:GuiText | Should -Match "Import-Module \(Join-Path \(Split-Path -Parent \`$PSScriptRoot\) 'ConfigureDefender\.psd1'\)"
		Test-Path -LiteralPath (Join-Path (Split-Path -Parent (Join-Path $Script:ModulePath 'Scripts')) 'ConfigureDefender.psd1') | Should -BeTrue
	}

	It 'takes the window title from the loaded module' {
		$Script:GuiText | Should -Match "Form\.Text\s+=\s+'Configure Defender  v\{0\}' -f \(Get-Module ConfigureDefender\)\.Version"
		$Script:GuiText | Should -Not -Match "Configure Defender  v\d"
	}
}

# ============================================================
Describe 'Get-CDSetting and Get-CDThreatAction (table-driven)' {
	It 'returns the 24 settings, once each, in the original order' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableRealtimeMonitoring = $false; PUAProtection = 1; CloudExtendedTimeout = 10 } }
		$S = @(Get-CDSetting)
		$S.Count | Should -Be 24
		@($S.Name | Select-Object -Unique).Count | Should -Be 24
		$S[0].Name | Should -BeExactly 'DisableRealtimeMonitoring'
		$S[-1].Name | Should -BeExactly 'UILockdown'
	}

	It 'gives every setting a name, label, type and description, and the fields its type needs' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ Dummy = 1 } }
		foreach ($S in @(Get-CDSetting))
		{
			$S.Name | Should -Not -BeNullOrEmpty
			$S.FriendlyName | Should -Not -BeNullOrEmpty
			$S.Description | Should -Not -BeNullOrEmpty
			$S.Type | Should -BeIn 'Bool', 'Enum', 'Int'
			if ($S.Type -eq 'Enum') { $S.Options.Count | Should -BeGreaterThan 1 } else { $S.Options | Should -BeNullOrEmpty }
			if ($S.Type -eq 'Int') { $S.Max | Should -BeGreaterThan $S.Min } else { $S.Min | Should -BeNullOrEmpty; $S.Max | Should -BeNullOrEmpty }
		}
	}

	It 'reads each value from the property of the same name' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableArchiveScanning = $true; CloudExtendedTimeout = 37; EnableControlledFolderAccess = 2 } }
		$S = @(Get-CDSetting)
		($S | Where-Object Name -eq 'DisableArchiveScanning').Value | Should -BeTrue
		($S | Where-Object Name -eq 'CloudExtendedTimeout').Value | Should -Be 37
		($S | Where-Object Name -eq 'EnableControlledFolderAccess').Options[2] | Should -BeExactly 'Audit Mode'
	}

	It 'Get-CDThreatAction returns the five levels in order and maps the action labels' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ SevereThreatDefaultAction = 3; HighThreatDefaultAction = 2; ModerateThreatDefaultAction = 1; LowThreatDefaultAction = 99; UnknownThreatDefaultAction = 10 } }
		$A = @(Get-CDThreatAction)
		($A.Level -join ',') | Should -BeExactly 'Severe,High,Moderate,Low,Unknown'
		($A | Where-Object Level -eq 'Severe').Action | Should -BeExactly 'Remove'
		($A | Where-Object Level -eq 'High').Action | Should -BeExactly 'Quarantine'
		($A | Where-Object Level -eq 'Moderate').Action | Should -BeExactly 'Clean'
		($A | Where-Object Level -eq 'Low').Action | Should -BeExactly 'Unknown (99)'
		($A | Where-Object Level -eq 'Unknown').Action | Should -BeExactly 'Block'
		($A | Where-Object Level -eq 'Severe').Property | Should -BeExactly 'SevereThreatDefaultAction'
	}
}

# ============================================================
Describe 'InitialiseModule.psm1 reports the real failure' {
	BeforeAll { $Script:InitPath = Join-Path $Script:ModulePath 'InitialiseModule.psm1' }

	It 'no longer reads the oldest error in the session, writes to the host, or carries the dead Publish-CustomXML' {
		$Text = Get-Content -LiteralPath $Script:InitPath -Raw
		$Text | Should -Not -Match '\$Global:Error\[\$ErrorNumber\]'
		$Text | Should -Not -Match 'Write-Host'
		$Text | Should -Not -Match 'Publish-CustomXML'
	}

	It 'a module with a broken function file fails to import and the report names that file and statement, not an unrelated earlier error' {
		$Dest = Join-Path $TestDrive 'ConfigureDefender\0.6'
		New-Item -ItemType Directory -Path $Dest -Force | Out-Null
		Copy-Item (Join-Path $Script:ModulePath '*') $Dest -Recurse -Exclude 'Tests'
		Add-Content -LiteralPath (Join-Path $Dest 'FunctionsWindows\Get-CDNetworkProtection.ps1') -Value "`r`nFunction Broken-Thing { if ( }"
		$Psd1 = Join-Path $Dest 'ConfigureDefender.psd1'
		$Exe  = (Get-Process -Id $PID).Path
		# a different, unrelated error is raised first in the child process
		$Cmd  = "`$null = Get-Item 'C:\this\path\does\not\exist' -ErrorAction SilentlyContinue; try { Import-Module '$Psd1' -Force -ErrorAction Stop; 'IMPORTED' } catch { 'THROWN: ' + `$_.Exception.Message }"
		$Out  = (& $Exe -NoProfile -Command $Cmd 2>&1 | Out-String)
		$Out | Should -Match 'THROWN: Unable to initialise module: ConfigureDefender'
		$Out | Should -Not -Match 'IMPORTED'
		# Windows PowerShell wraps long warning lines at the console width, which can split a file name; join the lines first
		$Flat = $Out -replace '\r?\n', ''
		$Flat | Should -Match 'Get-CDNetworkProtection\.ps1'
		$Out | Should -Match 'Failing Line : \[Function Broken-Thing \{ if \( \}\]'
		$Flat | Should -Not -Match 'this\\path\\does\\not\\exist'
	}
}

# ============================================================
Describe 'Exclusions tab: one table, one set of functions' {
	BeforeAll {
		$Script:HelpersPath = Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'
		$Script:HAst = [System.Management.Automation.Language.Parser]::ParseFile($Script:HelpersPath, [ref]$null, [ref]$null)
		# the table, plus the functions that work on it and the validators / quoting helper they call
		$Assign = $Script:HAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:ExclTypes' }, $true)
		. ([scriptblock]::Create($Assign.Extent.Text))
		foreach ($Name in 'Test-CDExclusionPath', 'Test-CDExclusionProcess', 'Test-CDExclusionExtension', 'Test-CDIPAddress',
			'Get-ExclRequest', 'Get-ExclFiltered', 'Get-ExclValidation', 'Show-ExclDialog')
		{
			$Fn = $Script:HAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
			. ([scriptblock]::Create($Fn.Extent.Text))
		}
		$Script:TabText = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-Exclusions.ps1') -Raw
		$Script:TabAst  = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Tab-Exclusions.ps1'), [ref]$null, [ref]$null)
	}

	Context 'the category table' {
		It 'lists the five categories in the order the buttons appear' {
			($script:ExclTypes.Keys -join ',') | Should -BeExactly 'ASR,Path,Ext,Proc,IP'
		}

		It 'gives every category everything the tab needs' {
			foreach ($Cat in $script:ExclTypes.Keys)
			{
				$Type = $script:ExclTypes[$Cat]
				foreach ($Key in 'Button', 'Tip', 'Label', 'Column', 'Get', 'Set', 'Param', 'Kind', 'AddTitle', 'EditTitle') { ($Cat + '.' + $Key + ' = ' + [bool]$Type[$Key]) | Should -BeExactly ($Cat + '.' + $Key + ' = True') }
				$Type.Kind | Should -BeIn 'Path', 'Process', 'Extension', 'IP'
				if ($Type.Kind -in 'Extension', 'IP') { $Type.Prompt | Should -Not -BeNullOrEmpty }
			}
		}

		It 'points at real module functions: the getter exists and the setter takes that parameter with -Add and -Remove' {
			$Exp = (Get-Module ConfigureDefender).ExportedFunctions
			foreach ($Cat in $script:ExclTypes.Keys)
			{
				$Type = $script:ExclTypes[$Cat]
				$Exp.ContainsKey($Type.Get) | Should -BeTrue
				$Exp.ContainsKey($Type.Set) | Should -BeTrue
				$P = $Exp[$Type.Set].Parameters
				$P.ContainsKey($Type.Param) | Should -BeTrue
				$P.ContainsKey('Add') | Should -BeTrue
				$P.ContainsKey('Remove') | Should -BeTrue
			}
		}
	}

	Context 'Get-ExclRequest' {
		BeforeAll { function Write-MyCatchAudit { param($Source, $ErrorRecord) $null = $Source } }

		It 'builds the function-call request for each category and verb' {
			$R = Get-ExclRequest -Category Path -Value 'C:\a\b' -Verb Add
			$R.Function | Should -BeExactly 'Set-CDExclusionPath'
			$R.Parameters.Path | Should -BeExactly 'C:\a\b'
			$R.Parameters.Add | Should -BeTrue
			$R.Parameters.ContainsKey('Remove') | Should -BeFalse
			$R = Get-ExclRequest -Category ASR -Value 'C:\a\b' -Verb Remove
			$R.Function | Should -BeExactly 'Set-CDASRExclusion'
			$R.Parameters.Path | Should -BeExactly 'C:\a\b'
			$R.Parameters.Remove | Should -BeTrue
			$R = Get-ExclRequest -Category Ext -Value '.tmp' -Verb Add
			$R.Function | Should -BeExactly 'Set-CDExclusionExtension'
			$R.Parameters.Extension | Should -BeExactly '.tmp'
			$R = Get-ExclRequest -Category Proc -Value 'app.exe' -Verb Remove
			$R.Function | Should -BeExactly 'Set-CDExclusionProcess'
			$R.Parameters.Process | Should -BeExactly 'app.exe'
			$R = Get-ExclRequest -Category IP -Value '10.0.0.0/8' -Verb Add
			$R.Function | Should -BeExactly 'Set-CDExclusionIpAddress'
			$R.Parameters.IpAddress | Should -BeExactly '10.0.0.0/8'
		}

		It 'refuses an unknown category and an unknown verb' {
			{ Get-ExclRequest -Category Nope -Value 'x' -Verb Add } | Should -Throw
			{ Get-ExclRequest -Category Path -Value 'x' -Verb Delete } | Should -Throw
		}

		It 'refuses a value with a control character' {
			{ Get-ExclRequest -Category Path -Value "C:\a`nb" -Verb Add } | Should -Throw
		}

		It 'carries apostrophes, curly quotes and an injection attempt as plain data, never as text to parse' {
			$Curly = [string][char]0x2019
			foreach ($Cat in 'Path', 'ASR', 'Proc', 'Ext', 'IP')
			{
				foreach ($Value in "C:\Bob's\a.exe", "C:\Bob${Curly}s\a.exe", "x${Curly}; Get-Process; ${Curly}y")
				{
					$R = Get-ExclRequest -Category $Cat -Value $Value -Verb Add
					$R.Parameters[$script:ExclTypes[$Cat].Param] | Should -BeExactly $Value
					$R.Function | Should -Match '^Set-CD[A-Za-z]+$'
				}
			}
		}

		It 'names, for every category, a setter whose parameter set takes exactly those parameters' {
			$Exp = (Get-Module ConfigureDefender).ExportedFunctions
			foreach ($Cat in $script:ExclTypes.Keys)
			{
				foreach ($Verb in 'Add', 'Remove')
				{
					$R = Get-ExclRequest -Category $Cat -Value 'x' -Verb $Verb
					foreach ($Key in $R.Parameters.Keys) { $Exp[$R.Function].Parameters.ContainsKey($Key) | Should -BeTrue }
				}
			}
		}
	}

	Context 'Get-ExclFiltered' {
		It 'matches literally and ignores case' {
			$Items = 'C:\Apps\Tool[1]\tool.exe', 'C:\Other\thing.exe', 'D:\Data\x.tmp'
			@(Get-ExclFiltered $Items 'tool[1]').Count | Should -Be 1
			@(Get-ExclFiltered $Items 'OTHER').Count   | Should -Be 1
			@(Get-ExclFiltered $Items '*').Count       | Should -Be 0     # a literal *, not a wildcard
			@(Get-ExclFiltered $Items '[').Count       | Should -Be 1     # a literal [, no wildcard error
		}

		It 'returns everything for an empty filter and nothing for no match' {
			$Items = 'a', 'b', 'c'
			@(Get-ExclFiltered $Items '').Count | Should -Be 3
			@(Get-ExclFiltered $Items 'zzz').Count | Should -Be 0
		}
	}

	Context 'Get-ExclValidation' {
		It 'accepts good values, including a UNC path' {
			Get-ExclValidation -Category Path -Value '\\server\share\x' | Should -BeNullOrEmpty
			Get-ExclValidation -Category ASR  -Value 'C:\Apps\x.exe'    | Should -BeNullOrEmpty
			Get-ExclValidation -Category Proc -Value 'app.exe'          | Should -BeNullOrEmpty
			Get-ExclValidation -Category Ext  -Value '.tmp'             | Should -BeNullOrEmpty
			Get-ExclValidation -Category IP   -Value '192.168.1.1'      | Should -BeNullOrEmpty
		}

		It 'rejects bad values with a title and a message that names the value' {
			$P = Get-ExclValidation -Category Path -Value 'relative\x'
			$P.Title | Should -BeExactly 'Invalid Path'
			$P.Message | Should -Match 'relative\\x'
			(Get-ExclValidation -Category Proc -Value 'a|b').Title | Should -BeExactly 'Invalid Process'
			(Get-ExclValidation -Category Ext  -Value 'a b').Title | Should -BeExactly 'Invalid Extension'
			(Get-ExclValidation -Category IP   -Value 'nope').Title | Should -BeExactly 'Invalid IP Address'
		}
	}

	Context 'Show-ExclDialog' {
		BeforeAll {
			function Show-ExclPathDialog ([string]$Title, [string]$Initial = '') { "PATH|$Title|$Initial" }
			function Show-ExclProcessDialog ([string]$Title, [string]$Initial = '') { "PROC|$Title|$Initial" }
			function Show-SimpleTextDialog ([string]$Title, [string]$Prompt, [string]$Initial = '') { "TEXT|$Title|$Prompt|$Initial" }
		}

		It 'picks the dialog and title for the category and mode' {
			Show-ExclDialog -Category ASR  -Mode Add                      | Should -BeExactly 'PATH|Add ASR Exclusion|'
			Show-ExclDialog -Category Path -Mode Edit -Initial 'C:\old'   | Should -BeExactly 'PATH|Edit Exclusion Path|C:\old'
			Show-ExclDialog -Category Proc -Mode Add                      | Should -BeExactly 'PROC|Add Exclusion Process|'
			Show-ExclDialog -Category Ext  -Mode Edit -Initial '.tmp'     | Should -BeExactly 'TEXT|Edit Exclusion Extension|File extension to exclude (e.g. .tmp or tmp):|.tmp'
			Show-ExclDialog -Category IP   -Mode Add                      | Should -BeExactly 'TEXT|Add Exclusion IP Address|IP address to exclude (IPv4 or IPv6):|'
		}
	}

	Context 'the tab script' {
		It 'no longer carries five copies of anything: the per-category functions are gone and the single ones exist' {
			foreach ($Old in 'Update-ExclASRView', 'Update-ExclProcView', 'Update-ExclPathView', 'Update-ExclExtView', 'Update-ExclIPView') { $Script:TabText | Should -Not -Match $Old }
			foreach ($New in 'Update-ExclView', 'Invoke-ExclRefresh', 'Edit-ExclEntry', 'Switch-ExclCategory') { $Script:TabText | Should -Match ('function ' + $New) }
			$Script:TabText | Should -Not -Match '-ilike'
			$Script:TabText | Should -Not -Match '-replace "''"'
		}

		It 'the main script switches the Exclusions view through the single function' {
			$Main = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1') -Raw
			$Main | Should -Match 'Update-ExclView \$script:ExclCategory'
			$Main | Should -Not -Match 'Update-Excl(ASR|Proc|Path|Ext|IP)View'
		}

		It 'editing adds the new entry before it removes the old one' {
			$Fn = $Script:TabAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Edit-ExclEntry' }, $true)
			$Text = $Fn.Extent.Text
			$Add = $Text.IndexOf("'Add'"); $Remove = $Text.IndexOf("'Remove'")
			$Add | Should -BeGreaterThan -1
			$Remove | Should -BeGreaterThan $Add
		}

		It 'wires the edit handler and the size handler once, in the loop that builds the list views' {
			([regex]::Matches($Script:TabText, 'Add_DoubleClick')).Count | Should -Be 1
			([regex]::Matches($Script:TabText, 'Edit-ExclEntry \$this\.Tag')).Count | Should -Be 1
		}

		It 'skips the placeholder row when editing and when removing' {
			([regex]::Matches($Script:TabText, "\`$placeholder")).Count | Should -BeGreaterOrEqual 2
		}
	}
}

# ============================================================
Describe 'GUI small fixes: History custom date, error status text, cursor reset' {
	BeforeAll {
		$Script:GuiDir = Join-Path $Script:ModulePath 'Scripts'
		$HistAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:GuiDir 'GUI-Tab-History.ps1'), [ref]$null, [ref]$null)
		$Fn = $HistAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-HistSinceDate' }, $true)
		. ([scriptblock]::Create($Fn.Extent.Text))
		$HelpAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:GuiDir 'GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		$Fn2 = $HelpAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Write-OperationError' }, $true)
		. ([scriptblock]::Create($Fn2.Extent.Text))
	}

	It 'History: "Custom Date..." reuses the date already picked instead of asking on every refresh' {
		$TsCbHistSince = [PSCustomObject]@{ SelectedItem = 'Custom Date...' }
		$script:HistAskDate    = $false
		$script:HistCustomDate = [datetime]'2026-01-02'
		Get-HistSinceDate | Should -Be ([datetime]'2026-01-02')
	}

	It 'History: the other choices are unchanged' {
		$TsCbHistSince = [PSCustomObject]@{ SelectedItem = 'All Time' }
		Get-HistSinceDate | Should -BeNullOrEmpty
		$TsCbHistSince = [PSCustomObject]@{ SelectedItem = 'Last 7 Days' }
		((Get-Date) - (Get-HistSinceDate)).TotalDays | Should -BeGreaterThan 6.9
	}

	It 'History: picking a different "since" choice makes it ask again' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-History.ps1') -Raw
		$Text | Should -Match 'Add_SelectedIndexChanged\(\{ \$script:HistAskDate = \$true;'
	}

	It 'Write-OperationError tells the user WHERE the details are, and writes them there' {
		$OldTemp = $env:TEMP
		try
		{
			$env:TEMP = $TestDrive
			$StatusLabel = [PSCustomObject]@{ Text = '' }
			try { throw 'something went wrong for the test' } catch { Write-OperationError -Operation 'Unit test' -ErrorInfo $_ }
			$Log = Get-ChildItem -LiteralPath $TestDrive -Filter 'ConfigureDefender-*.log' | Select-Object -First 1
			$Log | Should -Not -BeNullOrEmpty
			$StatusLabel.Text | Should -Match ([regex]::Escape($Log.FullName))
			(Get-Content -LiteralPath $Log.FullName -Raw) | Should -Match 'something went wrong for the test'
		}
		finally { $env:TEMP = $OldTemp }
	}

	It 'every place that clears the wait cursor property also resets the real cursor' {
		foreach ($File in Get-ChildItem -LiteralPath $Script:GuiDir -Filter *.ps1)
		{
			$Text  = Get-Content -LiteralPath $File.FullName -Raw
			$Prop  = ([regex]::Matches($Text, 'UseWaitCursor = \$false')).Count
			$Reset = ([regex]::Matches($Text, '\[System\.Windows\.Forms\.Cursor\]::Current = \[System\.Windows\.Forms\.Cursors\]::Default')).Count
			($File.Name + ': ' + $Prop + ' vs ' + $Reset) | Should -BeExactly ($File.Name + ': ' + $Prop + ' vs ' + $Prop)
		}
	}

	It 'the tab region labels run 1 to 7 in the order the tabs appear' {
		$Expected = [ordered]@{ 'GUI-Tab-Settings.ps1' = 'Tab 1'; 'GUI-Tab-ASR.ps1' = 'Tab 2'; 'GUI-Tab-Exclusions.ps1' = 'Tab 3'; 'GUI-Tab-CFA.ps1' = 'Tab 4' }
		foreach ($Name in $Expected.Keys)
		{
			(Get-Content -LiteralPath (Join-Path $Script:GuiDir $Name) -TotalCount 1) | Should -Match ('^#region ' + $Expected[$Name] + ' - ')
		}
	}
}

# ============================================================
Describe 'Busy cursor helpers' {
	BeforeAll {
		Add-Type -AssemblyName System.Windows.Forms
		$Script:GuiDir = Join-Path $Script:ModulePath 'Scripts'
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:GuiDir 'GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		foreach ($Name in 'Enter-GuiBusy', 'Exit-GuiBusy')
		{
			$Fn = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
			. ([scriptblock]::Create($Fn.Extent.Text))
		}
	}

	It 'Enter-GuiBusy sets the status text (default "Loading...") and the busy flag' {
		$StatusLabel = [PSCustomObject]@{ Text = '' }
		$Form        = [PSCustomObject]@{ UseWaitCursor = $false }
		Enter-GuiBusy
		$StatusLabel.Text | Should -BeExactly 'Loading...'
		$Form.UseWaitCursor | Should -BeTrue
		Enter-GuiBusy 'Reading the event log...'
		$StatusLabel.Text | Should -BeExactly 'Reading the event log...'
	}

	It 'Exit-GuiBusy clears the busy flag and resets the real cursor' {
		$Form = [PSCustomObject]@{ UseWaitCursor = $true }
		Add-Type -AssemblyName System.Windows.Forms
		[System.Windows.Forms.Cursor]::Current = [System.Windows.Forms.Cursors]::WaitCursor
		Exit-GuiBusy
		$Form.UseWaitCursor | Should -BeFalse
		[System.Windows.Forms.Cursor]::Current | Should -Be ([System.Windows.Forms.Cursors]::Default)
	}

	It 'no GUI script repeats the pattern any more: the busy flag is touched only inside the two helpers' {
		foreach ($File in Get-ChildItem -LiteralPath $Script:GuiDir -Filter *.ps1)
		{
			$Text = Get-Content -LiteralPath $File.FullName -Raw
			$Raw  = ([regex]::Matches($Text, 'UseWaitCursor = \$(true|false)')).Count
			$Expected = if ($File.Name -eq 'GUI-Helpers.ps1') { 2 } else { 0 }
			($File.Name + ': ' + $Raw) | Should -BeExactly ($File.Name + ': ' + $Expected)
		}
	}

	It 'every handler that enters the busy state also leaves it' {
		foreach ($File in Get-ChildItem -LiteralPath $Script:GuiDir -Filter *.ps1)
		{
			$FileAst = [System.Management.Automation.Language.Parser]::ParseFile($File.FullName, [ref]$null, [ref]$null)
			$Enter = @($FileAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Enter-GuiBusy' }, $true)).Count   # real calls only: not comments, not the definition
			$Exit  = @($FileAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Exit-GuiBusy' }, $true)).Count
			($File.Name + ': enter ' + $Enter + ' / exit ' + $Exit) | Should -BeExactly ($File.Name + ': enter ' + $Enter + ' / exit ' + $Enter)
		}
	}

	It 'the busy state is left in a finally block, so an error or a return cannot leave the cursor spinning' {
		foreach ($Name in 'GUI-Tab-ASR.ps1', 'GUI-Tab-Settings.ps1', 'GUI-Tab-History.ps1', 'GUI-Tab-CFA.ps1', 'GUI-Tab-ThreatEvents.ps1', 'GUI-Tab-Exclusions.ps1', 'ConfigureDefenderGUI.ps1')
		{
			$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:GuiDir $Name), [ref]$null, [ref]$null)
			$Calls = $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Exit-GuiBusy' }, $true)
			foreach ($C in $Calls)
			{
				$P = $C.Parent; $InFinally = $false
				while ($P) { if ($P -is [System.Management.Automation.Language.TryStatementAst]) { if ($P.Finally -and $P.Finally.Extent.StartOffset -le $C.Extent.StartOffset -and $P.Finally.Extent.EndOffset -ge $C.Extent.EndOffset) { $InFinally = $true }; break }; $P = $P.Parent }
				($Name + ' line ' + $C.Extent.StartLineNumber + ': ' + $InFinally) | Should -BeExactly ($Name + ' line ' + $C.Extent.StartLineNumber + ': True')
			}
		}
	}
}

# ============================================================
Describe '0.6: Test-CDEntryMissing only judges a path on a ready fixed drive' {
	BeforeAll {
		$Script:Mod = Get-Module ConfigureDefender
		$Used = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpper() })
		$Script:FreeLetter = ('ZYXWVUTSRQPONMLKJIHGFED'.ToCharArray() | Where-Object { "$_" -notin $Used } | Select-Object -First 1)
	}

	It 'a file on a drive that is not present is NOT missing (a detached USB drive or VHD, or a mapped drive the elevated side cannot see)' {
		$Script:FreeLetter | Should -Not -BeNullOrEmpty
		& $Script:Mod { param($p) Test-CDEntryMissing $p } ("{0}:\Tools\app.exe" -f $Script:FreeLetter) | Should -BeFalse
	}

	It 'a UNC path is NOT missing' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } '\\no-such-server-xyz\share\app.exe' | Should -BeFalse
	}

	It 'a path with no drive letter is NOT missing' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } 'app.exe' | Should -BeFalse
		& $Script:Mod { param($p) Test-CDEntryMissing $p } '\Windows\no-such-file.exe' | Should -BeFalse
	}

	It 'a file that is gone from the system drive is still missing' {
		& $Script:Mod { param($p) Test-CDEntryMissing $p } (Join-Path ($env:SystemDrive + '\') 'cd-no-such-folder-xyz\app.exe') | Should -BeTrue
	}
}

# ============================================================
Describe '0.6: -RemoveMissing keeps entries it cannot judge' {
	BeforeAll {
		$Used = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpper() })
		$Letter = ('ZYXWVUTSRQPONMLKJIHGFED'.ToCharArray() | Where-Object { "$_" -notin $Used } | Select-Object -First 1)
		$Script:Present = Join-Path $TestDrive 'present.exe'
		Set-Content -LiteralPath $Script:Present -Value 'x'
		$Script:Gone    = Join-Path $TestDrive 'gone.exe'
		$Script:OnAbsentDrive = "{0}:\Apps\tool.exe" -f $Letter
		$Script:OnShare = '\\no-such-server-xyz\share\tool.exe'
		$Script:List = @($Script:Present, $Script:Gone, $Script:OnAbsentDrive, $Script:OnShare)
	}
	BeforeEach {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ ControlledFolderAccessAllowedApplications = $Script:List } }
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
	}

	It 'removes only the entry that is gone from a ready fixed drive' {
		Set-CDAllowedApplication -RemoveMissing
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly -ParameterFilter { $ControlledFolderAccessAllowedApplications -eq $Script:Gone }
	}

	It '-CheckMissing lists only that entry too' {
		$Missing = @(Get-CDAllowedApplication -CheckMissing)
		$Missing.Count | Should -Be 1
		$Missing[0] | Should -BeExactly $Script:Gone
	}

	It 'records each removal in the event log' {
		Set-CDAllowedApplication -RemoveMissing
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4005 -and $Message -like '*removed (missing)*gone.exe*' }
	}
}

# ============================================================
Describe '0.6: Rm Missing lists the entries and asks before removing anything' {
	BeforeAll {
		$Script:CfaText = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-CFA.ps1') -Raw
		$Start = $Script:CfaText.IndexOf('$TsBtnAppsRemoveMissing.Add_Click')
		$Script:Handler = if ($Start -ge 0) { $Script:CfaText.Substring($Start) } else { '' }
		$HelperAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		$Def = $HelperAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-CDRemoveMissingPrompt' }, $true)
		if ($Def) { . ([scriptblock]::Create($Def.Extent.Text)) }
	}

	It 'the handler no longer asks the elevated server to decide (-RemoveMissing is not sent)' {
		$Script:Handler | Should -Not -BeNullOrEmpty
		$Script:Handler | Should -Not -Match 'Set-CDAllowedApplication -RemoveMissing'
	}

	It 'the handler shows a Yes / No box, default No, BEFORE it sends any removal' {
		$Box  = $Script:Handler.IndexOf('MessageBox]::Show')
		$Send = $Script:Handler.IndexOf('Invoke-CDRequest')
		$Box  | Should -BeGreaterThan -1
		$Send | Should -BeGreaterThan $Box
		$Script:Handler | Should -Match "'YesNo'"
		$Script:Handler | Should -Match "'Button2'"
	}

	It 'the handler removes the confirmed entries one by one, each path sent as data' {
		$Script:Handler | Should -Match "-Function 'Set-CDAllowedApplication' -Parameters @\{ Path = \[string\]\`$A; Remove = \`$true \}"
	}

	It 'the prompt lists every entry up to the cap, then says how many more' {
		$Few = Get-CDRemoveMissingPrompt -Entries @('C:\a\one.exe', 'C:\a\two.exe')
		$Few | Should -Match 'one\.exe'
		$Few | Should -Match 'two\.exe'
		$Few | Should -Match 'not touched'
		$Many = Get-CDRemoveMissingPrompt -Entries @(1..30 | ForEach-Object { "C:\apps\app$_.exe" })
		$Many | Should -Match 'app25\.exe'
		$Many | Should -Not -Match 'app26\.exe'
		$Many | Should -Match '5 more'
	}
}

# ============================================================
Describe '0.6: every change to Defender is recorded in the Application event log' {
	BeforeAll {
		$Script:AuditExe = Join-Path $TestDrive 'auditapp.exe'
		Set-Content -LiteralPath $Script:AuditExe -Value 'x'
	}
	BeforeEach {
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'); ControlledFolderAccessAllowedApplications = @() } }
	}

	It 'writes event <Id> for <Name>' -ForEach @(
		@{ Name = 'Set-CDExclusionPath add';       Block = { Set-CDExclusionPath -Path 'C:\Data\x' -Add };                  Id = 4002; Match = 'path exclusion added: C:\\Data\\x' }
		@{ Name = 'Set-CDExclusionPath remove';    Block = { Set-CDExclusionPath -Path 'C:\Data\x' -Remove };               Id = 4002; Match = 'path exclusion removed: C:\\Data\\x' }
		@{ Name = 'Set-CDExclusionProcess add';    Block = { Set-CDExclusionProcess -Process 'tool.exe' -Add };             Id = 4002; Match = 'process exclusion added: tool\.exe' }
		@{ Name = 'Set-CDExclusionExtension remove'; Block = { Set-CDExclusionExtension -Extension 'tmp' -Remove };         Id = 4002; Match = 'extension exclusion removed: tmp' }
		@{ Name = 'Set-CDExclusionIpAddress add';  Block = { Set-CDExclusionIpAddress -IpAddress '10.0.0.5' -Add };         Id = 4002; Match = 'IP-address exclusion added: 10\.0\.0\.5' }
		@{ Name = 'Set-CDASRExclusion add';        Block = { Set-CDASRExclusion -Path 'C:\MyApp\' -Add };                   Id = 4002; Match = 'ASR-only exclusion added: C:\\MyApp\\' }
		@{ Name = 'Set-CDASRRule change';          Block = { Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action Disabled }; Id = 4003; Match = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550 set to Disabled' }
		@{ Name = 'Set-CDASRRule remove';          Block = { Set-CDASRRule -RemoveGUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' }; Id = 4003; Match = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550 removed' }
		@{ Name = 'Set-CDASRRule AddAll';          Block = { Set-CDASRRule -AddAll -Action Audit };                         Id = 4003; Match = 'all 19 known rules set to Audit' }
		@{ Name = 'Set-CDASRRule RemoveAll';       Block = { Set-CDASRRule -RemoveAll };                                    Id = 4003; Match = 'all configured rules removed \(1\)' }
		@{ Name = 'Set-CDControlledFolderAccess';  Block = { Set-CDControlledFolderAccess -Disable };                       Id = 4004; Match = 'Controlled Folder Access set to Disable' }
		@{ Name = 'Set-CDNetworkProtection';       Block = { Set-CDNetworkProtection -Audit };                              Id = 4007; Match = 'Network Protection set to Audit' }
		@{ Name = 'Set-CDControlledFolder remove'; Block = { Set-CDControlledFolder -Folder 'C:\MyData' -Remove };          Id = 4006; Match = 'protected folder removed: C:\\MyData' }
		@{ Name = 'Set-CDAllowedApplication add';  Block = { Set-CDAllowedApplication -Path $Script:AuditExe -Add };       Id = 4005; Match = 'allowed application added: .*auditapp\.exe' }
		@{ Name = 'Set-CDAllowedApplication remove'; Block = { Set-CDAllowedApplication -Path 'C:\MyApp\app.exe' -Remove }; Id = 4005; Match = 'allowed application removed: C:\\MyApp\\app\.exe' }
		@{ Name = 'Set-CDThreatAction';            Block = { Set-CDThreatAction -Level Low -Action Allow };                 Id = 4008; Match = 'Low-severity threat default action set to Allow' }
	) {
		$Script:ExpId = $Id; $Script:ExpMatch = $Match
		& $Block
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq $Script:ExpId -and $Message -match $Script:ExpMatch }
	}

	It 'writes no event when the change itself fails (<Name>)' -ForEach @(
		@{ Name = 'path exclusion';  Block = { Set-CDExclusionPath -Path 'C:\Data\x' -Add } }
		@{ Name = 'ASR rule';        Block = { Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action Blocked } }
		@{ Name = 'allowed app';     Block = { Set-CDAllowedApplication -Path $Script:AuditExe -Add } }
		@{ Name = 'protected folder'; Block = { Set-CDControlledFolder -Folder 'C:\MyData' -Add } }
	) {
		Mock -ModuleName ConfigureDefender Add-MpPreference { throw 'Defender refused' }
		{ & $Block } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly
	}

	It 'writes no event when Set-MpPreference fails (Controlled Folder Access, Network Protection, threat action)' {
		Mock -ModuleName ConfigureDefender Set-MpPreference { throw 'Defender refused' }
		{ Set-CDControlledFolderAccess -Disable } | Should -Throw
		{ Set-CDNetworkProtection -Disable } | Should -Throw
		{ Set-CDThreatAction -Level Low -Action Allow } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly
	}
}

# ============================================================
Describe '0.6: Set-CDSetting accepts only the settings the GUI offers and never assumes a comparison matched' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
	}

	It 'the ValidateSet is exactly the list of names Get-CDSetting returns' {
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ Anything = 1 } }
		$Vs = @((Get-Command Set-CDSetting).Parameters['Name'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] })
		$Vs.Count | Should -Be 1
		$Offered = @(Get-CDSetting | ForEach-Object { $_.Name } | Sort-Object)
		Compare-Object -ReferenceObject $Offered -DifferenceObject @($Vs[0].ValidValues | Sort-Object) | Should -BeNullOrEmpty
	}

	It 'rejects a preference the GUI does not offer, before anything reaches Defender' {
		{ Set-CDSetting -Name 'DisableIntrusionPreventionSystem' -Value $true } | Should -Throw
		{ Set-CDSetting -Name 'ExclusionPath' -Value 'C:\' } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
	}

	It 'reports a read-back value that cannot be compared as unconfirmed (it used to be assumed to match)' {
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ PUAProtection = 'not-a-number' } }
		{ Set-CDSetting -Name 'PUAProtection' -Value 2 } | Should -Throw -ExpectedMessage 'Not confirmed*'
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $Message -like 'NOT CONFIRMED:*' }
	}
}

# ============================================================
Describe '0.6: broad exclusion paths' {
	BeforeAll {
		$Script:Mod = Get-Module ConfigureDefender
		$HelperAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		$Script:HelperAst = $HelperAst
	}
	BeforeEach {
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
	}

	It 'calls a drive root, a bare wildcard and the core system folders broad' {
		$Broad = @('C:\', 'C:', 'c:\*', 'D:\**', '*', '*.*', '%SystemRoot%', '%SystemRoot%\*', '%SystemRoot%\System32', '%ProgramFiles%\', '%ProgramFiles(x86)%\*', '%ProgramData%', ($env:SystemDrive + '\Users'), '%USERPROFILE%\*', $env:SystemRoot)
		$Wrong = @($Broad | Where-Object { -not (& $Script:Mod { param($p) Test-CDBroadExclusionPath $p } $_) })
		($Wrong -join ' | ') | Should -BeExactly ''
	}

	It 'does not call a folder below those, a share path or an ordinary pattern broad' {
		$Narrow = @('C:\Data\*', 'C:\Temp\file?.tmp', '%SystemRoot%\Temp', ($env:USERPROFILE + '\Downloads'), '\\server\share\tools\*', 'C:\Program Files\MyApp', '', $null)
		$Wrong = @($Narrow | Where-Object { & $Script:Mod { param($p) Test-CDBroadExclusionPath $p } $_ })
		($Wrong -join ' | ') | Should -BeExactly ''
	}

	It 'Set-CDExclusionPath adds a broad path only with -AllowBroad, then warns and the event says BROAD' {
		Set-CDExclusionPath -Path 'C:\' -Add -AllowBroad -WarningVariable Warn -WarningAction SilentlyContinue
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly
		@($Warn).Count | Should -BeGreaterThan 0
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4002 -and $Message -like '*BROAD*' }
	}

	It 'Set-CDExclusionPath does not warn or flag an ordinary path' {
		Set-CDExclusionPath -Path 'C:\Data\tools\*' -Add -WarningVariable Warn -WarningAction SilentlyContinue
		@($Warn).Count | Should -Be 0
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly -ParameterFilter { $Message -like '*BROAD*' }
	}

	It 'Set-CDASRExclusion flags a broad path the same way (with -AllowBroad)' {
		Set-CDASRExclusion -Path 'D:\' -Add -AllowBroad -WarningAction SilentlyContinue
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4002 -and $Message -like '*BROAD*' }
	}

	It 'the GUI forwarder reaches the module' {
		$Def = $Script:HelperAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-CDBroadExclusionPath' }, $true)
		$Def | Should -Not -BeNullOrEmpty
		. ([scriptblock]::Create($Def.Extent.Text))
		Test-CDBroadExclusionPath 'C:\' | Should -BeTrue
		Test-CDBroadExclusionPath 'C:\Data\x' | Should -BeFalse
	}

	It 'the Exclusions tab asks Yes / No (default No) before a broad path is sent' {
		$Def = $Script:HelperAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Confirm-ExclValue' }, $true)
		$Def.Extent.Text | Should -Match 'Test-CDBroadExclusionPath'
		$Def.Extent.Text | Should -Match "'YesNo'"
		$Def.Extent.Text | Should -Match "'Button2'"
	}

	It 'the GUI no longer caps a typed path at 260 characters' {
		(Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1') -Raw) | Should -Not -Match 'Length -gt 260'
	}
}

Describe '0.6 / CD-03: a broad exclusion is refused unless -AllowBroad, and the list of what is broad' {
	BeforeAll {
		$Script:Mod = Get-Module ConfigureDefender
		$Script:Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
	}
	BeforeEach {
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
	}

	It 'Test-CDBroadExclusionPath calls <Value> broad (Path)' -ForEach @(
		@{ Value = 'D:\Users' }, @{ Value = 'D:\Windows' }, @{ Value = 'E:\Windows\System32' }, @{ Value = 'F:\Program Files' }, @{ Value = 'F:\Program Files (x86)\' }, @{ Value = 'D:\ProgramData' }
		@{ Value = '\\server\share' }, @{ Value = '\\server\share\' }, @{ Value = '\\server' }, @{ Value = '\\server\share\*' }
		@{ Value = '*.exe' }, @{ Value = 'C:\*\*.exe' }, @{ Value = 'C:\**' }, @{ Value = 'D:\*.dll' }, @{ Value = 'C:\Windows\*.dll' }, @{ Value = '\\*\share\x' }
		@{ Value = '\\?\C:\' }, @{ Value = '\\?\C:' }, @{ Value = '\\?\Volume{12345678-1234-1234-1234-123456789abc}\' }, @{ Value = '\\?\UNC\server\share' }, @{ Value = '\\.\D:\' }
		@{ Value = 'C:/' }, @{ Value = 'C:\Temp\..' }, @{ Value = 'C:\Data\..\Windows' }, @{ Value = 'c:\USERS' }
	) {
		& $Script:Mod { param($p) Test-CDBroadExclusionPath -Path $p } $Value | Should -BeTrue
	}

	It 'Test-CDBroadExclusionPath calls <Value> NOT broad (Path)' -ForEach @(
		@{ Value = 'C:\Windows\Temp' }, @{ Value = 'C:\Users\Name\Downloads' }, @{ Value = 'D:\Users\Name\Documents' }, @{ Value = 'C:\Program Files\MyApp' }
		@{ Value = 'C:\Temp\*.tmp' }, @{ Value = 'C:\Data\tools\*' }, @{ Value = '\\server\share\folder' }, @{ Value = '\\server\share\folder\*' }, @{ Value = 'C:\Temp\*\x.log' }
		@{ Value = 'D:\Data' }, @{ Value = '\\?\C:\Temp\x' }, @{ Value = 'app.exe' }
	) {
		& $Script:Mod { param($p) Test-CDBroadExclusionPath -Path $p } $Value | Should -BeFalse
	}

	It 'Test-CDBroadExclusionPath: extension <Value> is <Expect>' -ForEach @(
		@{ Value = 'exe'; Expect = $true }, @{ Value = '.exe'; Expect = $true }, @{ Value = '*.EXE'; Expect = $true }, @{ Value = '.ps1'; Expect = $true }, @{ Value = 'dll'; Expect = $true }
		@{ Value = 'sys'; Expect = $true }, @{ Value = 'scr'; Expect = $true }, @{ Value = 'com'; Expect = $true }, @{ Value = 'bat'; Expect = $true }, @{ Value = 'cmd'; Expect = $true }
		@{ Value = 'psm1'; Expect = $true }, @{ Value = 'vbs'; Expect = $true }, @{ Value = 'vbe'; Expect = $true }, @{ Value = 'js'; Expect = $true }, @{ Value = 'jse'; Expect = $true }
		@{ Value = 'wsf'; Expect = $true }, @{ Value = 'msi'; Expect = $true }, @{ Value = 'msp'; Expect = $true }, @{ Value = 'lnk'; Expect = $true }, @{ Value = 'hta'; Expect = $true }
		@{ Value = 'cpl'; Expect = $true }, @{ Value = 'jar'; Expect = $true }, @{ Value = '*'; Expect = $true }, @{ Value = '.*'; Expect = $true }
		@{ Value = 'txt'; Expect = $false }, @{ Value = '.log'; Expect = $false }, @{ Value = 'tmp'; Expect = $false }, @{ Value = 'iso'; Expect = $false }
	) {
		& $Script:Mod { param($p) Test-CDBroadExclusionPath -Path $p -Kind Extension } $Value | Should -Be $Expect
	}

	It 'Test-CDBroadExclusionPath: process <Value> is <Expect>' -ForEach @(
		@{ Value = 'powershell.exe'; Expect = $true }, @{ Value = 'pwsh.exe'; Expect = $true }, @{ Value = 'cmd.exe'; Expect = $true }, @{ Value = 'wscript.exe'; Expect = $true }
		@{ Value = 'cscript.exe'; Expect = $true }, @{ Value = 'mshta.exe'; Expect = $true }, @{ Value = 'rundll32.exe'; Expect = $true }, @{ Value = 'regsvr32.exe'; Expect = $true }
		@{ Value = 'msiexec.exe'; Expect = $true }, @{ Value = 'python.exe'; Expect = $true }, @{ Value = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Expect = $true }
		@{ Value = 'D:\tools\Python.EXE'; Expect = $true }, @{ Value = '\\nas\share\cmd.exe'; Expect = $true }, @{ Value = '*'; Expect = $true }
		@{ Value = 'myapp.exe'; Expect = $false }, @{ Value = 'C:\Program Files\MyApp\myapp.exe'; Expect = $false }, @{ Value = 'git.exe'; Expect = $false }
	) {
		& $Script:Mod { param($p) Test-CDBroadExclusionPath -Path $p -Kind Process } $Value | Should -Be $Expect
	}

	It '<Fn> refuses a broad entry on Add without -AllowBroad: no Defender call, no event, no fault audit, and names the switch' -ForEach @(
		@{ Fn = 'Set-CDExclusionPath';      Param = 'Path';      Value = 'C:\' }
		@{ Fn = 'Set-CDExclusionPath';      Param = 'Path';      Value = '*.exe' }
		@{ Fn = 'Set-CDExclusionPath';      Param = 'Path';      Value = 'D:\Users' }
		@{ Fn = 'Set-CDExclusionPath';      Param = 'Path';      Value = '\\server\share' }
		@{ Fn = 'Set-CDASRExclusion';       Param = 'Path';      Value = 'C:\Windows' }
		@{ Fn = 'Set-CDASRExclusion';       Param = 'Path';      Value = 'C:\*\*.exe' }
		@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension'; Value = '.exe' }
		@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension'; Value = 'ps1' }
		@{ Fn = 'Set-CDExclusionProcess';   Param = 'Process';   Value = 'powershell.exe' }
		@{ Fn = 'Set-CDExclusionProcess';   Param = 'Process';   Value = 'C:\Python\python.exe' }
	) {
		$Args1 = @{ $Param = $Value; Add = $true }
		{ & $Fn @Args1 } | Should -Throw '*-AllowBroad*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
	}

	It '<Fn> adds the same broad entry with -AllowBroad, warns, and the event says BROAD' -ForEach @(
		@{ Fn = 'Set-CDExclusionPath';      Param = 'Path';      Value = 'D:\Users' }
		@{ Fn = 'Set-CDASRExclusion';       Param = 'Path';      Value = 'C:\*\*.exe' }
		@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension'; Value = '.exe' }
		@{ Fn = 'Set-CDExclusionProcess';   Param = 'Process';   Value = 'powershell.exe' }
	) {
		$Args1 = @{ $Param = $Value; Add = $true; AllowBroad = $true }
		& $Fn @Args1 -WarningVariable Warn -WarningAction SilentlyContinue
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly
		@($Warn).Count | Should -BeGreaterThan 0
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4002 -and $Message -like '*BROAD*' }
	}

	It '<Fn> accepts an ordinary entry without -AllowBroad' -ForEach @(
		@{ Fn = 'Set-CDExclusionPath';      Param = 'Path';      Value = 'C:\Temp\*.tmp' }
		@{ Fn = 'Set-CDASRExclusion';       Param = 'Path';      Value = 'C:\MyApp\' }
		@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension'; Value = '.log' }
		@{ Fn = 'Set-CDExclusionProcess';   Param = 'Process';   Value = 'myapp.exe' }
	) {
		$Args1 = @{ $Param = $Value; Add = $true }
		& $Fn @Args1
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $Message -notlike '*BROAD*' }
	}

	It '<Fn> Remove of a broad entry is never blocked' -ForEach @(
		@{ Fn = 'Set-CDExclusionPath';      Param = 'Path';      Value = 'C:\' }
		@{ Fn = 'Set-CDASRExclusion';       Param = 'Path';      Value = 'C:\Windows' }
		@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension'; Value = '.exe' }
		@{ Fn = 'Set-CDExclusionProcess';   Param = 'Process';   Value = 'cmd.exe' }
	) {
		$Args1 = @{ $Param = $Value; Remove = $true }
		{ & $Fn @Args1 } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly
	}

	It 'the GUI request carries AllowBroad only for a confirmed broad Add, never for Remove or an ordinary value' {
		$Def = $Script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in 'Test-CDBroadExclusionPath', 'Get-ExclRequest' }, $true)
		foreach ($D in $Def) { . ([scriptblock]::Create($D.Extent.Text)) }
		$Assign = $Script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:ExclTypes' }, $true)
		. ([scriptblock]::Create($Assign.Extent.Text))
		function Write-MyCatchAudit { param($Source, $ErrorRecord) }
		(Get-ExclRequest -Category Path -Value 'C:\' -Verb Add -AllowBroad).Parameters.ContainsKey('AllowBroad') | Should -BeTrue
		(Get-ExclRequest -Category ASR -Value 'D:\Users' -Verb Add -AllowBroad).Parameters.ContainsKey('AllowBroad') | Should -BeTrue
		(Get-ExclRequest -Category Ext -Value '.exe' -Verb Add -AllowBroad).Parameters.ContainsKey('AllowBroad') | Should -BeTrue
		(Get-ExclRequest -Category Proc -Value 'cmd.exe' -Verb Add -AllowBroad).Parameters.ContainsKey('AllowBroad') | Should -BeTrue
		(Get-ExclRequest -Category Path -Value 'C:\' -Verb Add).Parameters.ContainsKey('AllowBroad') | Should -BeFalse
		(Get-ExclRequest -Category Path -Value 'C:\' -Verb Remove -AllowBroad).Parameters.ContainsKey('AllowBroad') | Should -BeFalse
		(Get-ExclRequest -Category Path -Value 'C:\Data' -Verb Add -AllowBroad).Parameters.ContainsKey('AllowBroad') | Should -BeFalse
		(Get-ExclRequest -Category IP -Value '10.0.0.1' -Verb Add -AllowBroad).Parameters.ContainsKey('AllowBroad') | Should -BeFalse
	}

	It 'the Exclusions tab asks first (Confirm-ExclValue returns before any request) and then sends -AllowBroad on Add and on the Add half of Edit' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-Exclusions.ps1') -Raw
		([regex]::Matches($Text, "Get-ExclRequest \`$Cat \`$(Val|NewVal) 'Add' -AllowBroad")).Count | Should -Be 2
		([regex]::Matches($Text, "if \(-not \(Confirm-ExclValue")).Count | Should -Be 2
		$Def = $Script:Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Confirm-ExclValue' }, $true)
		$Def.Extent.Text | Should -Match "'Extension', 'Process'"
		$Def.Extent.Text | Should -Match "'Button2'"
	}
}

# ============================================================
# ============================================================
Describe '0.6: Set-CDCIVerbose registers its watchdog before it switches the channel on' {
	BeforeEach {
		$Script:Seq = [System.Collections.Generic.List[string]]::new()
		$Script:Act = $null
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Unregister-ScheduledTask { $Script:Seq.Add('unregister') }
		# the real New-ScheduledTask* run (they only build objects); the Register mock keeps what the watchdog would execute
		Mock -ModuleName ConfigureDefender Register-ScheduledTask { $Script:Seq.Add('register'); $Script:Act = @{ Execute = $Action.Execute; Argument = $Action.Arguments }; [PSCustomObject]@{} }
		# SaveChanges records the moment the channel is saved as ENABLED
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			$o = [PSCustomObject]@{ IsEnabled = $false; MaximumSizeInBytes = 1052672; LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Retain }
			$o | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value { if ($this.IsEnabled) { $Script:Seq.Add('enable') } }
			$o
		}
	}

	It 'registers the watchdog first, then enables the channel' {
		$null = Set-CDCIVerbose -WatchdogMinutes 5
		$Script:Seq | Should -Contain 'register'
		$Script:Seq | Should -Contain 'enable'
		$Script:Seq.IndexOf('register') | Should -BeLessThan $Script:Seq.IndexOf('enable')
	}

	It 'when the watchdog cannot be registered it throws and the channel is never enabled' {
		Mock -ModuleName ConfigureDefender Register-ScheduledTask { throw 'Access is denied.' }
		{ Set-CDCIVerbose -WatchdogMinutes 5 } | Should -Throw
		$Script:Seq | Should -Not -Contain 'enable'
	}

	It 'when the channel cannot be enabled the watchdog is removed again' {
		Mock -ModuleName ConfigureDefender Get-WinEvent {
			$o = [PSCustomObject]@{ IsEnabled = $false; MaximumSizeInBytes = 1052672; LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Retain }
			$o | Add-Member -MemberType ScriptMethod -Name SaveChanges -Value { if ($this.IsEnabled) { throw 'The channel refused.' } }
			$o
		}
		{ Set-CDCIVerbose -WatchdogMinutes 5 } | Should -Throw
		$Script:Seq | Should -Contain 'register'
		$Script:Seq[$Script:Seq.Count - 1] | Should -BeExactly 'unregister'
	}

	It 'names powershell.exe, wevtutil.exe and schtasks.exe by their full System32 path' {
		$null = Set-CDCIVerbose -WatchdogMinutes 5
		$Sys32 = Join-Path -Path $env:SystemRoot -ChildPath 'System32'
		$Script:Act.Execute | Should -BeExactly "$Sys32\WindowsPowerShell\v1.0\powershell.exe"
		$Script:Act.Argument | Should -BeLike "*$Sys32\wevtutil.exe*"
		$Script:Act.Argument | Should -BeLike "*$Sys32\schtasks.exe*"
		$Script:Act.Argument | Should -Not -Match "(^|[\s;&'])wevtutil(\.exe)? "
	}

	It 'records the switch-on in the event log' {
		$null = Set-CDCIVerbose -WatchdogMinutes 5
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4009 -and $Message -like '*enabled*' }
	}
}

# ============================================================
Describe '0.6: loader, integration script' {
	It 'importing the module does not clear the caller''s $Error' {
		$Psd1 = Join-Path $Script:ModulePath 'ConfigureDefender.psd1'
		$Exe  = (Get-Process -Id $PID).Path
		$Cmd  = "`$null = Get-Item 'C:\this\path\does\not\exist' -ErrorAction SilentlyContinue; `$before = `$Error.Count; Import-Module '$Psd1' -Force -ErrorAction Stop; 'RESULT ' + (`$before -ge 1 -and `$Error.Count -ge `$before)"
		$Out  = (& $Exe -NoProfile -Command $Cmd 2>&1 | Out-String)
		$Out | Should -Match 'RESULT True'
	}

	It 'InitialiseModule.psm1 has no $Global:Error.clear() call' {
		(Get-Content -LiteralPath (Join-Path $Script:ModulePath 'InitialiseModule.psm1') -Raw) | Should -Not -Match '(?i)Error\.clear\('
	}

	It 'the integration script says it is a standalone script, not a Pester file with It blocks' {
		$Text = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Tests\ConfigureDefender.IntegrationTests.ps1') -Raw
		$Text | Should -Match 'standalone script, not a Pester file'
		$Text | Should -Not -Match '(?m)^\s*It\s+'
	}
}

# ============================================================
Describe '0.6: an allowed application must be one existing executable file (Add is validated, Remove never is)' {
	BeforeAll {
		$Script:Good   = Join-Path $TestDrive 'good.exe'
		$Script:Doc    = Join-Path $TestDrive 'notes.txt'
		$Script:Dir    = Join-Path $TestDrive 'AFolder'
		Set-Content -LiteralPath $Script:Good -Value 'x'
		Set-Content -LiteralPath $Script:Doc -Value 'x'
		$null = New-Item -ItemType Directory -Path $Script:Dir
		$Script:Absent = Join-Path ($env:SystemDrive + '\') 'cd-no-such-folder-xyz\app.exe'
		$Used = @([System.IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpper() })
		$Letter = ('ZYXWVUTSRQPONMLKJIHGFED'.ToCharArray() | Where-Object { "$_" -notin $Used } | Select-Object -First 1)
		$Script:OnAbsentDrive = "{0}:\Apps\tool.exe" -f $Letter
		$Script:OnShare = '\\no-such-server-xyz\share\tool.exe'
	}
	BeforeEach {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ ControlledFolderAccessAllowedApplications = @() } }
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
	}

	It 'accepts an existing .exe' {
		Set-CDAllowedApplication -Path $Script:Good -Add
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { $ControlledFolderAccessAllowedApplications -eq $Script:Good }
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4005 -and $Message -like '*added*good.exe*' }
	}

	It 'refuses <Name> with a clear error and never calls Defender, even with -Force' -ForEach @(
		@{ Name = 'a drive root (c:\)';          Get = { 'c:\' } }
		@{ Name = 'a bare drive (C:)';           Get = { 'C:' } }
		@{ Name = 'a drive root wildcard';       Get = { 'C:\*' } }
		@{ Name = 'a folder (the Windows folder)'; Get = { $env:SystemRoot } }
		@{ Name = 'a folder with a trailing separator'; Get = { $env:SystemRoot + '\' } }
		@{ Name = 'a folder under the test drive'; Get = { $Script:Dir } }
		@{ Name = 'a local file that does not exist'; Get = { $Script:Absent } }
		@{ Name = 'a wildcard path';             Get = { Join-Path $env:SystemRoot '*.exe' } }
		@{ Name = 'a ? wildcard';                Get = { Join-Path $env:SystemRoot 'notepad?.exe' } }
		@{ Name = 'a blank value';               Get = { '   ' } }
		@{ Name = 'a control character';         Get = { "C:\Apps\a`tb.exe" } }
		@{ Name = 'a forbidden character';       Get = { 'C:\Apps\a|b.exe' } }
		@{ Name = 'a relative name';             Get = { 'notepad.exe' } }
		@{ Name = 'a bare network share';        Get = { '\\no-such-server-xyz\share' } }
	) {
		$Value = & $Get
		{ Set-CDAllowedApplication -Path $Value -Add } | Should -Throw -ExpectedMessage 'Not added:*'
		{ Set-CDAllowedApplication -Path $Value -Add -Force } | Should -Throw -ExpectedMessage 'Not added:*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly
	}

	It 'a refusal is not logged as a fault in the catch audit' {
		{ Set-CDAllowedApplication -Path 'c:\' -Add } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
	}

	It 'an existing file that is not an executable type needs -Force' {
		{ Set-CDAllowedApplication -Path $Script:Doc -Add } | Should -Throw -ExpectedMessage '*Use -Force*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Set-CDAllowedApplication -Path $Script:Doc -Add -Force
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { $ControlledFolderAccessAllowedApplications -eq $Script:Doc }
	}

	It 'a network path needs -Force (the elevated session cannot see the user''s shares)' {
		{ Set-CDAllowedApplication -Path $Script:OnShare -Add } | Should -Throw -ExpectedMessage '*Use -Force*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Set-CDAllowedApplication -Path $Script:OnShare -Add -Force
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { $ControlledFolderAccessAllowedApplications -eq $Script:OnShare }
	}

	It 'a file on a drive that is not present needs -Force (detached USB / VHD, unseen mapped drive)' {
		{ Set-CDAllowedApplication -Path $Script:OnAbsentDrive -Add } | Should -Throw -ExpectedMessage '*Use -Force*'
		Set-CDAllowedApplication -Path $Script:OnAbsentDrive -Add -Force
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { $ControlledFolderAccessAllowedApplications -eq $Script:OnAbsentDrive }
	}

	It 'an unexpandable environment variable needs -Force' {
		{ Set-CDAllowedApplication -Path '%CD_NO_SUCH_VARIABLE_XYZ%\app.exe' -Add } | Should -Throw -ExpectedMessage '*Use -Force*'
	}

	It 'Remove is permissive: <Name> can always be removed' -ForEach @(
		@{ Name = 'a drive root';        Get = { 'c:\' } }
		@{ Name = 'a folder';            Get = { $Script:Dir } }
		@{ Name = 'a wildcard entry';    Get = { 'C:\Windows\*' } }
		@{ Name = 'a file that is gone'; Get = { $Script:Absent } }
		@{ Name = 'a network path';      Get = { $Script:OnShare } }
		@{ Name = 'a non-executable';    Get = { $Script:Doc } }
		@{ Name = 'a blank entry';       Get = { '   ' } }
	) {
		$Value = & $Get
		{ Set-CDAllowedApplication -Path $Value -Remove } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly -ParameterFilter { $ControlledFolderAccessAllowedApplications -eq $Value }
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $EventId -eq 4005 -and $Message -like '*removed*' }
	}

	Context 'the GUI checks first, in the GUI session, and asks with No as the default' {
		BeforeAll {
			$Script:CfaText = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-CFA.ps1') -Raw
			$Script:TevText = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1') -Raw
			$HelperAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
			$Def = $HelperAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Confirm-AllowedAppPath' }, $true)
			$Script:ConfirmText = if ($Def) { $Def.Extent.Text } else { '' }
		}

		It 'the confirm helper refuses with an OK box and asks Yes / No (default No) for unverifiable and non-executable paths' {
			$Script:ConfirmText | Should -Not -BeNullOrEmpty
			$Script:ConfirmText | Should -Match "'YesNo'"
			$Script:ConfirmText | Should -Match "'Button2'"
			$Script:ConfirmText | Should -Match "-eq 'Reject'"
		}

		It 'Add and Edit validate before sending and send -Force only after that check' {
			$Script:CfaText | Should -Not -Match 'Test-CDExclusionPath \$A\b'
			([regex]::Matches($Script:CfaText, 'Confirm-AllowedAppPath')).Count | Should -Be 2
			$Script:CfaText.IndexOf('Confirm-AllowedAppPath $A') | Should -BeLessThan $Script:CfaText.IndexOf('Path = [string]$A; Add = $true; Force = $true')
			$Script:CfaText.IndexOf('Confirm-AllowedAppPath $NewPath') | Should -BeLessThan $Script:CfaText.IndexOf('Path = [string]$NewPath; Add = $true; Force = $true')
		}

		It 'the Events tab allowed-app add validates first too' {
			$Script:TevText.IndexOf('Confirm-AllowedAppPath $ProcName') | Should -BeGreaterThan -1
			$Script:TevText.IndexOf('Confirm-AllowedAppPath $ProcName') | Should -BeLessThan $Script:TevText.IndexOf('Path = [string]$ProcName; Add = $true; Force = $true')
		}

		It 'Remove handlers still send plain -Remove with no validation' {
			$Script:CfaText | Should -Match "-Function 'Set-CDAllowedApplication' -Parameters @\{ Path = \[string\]\`$A; Remove = \`$true \}"
			$Script:CfaText | Should -Not -Match 'Confirm-AllowedAppPath[^\r\n]*-Remove'
		}
	}
}
# ============================================================
Describe '0.6 / NamedPipe 0.20: RequestPolicy.psd1 and function-call requests' {
	BeforeAll {
		$Script:SourcePolicyPath = Join-Path $Script:ModulePath 'RequestPolicy.psd1'
		# Read a plain-file copy: a OneDrive checkout makes the source a cloud-file link, which NamedPipe refuses by design.
		$Script:PolicyPath = Join-Path $TestDrive 'RequestPolicy.psd1'
		[System.IO.File]::WriteAllBytes($Script:PolicyPath, [System.IO.File]::ReadAllBytes($Script:SourcePolicyPath))
		$Script:Policy     = Import-PowerShellDataFile -LiteralPath $Script:PolicyPath
		$Script:GuiDir     = Join-Path $Script:ModulePath 'Scripts'
		$Script:Exported   = (Get-Module ConfigureDefender).ExportedFunctions
		# every function a GUI request names: the literal -Function values of Invoke-CDRequest calls, plus the exclusion table's getters and setters
		$Script:Calls = [System.Collections.Generic.List[object]]::new()
		$Script:SendRequestSites = [System.Collections.Generic.List[string]]::new()
		foreach ($File in Get-ChildItem -LiteralPath $Script:GuiDir -Filter *.ps1)
		{
			$Ast = [System.Management.Automation.Language.Parser]::ParseFile($File.FullName, [ref]$null, [ref]$null)
			foreach ($Cmd in $Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
			{
				$Name = $Cmd.GetCommandName()
				if ($Name -eq 'Send-Request')
				{
					$Owner = $Cmd.Parent; while ($Owner -and $Owner -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $Owner = $Owner.Parent }
					$Script:SendRequestSites.Add(('{0}:{1}' -f $File.Name, $(if ($Owner) { $Owner.Name } else { '(script level)' })))
				}
				if ($Name -ne 'Invoke-CDRequest') { continue }
				$Elems = $Cmd.CommandElements
				$FnValue = $null; $Keys = $null
				for ($i = 1; $i -lt $Elems.Count; $i++)
				{
					if ($Elems[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and $i + 1 -lt $Elems.Count)
					{
						if ($Elems[$i].ParameterName -eq 'Function') { $FnValue = $Elems[$i + 1] }
						if ($Elems[$i].ParameterName -eq 'Parameters' -and $Elems[$i + 1] -is [System.Management.Automation.Language.HashtableAst])
						{ $Keys = @($Elems[$i + 1].KeyValuePairs | ForEach-Object { $_.Item1.Value }) }
					}
				}
				$Script:Calls.Add([PSCustomObject]@{ File = $File.Name; Literal = ($FnValue -is [System.Management.Automation.Language.StringConstantExpressionAst]); Function = $(if ($FnValue -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $FnValue.Value } else { $null }); Keys = $Keys; Text = $Cmd.Extent.Text })
			}
		}
		$HAst = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:GuiDir 'GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		$Assign = $HAst.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$script:ExclTypes' }, $true)
		. ([scriptblock]::Create($Assign.Extent.Text))
		$Script:Used = @($Script:Calls | Where-Object { $_.Literal } | ForEach-Object { $_.Function }) + @($script:ExclTypes.Values | ForEach-Object { $_.Get; $_.Set }) | Sort-Object -Unique
	}

	It 'the policy file content is plain data NamedPipe accepts, in Enforce mode, with no script-text commands' {
		[System.IO.File]::ReadAllBytes($Script:PolicyPath) | Should -Be ([System.IO.File]::ReadAllBytes($Script:SourcePolicyPath))
		(Get-Item -LiteralPath $Script:PolicyPath).Attributes.HasFlag([System.IO.FileAttributes]::ReparsePoint) | Should -BeFalse
		$R = & (Get-Module NamedPipe) { param($p) Read-PipeRequestPolicyFile -Path $p } $Script:PolicyPath
		$R.Exists | Should -BeTrue
		$R.Valid | Should -BeTrue
		$R.Error | Should -BeNullOrEmpty
		@($R.Ignored).Count | Should -Be 0
		$R.Policy.Mode | Should -BeExactly 'Enforce'
		@($R.Policy.AllowedCommands).Count | Should -Be 0
		$R.Policy.RequireFunctionCalls | Should -BeTrue
		$R.Policy.AllowComputedArguments | Should -BeFalse
		$Script:Policy.Keys | Where-Object { $_ -notin 'SchemaVersion', 'Mode', 'AllowedFunctions', 'AllowedCommands', 'RequireFunctionCalls', 'AllowComputedArguments' } | Should -BeNullOrEmpty
	}

	It 'lists only functions the module really exports, each once' {
		$Names = @($Script:Policy.AllowedFunctions)
		$Names.Count | Should -BeGreaterThan 0
		($Names | Sort-Object -Unique).Count | Should -Be $Names.Count
		foreach ($N in $Names) { ($N + ' exported = ' + $Script:Exported.ContainsKey($N)) | Should -BeExactly ($N + ' exported = True') }
	}

	It 'lists exactly the functions the GUI requests name: nothing missing, nothing spare' {
		$Listed = @($Script:Policy.AllowedFunctions | Sort-Object -Unique)
		(@($Script:Used | Where-Object { $_ -notin $Listed }) -join ',') | Should -BeExactly ''
		(@($Listed | Where-Object { $_ -notin $Script:Used }) -join ',') | Should -BeExactly ''
	}

	It 'lists no function on NamedPipe''s never-allow list' {
		$Never = 'invoke-expression', 'iex', 'add-type', 'invoke-command', 'icm', 'start-job', 'start-threadjob', 'import-module', 'ipmo', 'powershell', 'pwsh', 'cmd'
		@($Script:Policy.AllowedFunctions | Where-Object { $Never -contains $_.ToLowerInvariant() }).Count | Should -Be 0
	}

	It 'no elevated request is script text: Send-Request is called in exactly one place, the helper' {
		@($Script:SendRequestSites) | Should -Be @('GUI-Helpers.ps1:Invoke-CDRequest')
		$Helper = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Helpers.ps1') -Raw
		$Helper | Should -Match "\`$Call\['Type'\] = 'FunctionCall'"
	}

	It 'every request names its function as a literal or takes it from the exclusion table, never from text' {
		@($Script:Calls).Count | Should -BeGreaterThan 10
		foreach ($C in $Script:Calls)
		{
			if (-not $C.Literal) { $C.Text | Should -Match '-Function \$script:ExclTypes\[\$Cat\]\.Get|@Req$' }
		}
	}

	It 'every literal request passes only parameters the function declares' {
		foreach ($C in @($Script:Calls | Where-Object { $_.Literal }))
		{
			$Fn = $Script:Exported[$C.Function]
			$Fn | Should -Not -BeNullOrEmpty
			foreach ($K in @($C.Keys | Where-Object { $_ })) { ('{0} takes {1} = {2}' -f $C.Function, $K, $Fn.Parameters.ContainsKey($K)) | Should -BeExactly ('{0} takes {1} = True' -f $C.Function, $K) }
		}
	}

	It 'the exclusion table''s functions all exist and are listed' {
		foreach ($T in $script:ExclTypes.Values)
		{
			$Script:Policy.AllowedFunctions | Should -Contain $T.Get
			$Script:Policy.AllowedFunctions | Should -Contain $T.Set
		}
	}
}

# ============================================================
Describe '0.6 / NamedPipe 0.20: each listed function refuses bad parameters before it touches Defender' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Register-ScheduledTask {}
		Mock -ModuleName ConfigureDefender Get-WinEvent {}
	}

	It 'text parameters refuse a control character, an empty value and an over-long value' {
		$Cases = @(
			@{ Fn = 'Set-CDAllowedApplication'; Param = 'Path'; Extra = @{ Remove = $true }; Max = 32767 }
			@{ Fn = 'Set-CDASRExclusion'; Param = 'Path'; Extra = @{ Add = $true }; Max = 32767 }
			@{ Fn = 'Set-CDControlledFolder'; Param = 'Folder'; Extra = @{ Add = $true }; Max = 32767 }
			@{ Fn = 'Set-CDExclusionPath'; Param = 'Path'; Extra = @{ Remove = $true }; Max = 32767 }
			@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension'; Extra = @{ Add = $true }; Max = 255 }
			@{ Fn = 'Set-CDExclusionProcess'; Param = 'Process'; Extra = @{ Add = $true }; Max = 32767 }
			@{ Fn = 'Set-CDExclusionIpAddress'; Param = 'IpAddress'; Extra = @{ Add = $true }; Max = 128 }
		)
		foreach ($C in $Cases)
		{
			foreach ($Bad in "a`nb", "a`0b", "a`tb", '', ('x' * ($C.Max + 1)))
			{
				$P = @{ ([string]$C.Param) = $Bad } + $C.Extra
				{ & $C.Fn @P } | Should -Throw -Because ("{0} -{1} must refuse '{2}'" -f $C.Fn, $C.Param, ($Bad -replace '[\x00-\x1F]', '?').Substring(0, [Math]::Min(8, $Bad.Length)))
			}
		}
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 0 -Exactly
	}

	It 'a hostile-looking but plain value is accepted as data and reaches Defender unchanged' {
		$Evil = "C:\x'; Get-Process; '" + [char]0x2019 + '$(calc)\a.tmp'
		Set-CDExclusionPath -Path $Evil -Add
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { $ExclusionPath -eq $Evil }
	}

	It 'Set-CDASRRule refuses a GUID that is not a GUID and an action outside the allowed set' {
		{ Set-CDASRRule -GUID 'x; calc' -Action Blocked } | Should -Throw
		{ Set-CDASRRule -GUID 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' -Action 'Blocked; calc' } | Should -Throw
		{ Set-CDASRRule -RemoveGUID '../../x' } | Should -Throw
	}

	It 'Set-CDThreatAction refuses a level or action outside the allowed sets' {
		{ Set-CDThreatAction -Level 'Severe; calc' -Action Clean } | Should -Throw
		{ Set-CDThreatAction -Level Severe -Action 'Clean; calc' } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
	}

	It 'Set-CDSetting refuses a name outside the list, and a value that is not True / False / a whole number' {
		{ Set-CDSetting -Name 'ExclusionPath' -Value $true } | Should -Throw
		{ Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value 'x; calc' } | Should -Throw
		{ Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value @(1, 2) } | Should -Throw
		{ Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value 1.5 } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
	}

	It 'Set-CDCIVerbose refuses a watchdog outside 0 to 1440 minutes before changing anything' {
		{ Set-CDCIVerbose -WatchdogMinutes -1 } | Should -Throw
		{ Set-CDCIVerbose -WatchdogMinutes 1441 } | Should -Throw
		Should -Invoke -ModuleName ConfigureDefender Register-ScheduledTask -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Get-WinEvent -Times 0 -Exactly
	}

	It 'no listed function evaluates a string or starts a program from a parameter' {
		$Banned = 'Invoke-Expression', 'iex', 'Add-Type', 'Start-Process', 'Invoke-Command', 'Start-Job'
		$Script:PolicyCopy = Join-Path $TestDrive 'RequestPolicyForNames.psd1'
		[System.IO.File]::WriteAllBytes($Script:PolicyCopy, [System.IO.File]::ReadAllBytes((Join-Path $Script:ModulePath 'RequestPolicy.psd1')))
		foreach ($N in (Import-PowerShellDataFile -LiteralPath $Script:PolicyCopy).AllowedFunctions)
		{
			$Ast = (Get-Command $N -Module ConfigureDefender).ScriptBlock.Ast
			$Hits = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in $Banned }, $true))
			("{0}: {1} banned command(s)" -f $N, $Hits.Count) | Should -BeExactly ("{0}: 0 banned command(s)" -f $N)
		}
	}
}

# ============================================================
Describe '0.6 / NamedPipe 0.20: the pipe-options file can only lower MaxMessageSize through NamedPipe''s own check' {
	BeforeEach {
		InModuleScope ConfigureDefender { $script:CDPipeInfo = $null; $script:CDSendRequestParams = $null }
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		# Start-PipeSession is always mocked: nothing here can start an elevated server or reach a UAC prompt
		Mock -ModuleName ConfigureDefender Start-PipeSession { @{ ServerClientParams = @{ PipeInfo = @{} }; SendRequestParams = @{ DataObject = @{} } } }
	}
	AfterEach { InModuleScope ConfigureDefender { $script:CDPipeInfo = $null; $script:CDSendRequestParams = $null } }

	It 'with no options file the session options carry no MaxMessageSize (NamedPipe''s default applies)' {
		Mock -ModuleName ConfigureDefender Test-Path { $false }
		Open-CDPipeSession
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 1 -Exactly -ParameterFilter { -not $Options.ContainsKey('MaxMessageSize') }
	}

	It 'the session is opened with NoExitOnError = $false, so an expected refusal is returned to the caller and not echoed as a console error dump' {
		Mock -ModuleName ConfigureDefender Test-Path { $false }
		Open-CDPipeSession
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 1 -Exactly -ParameterFilter { $Options['NoExitOnError'] -eq $false }
		(InModuleScope ConfigureDefender { $script:CDSendRequestParams['NoExitOnError'] }) | Should -BeFalse
	}

	It 'NamedPipe 0.22: the session options ask for fail-closed (RequirePolicyFile = $true), with or without an options file' {
		Mock -ModuleName ConfigureDefender Test-Path { $false }
		Open-CDPipeSession
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 1 -Exactly -ParameterFilter { $Options['RequestPolicy'] -is [hashtable] -and $Options['RequestPolicy']['RequirePolicyFile'] -eq $true }
	}

	It 'what ConfigureDefender sends is not on the NamedPipe never-allow list: every policy entry is a module function, none a built-in command' {
		$Names = (Import-PowerShellDataFile -LiteralPath (Join-Path $Script:ModulePath 'RequestPolicy.psd1')).AllowedFunctions
		$Never = 'Invoke-Expression', 'iex', 'Add-Type', 'Start-Process', 'saps', 'start', 'New-Object', 'Set-Alias', 'sal', 'New-Alias', 'nal', 'wscript', 'cscript', 'mshta', 'rundll32', 'regsvr32'
		@($Names | Where-Object { $_ -in $Never }).Count | Should -Be 0
		@($Names | Where-Object { $_ -notlike '*-CD*' }).Count | Should -Be 0
	}

	It 'a value NamedPipe accepts is passed on as MaxMessageSize, and the file is named to NamedPipe for its admin-only check' {
		Mock -ModuleName ConfigureDefender Test-Path { $true }
		Mock -ModuleName ConfigureDefender Import-PowerShellDataFile { @{ MaxMessageSize = 1048576 } }
		Mock -ModuleName ConfigureDefender Resolve-PipeMaxMessageSize { 1048576 }
		Open-CDPipeSession
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 1 -Exactly -ParameterFilter { $Options['MaxMessageSize'] -eq 1048576 }
		Should -Invoke -ModuleName ConfigureDefender Resolve-PipeMaxMessageSize -Times 1 -Exactly -ParameterFilter { $Value -eq 1048576 -and $OptionsPath -like '*ConfigureDefender\PipeOptions.psd1' }
	}

	It 'a value NamedPipe rejects (null) leaves the default in place' {
		Mock -ModuleName ConfigureDefender Test-Path { $true }
		Mock -ModuleName ConfigureDefender Import-PowerShellDataFile { @{ MaxMessageSize = 'huge' } }
		Mock -ModuleName ConfigureDefender Resolve-PipeMaxMessageSize { $null }
		Open-CDPipeSession
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 1 -Exactly -ParameterFilter { -not $Options.ContainsKey('MaxMessageSize') }
	}

	It 'an unreadable options file does not stop the session: it warns, audits and keeps the default' {
		Mock -ModuleName ConfigureDefender Test-Path { $true }
		Mock -ModuleName ConfigureDefender Import-PowerShellDataFile { throw 'bad file' }
		Mock -ModuleName ConfigureDefender Write-Warning {}
		{ Open-CDPipeSession } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 1 -Exactly -ParameterFilter { -not $Options.ContainsKey('MaxMessageSize') }
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 1 -Exactly -ParameterFilter { $Source -like '*pipe options file*' }
	}
}

Describe '0.6 / audit F-02: a whitespace-only value is refused on Add, never classed harmless, and Remove still works' {
	BeforeAll { $Script:Mod = Get-Module ConfigureDefender }
	BeforeEach {
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
	}

	It 'Test-CDBroadExclusionPath treats a whitespace-only or empty <Kind> value as broad (Path stays false: the setters refuse it)' -ForEach @(
		@{ Kind = 'Extension'; Expect = $true }, @{ Kind = 'Process'; Expect = $true }, @{ Kind = 'Path'; Expect = $false }
	) {
		foreach ($V in '   ', "`t", '', $null) { & $Script:Mod { param($p, $k) Test-CDBroadExclusionPath -Path $p -Kind $k } $V $Kind | Should -Be $Expect }
	}

	It '<Fn> refuses a whitespace-only value on Add (also with -AllowBroad): no Defender call, no event, no fault audit' -ForEach @(
		@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension' }, @{ Fn = 'Set-CDExclusionProcess'; Param = 'Process' }
		@{ Fn = 'Set-CDExclusionPath'; Param = 'Path' }, @{ Fn = 'Set-CDASRExclusion'; Param = 'Path' }
		@{ Fn = 'Set-CDControlledFolder'; Param = 'Folder' }, @{ Fn = 'Set-CDExclusionIpAddress'; Param = 'IpAddress' }
	) {
		$A = @{ $Param = '   '; Add = $true }
		{ & $Fn @A } | Should -Throw '*empty*'
		if ($Fn -in 'Set-CDExclusionExtension', 'Set-CDExclusionProcess', 'Set-CDExclusionPath', 'Set-CDASRExclusion')
		{
			$A['AllowBroad'] = $true
			{ & $Fn @A } | Should -Throw '*empty*'
		}
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
	}

	It '<Fn> still removes a whitespace-only entry that is already in the list' -ForEach @(
		@{ Fn = 'Set-CDExclusionExtension'; Param = 'Extension' }, @{ Fn = 'Set-CDExclusionProcess'; Param = 'Process' }
		@{ Fn = 'Set-CDExclusionPath'; Param = 'Path' }, @{ Fn = 'Set-CDASRExclusion'; Param = 'Path' }
		@{ Fn = 'Set-CDControlledFolder'; Param = 'Folder' }, @{ Fn = 'Set-CDExclusionIpAddress'; Param = 'IpAddress' }
	) {
		$A = @{ $Param = '   '; Remove = $true }
		{ & $Fn @A } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 1 -Exactly
	}
}

# ============================================================
Describe '0.6 / audit F-01: the elevated session is refused, before any UAC prompt, when RequestPolicy.psd1 is missing' {
	BeforeEach {
		InModuleScope ConfigureDefender { $script:CDPipeInfo = $null; $script:CDSendRequestParams = $null }
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		# Start-PipeSession is always mocked: nothing here can start an elevated server or reach a UAC prompt
		Mock -ModuleName ConfigureDefender Start-PipeSession { @{ ServerClientParams = @{ PipeInfo = @{} }; SendRequestParams = @{ DataObject = @{} } } }
	}
	AfterEach { InModuleScope ConfigureDefender { $script:CDPipeInfo = $null; $script:CDSendRequestParams = $null } }

	It 'Test-CDRequestPolicyPresent: true for a folder holding the file, false without it, for a missing folder and for an empty value' {
		$With = Join-Path $TestDrive 'with'; $Without = Join-Path $TestDrive 'without'
		New-Item -ItemType Directory -Path $With, $Without | Out-Null
		Set-Content -LiteralPath (Join-Path $With 'RequestPolicy.psd1') -Value '@{}'
		$Mod = Get-Module ConfigureDefender
		& $Mod { param($p) Test-CDRequestPolicyPresent -ModuleBase $p } $With | Should -BeTrue
		& $Mod { param($p) Test-CDRequestPolicyPresent -ModuleBase $p } $Without | Should -BeFalse
		& $Mod { param($p) Test-CDRequestPolicyPresent -ModuleBase $p } (Join-Path $TestDrive 'nope') | Should -BeFalse
		& $Mod { Test-CDRequestPolicyPresent -ModuleBase '' } | Should -BeFalse
		& $Mod { param($p) Test-CDRequestPolicyPresent -ModuleBase $p } $Script:ModulePath | Should -BeTrue
	}

	It 'a missing policy file stops Open-CDPipeSession with one plain sentence, before Start-PipeSession, with nothing audited and no session stored' {
		Mock -ModuleName ConfigureDefender Test-CDRequestPolicyPresent { $false }
		{ Open-CDPipeSession } | Should -Throw '*RequestPolicy.psd1 is missing*reinstall the module*'
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
		InModuleScope ConfigureDefender { $script:CDPipeInfo } | Should -BeNullOrEmpty
	}

	It 'the same refusal holds when a version is passed explicitly' {
		Mock -ModuleName ConfigureDefender Test-CDRequestPolicyPresent { $false }
		Mock -ModuleName ConfigureDefender Get-Module { [PSCustomObject]@{ Version = [version]'9.9'; ModuleBase = 'X:\nowhere' } } -ParameterFilter { $ListAvailable }
		{ Open-CDPipeSession -ModuleVersion '9.9' } | Should -Throw '*RequestPolicy.psd1 is missing*'
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 0 -Exactly
	}

	It 'with the policy file present the session starts as before' {
		Mock -ModuleName ConfigureDefender Test-CDRequestPolicyPresent { $true }
		{ Open-CDPipeSession } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Start-PipeSession -Times 1 -Exactly
	}

	It 'the installed module folder really holds the policy file the preflight looks for' {
		Test-Path -LiteralPath (Join-Path $Script:ModulePath 'RequestPolicy.psd1') -PathType Leaf | Should -BeTrue
	}
}

# ============================================================
# ============================================================
# Keep this Describe LAST: it proves the run left the machine's real persisted catch-audit log alone.
# ============================================================
Describe '0.6 / NamedPipe 0.20: Invoke-CDRequest over a REAL non-elevated pipe session (read-only function, no UAC, no Defender change)' {
	BeforeAll {
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		. ([scriptblock]::Create($Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-CDRequest' }, $true).Extent.Text))
		. ([scriptblock]::Create($Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Grant-CDServerForeground' }, $true).Extent.Text))
		function Write-MyCatchAudit { param($Source, $ErrorRecord) $Script:RealAudited = $Source }
		$Script:RealSession = $null
		try
		{
			# Stage a plain copy of the module: the server reads RequestPolicy.psd1 from the module folder and refuses a link (OneDrive checkout).
			$Script:StageRoot = Join-Path $TestDrive 'CDStage'
			$Script:StageModule = Join-Path $Script:StageRoot 'ConfigureDefender\0.6'
			New-Item -ItemType Directory -Path $Script:StageModule -Force | Out-Null
			foreach ($Item in Get-ChildItem -LiteralPath $Script:ModulePath -Force | Where-Object { $_.Name -notin 'Tests', 'Docs', '.git' })
			{
				if ($Item.PSIsContainer) { Copy-Item -LiteralPath $Item.FullName -Destination (Join-Path $Script:StageModule $Item.Name) -Recurse }
				else { [System.IO.File]::WriteAllBytes((Join-Path $Script:StageModule $Item.Name), [System.IO.File]::ReadAllBytes($Item.FullName)) }
			}
			# AdminRequired = $false: the server is an ordinary child process of this user, so no UAC prompt can appear.
			$Opts = @{ AdminRequired = $false; WindowStyle = 'Hidden'; InfoDisplay = 0; NoExitOnError = $true; ClientConnectTimeout = 60000; AllowUntrustedModulePath = $true
				ModuleToLoad = @{ Name = 'ConfigureDefender'; Version = '0.6'; Path = (Join-Path $Script:StageModule 'ConfigureDefender.psd1') } }
			$Script:RealSession = Start-PipeSession -MyParameters @{ Action = 'Invoke' } -Options $Opts
			$Script:RealSrp = $Script:RealSession.SendRequestParams
			$Script:RealSrp['NoExitOnError'] = $true
		}
		catch { $Script:RealStartError = $_.Exception.Message }
	}
	AfterAll {
		if ($Script:RealSession)
		{
			try { Stop-PipeSession -SendRequestParams $Script:RealSrp -PipeInfo $Script:RealSession.ServerClientParams.PipeInfo } catch { $null = $_ }
		}
	}

	It 'the real session started' {
		$Script:RealStartError | Should -BeNullOrEmpty
		$Script:RealSession | Should -Not -BeNullOrEmpty
	}

	It 'three requests in a row (each uses the response object of the one before) round-trip with no error and no audit entry' {
		$Script:RealAudited = $null
		for ($i = 1; $i -le 3; $i++)
		{
			$Script:RealSrp.DataObject = Invoke-CDRequest -SRP $Script:RealSrp -Function 'Get-CDAllowedApplication'
			([string]$Script:RealSrp.DataObject.Error) | Should -BeExactly ''
		}
		$Script:RealAudited | Should -BeNullOrEmpty
	}

	It 'with a GUI form present the request runs on a worker while the form is disabled, then the form is enabled again and the response is the same' {
		Add-Type -AssemblyName System.Windows.Forms
		$Form = [PSCustomObject]@{ Enabled = $true }
		$StatusLabel = [PSCustomObject]@{ Text = 'Ready' }
		$Script:RealSrp.DataObject = Invoke-CDRequest -SRP $Script:RealSrp -Function 'Get-CDAllowedApplication'
		([string]$Script:RealSrp.DataObject.Error) | Should -BeExactly ''
		$Form.Enabled | Should -BeTrue
		# a server-side refusal still comes back as data on the worker path
		$Script:RealSrp.DataObject = Invoke-CDRequest -SRP $Script:RealSrp -Function 'Get-Process'
		([string]$Script:RealSrp.DataObject.Error) | Should -Match 'not exported by the consumer module'
		$Form.Enabled | Should -BeTrue
	}

	It 'a request with parameters round-trips, and the server refuses a function the module does not export and a parameter it does not declare' {
		$Script:RealSrp.DataObject = Invoke-CDRequest -SRP $Script:RealSrp -Function 'Get-CDAllowedApplication' -Parameters @{ CheckMissing = $true }
		([string]$Script:RealSrp.DataObject.Error) | Should -BeExactly ''
		$Script:RealSrp.DataObject = Invoke-CDRequest -SRP $Script:RealSrp -Function 'Get-Process'
		([string]$Script:RealSrp.DataObject.Error) | Should -Match 'not exported by the consumer module'
		$Script:RealSrp.DataObject = Invoke-CDRequest -SRP $Script:RealSrp -Function 'Get-CDAllowedApplication' -Parameters @{ Bogus = 1 }
		([string]$Script:RealSrp.DataObject.Error) | Should -Match "no parameter 'Bogus'"
	}
}

# ============================================================
Describe 'Second external review: read-back after every change' {
	BeforeAll {
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Start-Sleep {}
	}

	It 'Invoke-CDReadBack returns quietly when the check is true' {
		InModuleScope ConfigureDefender { { Invoke-CDReadBack -Description 'x' -Check { $true } -DelayMilliseconds 0 } | Should -Not -Throw }
	}

	It 'Invoke-CDReadBack names Tamper Protection when the change never shows and Tamper Protection is on' {
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $true } }
		InModuleScope ConfigureDefender { { Invoke-CDReadBack -Description 'x' -Check { $false } -Attempts 2 -DelayMilliseconds 0 } | Should -Throw 'Not confirmed: Tamper Protection*' }
	}

	It 'Invoke-CDReadBack names Group Policy when Tamper Protection is off' {
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		InModuleScope ConfigureDefender { { Invoke-CDReadBack -Description 'x' -Check { $false } -Attempts 2 -DelayMilliseconds 0 } | Should -Throw '*Group Policy*' }
	}

	It 'a setter whose change does not show reports failure and writes a NOT CONFIRMED event, not the success event' {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ ExclusionPath = @() } }
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		{ Set-CDExclusionPath -Path 'C:\Tools\App' -Add } | Should -Throw 'Not confirmed:*'
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly -ParameterFilter { $Message -like 'NOT CONFIRMED:*' }
		Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
	}

	It 'a setter whose change shows writes the success event' {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ ExclusionPath = @('C:\Tools\App') } }
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		Set-CDExclusionPath -Path 'C:\Tools\App' -Add
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 1 -Exactly
	}

	It 'Set-CDThreatAction compares the number Defender now holds with the Microsoft value' {
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpComputerStatus { [PSCustomObject]@{ IsTamperProtected = $false } }
		Mock -ModuleName ConfigureDefender Confirm-CDChange { & (Get-Module ConfigureDefender) { param($D, $C) Invoke-CDReadBack -Description $D -Check $C -Attempts 1 -DelayMilliseconds 0 } $Description $Check }
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ SevereThreatDefaultAction = 3 } }
		{ Set-CDThreatAction -Level Severe -Action Remove } | Should -Not -Throw
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ SevereThreatDefaultAction = 2 } }
		{ Set-CDThreatAction -Level Severe -Action Remove } | Should -Throw 'Not confirmed:*'
	}
}

# ============================================================
Describe 'Second external review: threat action and category tables' {
	It 'Get-CDThreatActionValue uses the Microsoft numbers' {
		$M = InModuleScope ConfigureDefender { Get-CDThreatActionValue }
		$M['Default'] | Should -Be 0
		$M['Clean'] | Should -Be 1
		$M['Quarantine'] | Should -Be 2
		$M['Remove'] | Should -Be 3
		$M['Allow'] | Should -Be 6
		$M['UserDefined'] | Should -Be 8
		$M['NoAction'] | Should -Be 9
		$M['Block'] | Should -Be 10
	}

	It 'Get-CDThreatAction reads back whatever Set-CDThreatAction wrote, for every action name' {
		foreach ($Name in 'Default', 'Clean', 'Quarantine', 'Remove', 'Allow', 'UserDefined', 'NoAction', 'Block')
		{
			$Num = (InModuleScope ConfigureDefender { Get-CDThreatActionValue })[$Name]
			Mock -ModuleName ConfigureDefender Get-MpPreference -MockWith ([scriptblock]::Create("[PSCustomObject]@{ SevereThreatDefaultAction = $Num; HighThreatDefaultAction = 0; ModerateThreatDefaultAction = 0; LowThreatDefaultAction = 0; UnknownThreatDefaultAction = 0 }"))
			(Get-CDThreatAction | Where-Object Level -eq 'Severe').Action | Should -BeExactly $Name
		}
	}

	It 'Get-CDThreatDetection maps CategoryID with the Microsoft MPTHREAT_CATEGORY table' {
		Mock -ModuleName ConfigureDefender Get-MpThreat { [PSCustomObject]@{ ThreatID = 1; ThreatName = 'T'; SeverityID = 5; CategoryID = 8; IsActive = $false } }
		Mock -ModuleName ConfigureDefender Get-MpThreatDetection { [PSCustomObject]@{ ThreatID = 1; ThreatStatusID = 4; CleaningActionID = 3; DetectionSourceTypeID = 1; CurrentThreatExecutionStatusID = 0; InitialDetectionTime = (Get-Date); ActionSuccess = $true; DomainUser = 'u'; ProcessName = 'p'; Resources = @('file:_C:\x'); DetectionID = 'a' } }
		(Get-CDThreatDetection)[0].Category | Should -BeExactly 'Trojan'
	}

	It 'Get-CDThreatDetection reports a failed read instead of returning an empty list' {
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Get-MpThreatDetection { throw 'access denied' }
		{ Get-CDThreatDetection } | Should -Throw '*access denied*'
	}
}

# ============================================================
Describe 'Second external review: broad process and IP exclusions fail closed' {
	It 'any wildcard in a process leaf is broad; a plain process name or exact path is not' {
		InModuleScope ConfigureDefender {
			Test-CDBroadExclusionPath -Path 'x*.exe' -Kind Process | Should -BeTrue
			Test-CDBroadExclusionPath -Path 'C:\Tools\a?.exe' -Kind Process | Should -BeTrue
			Test-CDBroadExclusionPath -Path 'C:\Tools\app.exe' -Kind Process | Should -BeFalse
			Test-CDBroadExclusionPath -Path 'app.exe' -Kind Process | Should -BeFalse
		}
	}

	It 'the folder part of a process path goes through the Path rules' {
		InModuleScope ConfigureDefender {
			Test-CDBroadExclusionPath -Path 'C:\*\*.exe' -Kind Process | Should -BeTrue
			Test-CDBroadExclusionPath -Path 'C:\Users\*\x.exe' -Kind Process | Should -BeTrue
			Test-CDBroadExclusionPath -Path 'C:\Windows\x.exe' -Kind Process | Should -BeTrue
		}
	}

	It 'an IP exclusion is broad for any-address and very wide ranges, valid for a single host, and refused when it is not an IP' {
		InModuleScope ConfigureDefender {
			Test-CDBroadExclusionPath -Path '0.0.0.0/0' -Kind IpAddress | Should -BeTrue
			Test-CDBroadExclusionPath -Path '::/0' -Kind IpAddress | Should -BeTrue
			Test-CDBroadExclusionPath -Path '10.0.0.0/4' -Kind IpAddress | Should -BeTrue
			Test-CDBroadExclusionPath -Path '10.1.2.3' -Kind IpAddress | Should -BeFalse
			Test-CDBroadExclusionPath -Path '192.168.1.0/24' -Kind IpAddress | Should -BeFalse
			Test-CDBroadExclusionPath -Path 'not an ip' -Kind IpAddress | Should -BeTrue
		}
	}

	It 'Set-CDExclusionIpAddress refuses a non-IP and refuses 0.0.0.0/0 without -AllowBroad' {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		{ Set-CDExclusionIpAddress -IpAddress 'hello' -Add } | Should -Throw 'Not added:*'
		{ Set-CDExclusionIpAddress -IpAddress '0.0.0.0/0' -Add } | Should -Throw 'Not added:*AllowBroad*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
	}

	It 'the broad test fails closed: its catch returns $true' {
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'FunctionsWindows\Test-CDBroadExclusionPath.ps1'), [ref]$null, [ref]$null)
		$Catch = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.CatchClauseAst] }, $true)
		$Catch.Extent.Text | Should -Match 'return \$true'
	}
}

# ============================================================
Describe 'Second external review: the elevated process confirms risky changes' {
	BeforeAll { Mock -ModuleName ConfigureDefender Write-MyCatchAudit {} }

	It 'Get-CDRiskyChange lists exactly the protection-off changes' {
		InModuleScope ConfigureDefender {
			foreach ($N in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning', 'DisableBlockAtFirstSeen', 'DisableTamperProtection')
			{ Get-CDRiskyChange -Name $N -Value $true | Should -Not -BeNullOrEmpty; Get-CDRiskyChange -Name $N -Value $false | Should -BeNullOrEmpty }
			foreach ($N in 'PUAProtection', 'EnableControlledFolderAccess', 'EnableNetworkProtection')
			{ Get-CDRiskyChange -Name $N -Value 0 | Should -Not -BeNullOrEmpty; Get-CDRiskyChange -Name $N -Value 1 | Should -BeNullOrEmpty }
			Get-CDRiskyChange -Name 'DisableArchiveScanning' -Value $true | Should -Not -BeNullOrEmpty
			Get-CDRiskyChange -Name 'MAPSReporting' -Value 0 | Should -Not -BeNullOrEmpty
			Get-CDRiskyChange -Name 'MAPSReporting' -Value 2 | Should -BeNullOrEmpty
		}
	}

	It 'turning real-time protection off is refused, and nothing is changed or audited, when the elevated dialog says No' {
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		{ Set-CDSetting -Name DisableRealtimeMonitoring -Value $true } | Should -Throw 'Not set:*'
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Write-CDAuditEvent -Times 0 -Exactly
	}

	It 'a harmless setting does not ask' {
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableArchiveScanning = $false } }
		{ Set-CDSetting -Name DisableArchiveScanning -Value $false } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 0 -Exactly
	}

	It 'Controlled Folder Access and Network Protection off are refused when the dialog says No' {
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		{ Set-CDControlledFolderAccess -Disable } | Should -Throw 'Not set:*'
		{ Set-CDNetworkProtection -Disable } | Should -Throw 'Not set:*'
		Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
	}

	It 'a broad exclusion with -AllowBroad is refused when the elevated dialog says No, and added when it says Yes' {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
		{ Set-CDExclusionPath -Path 'C:\' -Add -AllowBroad } | Should -Throw 'Not added:*not confirmed*'
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $true }
		{ Set-CDExclusionPath -Path 'C:\' -Add -AllowBroad } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly
	}

	It 'a narrow exclusion never shows the dialog' {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
		{ Set-CDExclusionPath -Path 'C:\Tools\App' -Add } | Should -Not -Throw
		Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 0 -Exactly
	}

	It 'a mode switch given as $false is refused (it would still run that action)' {
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		{ Set-CDExclusionPath -Path 'C:\Tools\App' -Remove:$false } | Should -Throw 'Not changed:*'
		Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 0 -Exactly
		Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
	}
}

# ============================================================
Describe 'Second external review: documents, task settings, GUI order and module name' {
	BeforeAll { $Script:GuiDir = Join-Path $Script:ModulePath 'Scripts' }

	It 'the elevated confirmation dialog is made visible from a hidden server process, answers No when it cannot be shown, and times out after 60 seconds' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'FunctionsWindows\Confirm-CDElevatedAction.ps1') -Raw
		$T | Should -Match '\$TimeoutSeconds = 60'
		$T | Should -Match 'ShowWindow\(\$Handle, 1\)'
		$T | Should -Match 'IsWindowVisible'
		$T | Should -Match 'SetForegroundWindow'
		$T | Should -Match 'NotVisible''\] = \$true'
	}

	It 'the dialog asks for the foreground, falls back to sharing the input queue, and flashes the taskbar button; the GUI grants the server the foreground when a request starts' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'FunctionsWindows\Confirm-CDElevatedAction.ps1') -Raw
		$T | Should -Match 'BringWindowToTop'
		$T | Should -Match 'AttachThreadInput'
		$T | Should -Match 'FlashWindowEx'
		$H = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Helpers.ps1') -Raw
		$H | Should -Match 'AllowSetForegroundWindow'
		$H | Should -Match 'Grant-CDServerForeground \(\$Call'
	}

	It 'Copy-CDText copies nothing (and so never touches the clipboard) for empty text; the status bar has a visible Copy button' {
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:GuiDir 'GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		. ([scriptblock]::Create($Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Copy-CDText' }, $true).Extent.Text))
		Copy-CDText '' | Should -BeFalse
		Copy-CDText $null | Should -BeFalse
		$G = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'ConfigureDefenderGUI.ps1') -Raw
		$G | Should -Match "CopyStatusLbl\.Text\s*=\s*'Copy'"
		$G | Should -Match 'StatusBar\.ContextMenuStrip\s*='
		# A ToolStripStatusLabel has no ContextMenuStrip property: setting it throws and stops the GUI from starting.
		$G | Should -Not -Match 'StatusLabel\.ContextMenuStrip'
		Add-Type -AssemblyName System.Windows.Forms
		([type]'System.Windows.Forms.ToolStripStatusLabel').GetProperty('ContextMenuStrip') | Should -BeNullOrEmpty
	}

	It 'the status bar can be copied (right-click menu and double-click) and the GUI stays responsive while a request waits' {
		$G = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'ConfigureDefenderGUI.ps1') -Raw
		$G | Should -Match 'Copy status message'
		$G | Should -Match 'Copy full error list'
		$G | Should -Match 'StatusBar\.ContextMenuStrip'
		$H = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Helpers.ps1') -Raw
		$H | Should -Match 'DoEvents'
		$H | Should -Match 'Waiting for the administrator session'
	}

	It 'the README install step uses Program Files, not Documents' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'README.md') -Raw
		$T | Should -Match "'C:\\Program Files\\WindowsPowerShell\\Modules'"
		$T | Should -Not -Match 'Documents\\WindowsPowerShell\\Modules\\ConfigureDefender'
	}

	It 'README and user guide say 19 ASR rules, not 16' {
		foreach ($F in 'README.md', 'Docs\USERGUIDE.md')
		{ (Get-Content -LiteralPath (Join-Path $Script:ModulePath $F) -Raw) | Should -Not -Match '\b16 (ASR|attack)' }
	}

	It 'the Set-CDCIVerbose watchdog task is created with battery-friendly settings' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'FunctionsWindows\Set-CDCIVerbose.ps1') -Raw
		$T | Should -Match 'New-ScheduledTaskSettingsSet\s+-AllowStartIfOnBatteries\s+-DontStopIfGoingOnBatteries\s+-StartWhenAvailable'
		$T | Should -Match 'Register-ScheduledTask[^\r\n]*-Settings'
	}

	It 'the Threat Actions and ASR tabs show the value read back from Defender, not the one requested' {
		$T = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-ThreatEvents.ps1') -Raw
		$T | Should -Not -Match '\$Li\.SubItems\[1\]\.Text = \$Action'
		$T | Should -Match 'Get-CDThreatAction'
		(Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-ASR.ps1') -Raw) | Should -Not -Match '\$Li\.Text\s*=\s*\$Action'
	}

	It 'Add as Exclusion on the Events tab uses the shared validation and broad prompt' {
		$T = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-ThreatEvents.ps1') -Raw
		$T | Should -Match "Confirm-ExclValue 'ASR'"
		$T | Should -Match "Get-ExclRequest 'ASR'"
	}

	It 'blocked Smart App Control rows are coloured by a wildcard match, not the bare name' {
		(Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Tab-ThreatEvents.ps1') -Raw) | Should -Not -Match "EventType -eq 'Smart App Control'\)"
	}

	It 'the path advice no longer suggests %APPDATA%' {
		(Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Helpers.ps1') -Raw) | Should -Not -Match 'environment variable \(%APPDATA%'
	}

	It 'Trace-SmartAppControl does not start the app under test elevated' {
		$T = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'Trace-SmartAppControl.ps1') -Raw
		$T | Should -Match 'trustlevel:0x20000'
		$T | Should -Not -Match 'Start-Process -FilePath \$Path'
	}

	It 'InitialiseModule takes the module name from the manifest beside it, so a renamed folder still loads' {
		$Src = Join-Path $Script:ModulePath 'InitialiseModule.psm1'
		(Get-Content -LiteralPath $Src -Raw) | Should -Match "-Filter '\*\.psd1'"
	}

	It 'the IP kind maps to the IpAddress test kind in the GUI request and prompt' {
		$T = Get-Content -LiteralPath (Join-Path $Script:GuiDir 'GUI-Helpers.ps1') -Raw
		$T | Should -Match "'IP' \{ 'IpAddress' \}|-eq 'IP'\) \{ 'IpAddress' \}"
	}
}

# ============================================================
Describe '0.6.6: Get-CDRiskyChange reads the value the way Defender will' {
	BeforeAll { $Script:Mod = Get-Module ConfigureDefender }

	It 'asks for a Disable* switch given <Label>' -ForEach @(
		@{ Label = '1'; V = 1 }, @{ Label = '5'; V = 5 }, @{ Label = '[long]1'; V = [long]1 }, @{ Label = "'1'"; V = '1' },
		@{ Label = "'True'"; V = 'True' }, @{ Label = "'`$true'"; V = '$true' }, @{ Label = '$true'; V = $true }
	) {
		(& $Script:Mod { param($v) Get-CDRiskyChange -Name 'DisableRealtimeMonitoring' -Value $v } $V) | Should -Not -BeNullOrEmpty
	}

	It 'does not ask for a Disable* switch given <Label>' -ForEach @(
		@{ Label = '0'; V = 0 }, @{ Label = '$false'; V = $false }, @{ Label = "'False'"; V = 'False' }, @{ Label = "'0'"; V = '0' }
	) {
		(& $Script:Mod { param($v) Get-CDRiskyChange -Name 'DisableRealtimeMonitoring' -Value $v } $V) | Should -BeNullOrEmpty
	}

	It 'asks when the value cannot be read at all (fails closed)' {
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		(& $Script:Mod { Get-CDRiskyChange -Name 'DisableRealtimeMonitoring' -Value 'banana' }) | Should -Not -BeNullOrEmpty
	}

	It 'does not ask when the switch is already off (Current given)' {
		(& $Script:Mod { Get-CDRiskyChange -Name 'DisableRealtimeMonitoring' -Value $true -Current $true }) | Should -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'DisableRealtimeMonitoring' -Value $true -Current $false }) | Should -Not -BeNullOrEmpty
	}

	It 'ranks Controlled Folder Access: Disabled < Audit < Enabled' {
		(& $Script:Mod { Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value 2 -Current 1 }) | Should -Not -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value 0 -Current 1 }) | Should -Not -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value 2 -Current 0 }) | Should -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value 1 -Current 0 }) | Should -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'EnableControlledFolderAccess' -Value 2 }) | Should -Not -BeNullOrEmpty
	}

	It 'asks for Network Protection and PUA set to Audit or off, never for raising them' {
		(& $Script:Mod { Get-CDRiskyChange -Name 'EnableNetworkProtection' -Value 2 -Current 1 }) | Should -Not -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'EnableNetworkProtection' -Value 1 -Current 2 }) | Should -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'PUAProtection' -Value 2 -Current 1 }) | Should -Not -BeNullOrEmpty
		(& $Script:Mod { Get-CDRiskyChange -Name 'PUAProtection' -Value 1 -Current 0 }) | Should -BeNullOrEmpty
	}
}

# ============================================================
Describe '0.6.6: Confirm-CDLowering asks once for a whole request' {
	BeforeAll { $Script:Mod = Get-Module ConfigureDefender }

	It 'asks nothing for an empty list' {
		(& $Script:Mod { Confirm-CDLowering -Lines @() }) | Should -BeTrue
		Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 0 -Exactly
	}

	It 'puts every lowering change in ONE box and returns the answer' {
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false } -ParameterFilter { $Message -match 'rule-one' -and $Message -match 'rule-two' -and $Question -match 'No changes anything' }
		(& $Script:Mod { Confirm-CDLowering -Lines @('rule-one: Blocked -> Disabled', 'rule-two: Audit -> removed') }) | Should -BeFalse
		Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
	}

	It 'lists EVERY change, with the count in the first line, however long the list is' {
		Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $true } -ParameterFilter { $Message -match '^This request makes 20 change' -and $Message -match 'item 20' -and $Message -notmatch 'more' }
		(& $Script:Mod { Confirm-CDLowering -Lines (1..20 | ForEach-Object { "item $_" }) }) | Should -BeTrue
		Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
	}
}
# ============================================================
Describe '0.6.6: every change that LOWERS protection asks, once, before the first write' {
	BeforeEach {
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		Mock -ModuleName ConfigureDefender Write-MyCatchAudit {}
		Mock -ModuleName ConfigureDefender Set-MpPreference {}
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Remove-MpPreference {}
	}

	Context 'Set-CDSetting' {
		It 'asks for an integer 1 on a Disable* switch, and not for 0' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableRealtimeMonitoring = $false } }
			Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value 1
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
			Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value 0
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
		}

		It 'does not apply anything when the answer is No' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableRealtimeMonitoring = $false } }
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
			{ Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value $true } | Should -Throw -ExpectedMessage 'Not set:*'
			Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
			Should -Invoke -ModuleName ConfigureDefender Write-MyCatchAudit -Times 0 -Exactly
		}

		It 'does not ask when it is already off' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ DisableRealtimeMonitoring = $true } }
			Set-CDSetting -Name 'DisableRealtimeMonitoring' -Value $true
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 0 -Exactly
		}

		It 'reads the result back with the same retrying check as the other setters' {
			$Path = Join-Path $Script:ModulePath 'FunctionsWindows\Set-CDSetting.ps1'
			(Get-Content -LiteralPath $Path -Raw) | Should -Match 'Confirm-CDChange'
		}
	}

	Context 'Set-CDThreatAction' {
		It 'asks for <Action> and refuses it on No without writing' -ForEach @(@{ Action = 'Allow' }, @{ Action = 'NoAction' }) {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ LowThreatDefaultAction = 2 } }
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
			{ Set-CDThreatAction -Level Low -Action $Action } | Should -Throw -ExpectedMessage 'Not set:*'
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
			Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
		}

		It 'does not ask for <Action>' -ForEach @(@{ Action = 'Quarantine' }, @{ Action = 'Remove' }, @{ Action = 'Block' }) {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ LowThreatDefaultAction = 6 } }
			Set-CDThreatAction -Level Severe -Action $Action
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 0 -Exactly
		}
	}

	Context 'Set-CDASRRule' {
		BeforeEach {
			$Script:G1 = '01443614-cd74-433a-b99e-2ecdc07bfc25'
			$Script:G2 = '26190899-1602-49e8-8b27-eb1d0a1ce869'
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('01443614-cd74-433a-b99e-2ecdc07bfc25', '26190899-1602-49e8-8b27-eb1d0a1ce869'); AttackSurfaceReductionRules_Actions = @(1, 2) } }
		}

		It 'asks when a rule goes from Blocked to Disabled or Audit, and names the rule' {
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $true } -ParameterFilter { $Message -match '01443614-cd74-433a-b99e-2ecdc07bfc25' -and $Message -match 'Blocked -> Audit' }
			Set-CDASRRule -GUID $Script:G1 -Action Audit
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
			Set-CDASRRule -GUID $Script:G1 -Action Disabled
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 2 -Exactly
		}

		It 'does not ask when a rule is raised or kept' {
			Set-CDASRRule -GUID $Script:G2 -Action Blocked
			Set-CDASRRule -GUID $Script:G1 -Action Blocked
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 0 -Exactly
		}

		It 'asks when a configured rule is removed, and not when an unconfigured one is' {
			Set-CDASRRule -RemoveGUID '3b576869-a4ec-4529-8536-b80a7769e899'
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 0 -Exactly
			Set-CDASRRule -RemoveGUID $Script:G1
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
		}

		It 'RemoveAll asks ONCE for all configured rules and changes nothing on No' {
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
			{ Set-CDASRRule -RemoveAll } | Should -Throw -ExpectedMessage 'Not changed:*'
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
			Should -Invoke -ModuleName ConfigureDefender Remove-MpPreference -Times 0 -Exactly
		}

		It 'AddAll to Audit asks once and writes nothing on No (no partial apply)' {
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
			{ Set-CDASRRule -AddAll -Action Audit } | Should -Throw -ExpectedMessage 'Not changed:*'
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
			Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		}
	}

	Context 'one request for a whole selection'	{
		It 'Set-CDASRRule takes several GUIDs and asks ONCE, naming each lowering rule' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('01443614-cd74-433a-b99e-2ecdc07bfc25', '26190899-1602-49e8-8b27-eb1d0a1ce869'); AttackSurfaceReductionRules_Actions = @(1, 1) } }
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $true } -ParameterFilter { $Message -match '01443614' -and $Message -match '26190899' }
			Set-CDASRRule -GUID @('01443614-cd74-433a-b99e-2ecdc07bfc25', '26190899-1602-49e8-8b27-eb1d0a1ce869') -Action Audit
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
			Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 1 -Exactly -ParameterFilter { @($AttackSurfaceReductionRules_Ids).Count -eq 2 -and @($AttackSurfaceReductionRules_Actions).Count -eq 2 }
		}

		It 'Set-CDASRRule changes none of several rules on No' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ AttackSurfaceReductionRules_Ids = @('01443614-cd74-433a-b99e-2ecdc07bfc25'); AttackSurfaceReductionRules_Actions = @(1) } }
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
			{ Set-CDASRRule -GUID @('01443614-cd74-433a-b99e-2ecdc07bfc25', '26190899-1602-49e8-8b27-eb1d0a1ce869') -Action Disabled } | Should -Throw -ExpectedMessage 'Not changed:*'
			Should -Invoke -ModuleName ConfigureDefender Add-MpPreference -Times 0 -Exactly
		}

		It 'Set-CDASRRule still refuses a value that is not a GUID inside the array' {
			{ Set-CDASRRule -GUID @('01443614-cd74-433a-b99e-2ecdc07bfc25', 'nope') -Action Audit } | Should -Throw
		}

		It 'Set-CDThreatAction takes several levels, asks ONCE and writes nothing on No' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ LowThreatDefaultAction = 2; HighThreatDefaultAction = 2 } }
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false } -ParameterFilter { $Message -match 'Low-severity' -and $Message -match 'High-severity' }
			{ Set-CDThreatAction -Level @('Low', 'High') -Action Allow } | Should -Throw -ExpectedMessage 'Not set:*'
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 1 -Exactly
			Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
		}

		It 'Set-CDThreatAction writes all levels in one Set-MpPreference call after Yes' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ LowThreatDefaultAction = 6; HighThreatDefaultAction = 6 } }
			Set-CDThreatAction -Level @('Low', 'High') -Action Quarantine
			Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 1 -Exactly -ParameterFilter { $LowThreatDefaultAction -and $HighThreatDefaultAction }
		}

		It 'the ASR and Threat Actions tabs send the whole selection in ONE request and show the reason' {
			foreach ($N in 'GUI-Tab-ASR.ps1', 'GUI-Tab-ThreatEvents.ps1')
			{
				$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath "Scripts\$N") -Raw
				$T | Should -Match 'Format-CDRequestFailure'
				$T | Should -Match '\[string\[\]\]\$(Guids|Levels)'
			}
		}
	}

	Context 'Controlled Folder Access and Network Protection' {
		It 'ask for Audit and Disable when they lower it, never for Enable' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ EnableControlledFolderAccess = 1; EnableNetworkProtection = 1 } }
			Set-CDControlledFolderAccess -Audit
			Set-CDNetworkProtection -Audit
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 2 -Exactly
			Set-CDControlledFolderAccess -Enable
			Set-CDNetworkProtection -Enable
			Should -Invoke -ModuleName ConfigureDefender Confirm-CDElevatedAction -Times 2 -Exactly
		}

		It 'do not write when the answer is No' {
			Mock -ModuleName ConfigureDefender Get-MpPreference { [PSCustomObject]@{ EnableControlledFolderAccess = 1; EnableNetworkProtection = 1 } }
			Mock -ModuleName ConfigureDefender Confirm-CDElevatedAction { $false }
			{ Set-CDControlledFolderAccess -Disable } | Should -Throw -ExpectedMessage 'Not set:*'
			{ Set-CDNetworkProtection -Audit } | Should -Throw -ExpectedMessage 'Not set:*'
			Should -Invoke -ModuleName ConfigureDefender Set-MpPreference -Times 0 -Exactly
		}
	}
}

# ============================================================
Describe '0.6.6: the confirmation shows the resolved path' {
	BeforeAll { $Script:Mod = Get-Module ConfigureDefender }

	It 'resolves .. and . segments' {
		(& $Script:Mod { Resolve-CDPromptPath -Path 'C:\Users\Public\a\..\b\.\c' }) | Should -BeExactly 'C:\Users\Public\b\c'
		(& $Script:Mod { Resolve-CDPromptPath -Path 'C:\a\..\..\..\b' }) | Should -BeExactly 'C:\b'
	}

	It 'shortens a long path in the middle and keeps the ends' {
		$Long = 'C:\' + (('x' * 50 + '\') * 6) + 'end.exe'
		$Out = & $Script:Mod { param($p) Resolve-CDPromptPath -Path $p -MaxLength 60 } $Long
		$Out.Length | Should -BeLessOrEqual 60
		$Out | Should -Match '^C:\\x+\.\.\.x+\\end\.exe$'
	}

	It '-ShortenOnly leaves the dots as sent' {
		(& $Script:Mod { Resolve-CDPromptPath -Path 'C:\a\..\b' -ShortenOnly }) | Should -BeExactly 'C:\a\..\b'
	}

	It 'a path that is broad once resolved is judged broad' {
		Mock -ModuleName ConfigureDefender Add-MpPreference {}
		Mock -ModuleName ConfigureDefender Write-CDAuditEvent {}
		{ Set-CDExclusionPath -Path 'C:\Users\Public\..\..\..' -Add } | Should -Throw -ExpectedMessage 'Not added:*'
	}
}

# ============================================================
Describe '0.6.6: only one request on the pipe at a time' {
	BeforeAll {
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		foreach ($Name in 'Test-CDRequestBusy', 'Invoke-CDRequest')
		{
			$Fn = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
			. ([scriptblock]::Create($Fn.Extent.Text))
		}
	}
	AfterEach { $script:CDRequestBusy = $false }

	It 'refuses a second request while one is running, before touching the pipe' {
		Mock Send-Request {} -ModuleName ConfigureDefender
		$script:CDRequestBusy = $true
		Test-CDRequestBusy | Should -BeTrue
		{ Invoke-CDRequest -SRP @{ DataObject = [PSCustomObject]@{} } -Function 'Get-CDSetting' } | Should -Throw -ExpectedMessage 'Another request*'
	}

	It 'reports not busy by default' {
		$script:CDRequestBusy = $false
		Test-CDRequestBusy | Should -BeFalse
	}

	It 'disables the form and sets the flag before the settling loop, and clears both in finally' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1') -Raw
		$T.IndexOf('$Form.Enabled = $false') | Should -BeGreaterThan 0
		$T.IndexOf('$Form.Enabled = $false') | Should -BeLessThan $T.IndexOf('$Settle = 0')
		$T.IndexOf('$script:CDRequestBusy = $true') | Should -BeLessThan $T.IndexOf('$Settle = 0')
		$T | Should -Match '(?s)finally\s*\{\s*\$Form\.Enabled = \$WasEnabled\s*\$script:CDRequestBusy = \$false'
	}

	It 'the Smart App Control auto-off timer retries later instead of sending while busy' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\GUI-Tab-ThreatEvents.ps1') -Raw
		$T | Should -Match 'if \(Test-CDRequestBusy\) \{ \$script:LogAllowsTimer\.Stop\(\)'
	}
}

# ============================================================
Describe '0.6.6: a refusal is shown once, and a launch error reaches the user' {
	BeforeAll {
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
		$Fn = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-CDStatusSummary' }, $true)
		. ([scriptblock]::Create($Fn.Extent.Text))
		$Fd = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-CDStatusDetail' }, $true)
		. ([scriptblock]::Create($Fd.Extent.Text))
	}

	It 'does not repeat a refusal that arrives twice' {
		$Msg = 'Not added: the path is too broad.'
		$Dump = "$Msg`r`n     Message           : $Msg`r`n     Command Path      : x`r`n`r`n_______________________`r`n`r`nError No2`r`n     Message           : $Msg`r`n     Command Path      : y"
		$S = Get-CDStatusSummary $Dump
		([regex]::Matches($S, [regex]::Escape($Msg))).Count | Should -Be 1
		$D = Get-CDStatusDetail $Dump
		([regex]::Matches($D, [regex]::Escape($Msg))).Count | Should -Be 2   # the headline plus one numbered line
	}

	It 'shows the exclusion refusal once, in the live dump shape (wrapped copy dropped)' {
		$Inner = "Not added: the broad process exclusion 'C:\Users\Public\x\..\cd-live-check-*.exe' was not confirmed in the elevated session (declined or timed out)."
		$Dump = "Error No1`r`n     Line No.          : 91`r`n     Message           : Not added: the broad process exclusion 'C:\Users\Public\x\..\cd-live-check-*.exe' was not confirmed in the`r`n                         elevated session (declined or timed out).`r`n     Command Path      : C:\Modules\ConfigureDefender\0.6\Set-CDExclusionProcess.ps1`r`n     Exception Type    : System.Management.Automation.RuntimeException`r`n`r`n_______________________`r`n`r`nError No2`r`n     Message           : Exception calling `"Invoke`" with `"0`" argument(s): `"Not added: the broad process exclusion 'C:\Users\Public\x\..\cd-live-check-*.exe'`r`n                         was not confirmed in the elevated session (declined or timed out).`"`r`n     Command Path      : C:\Modules\NamedPipe\0.22\Invoke.ps1"
		$D = Get-CDStatusDetail ("Error:`r`n" + $Dump)
		([regex]::Matches($D, 'declined or timed out')).Count | Should -Be 1
		$D | Should -Not -Match 'Exception calling'
		(Get-CDStatusSummary ("Error:`r`n" + $Dump)) | Should -Not -Match 'Exception calling'
	}

	It 'shows the threat-action refusal once, in the live dump shape' {
		$Dump = "Error No1`r`n     Message           : Not set: the Low-severity threat action was not changed to Allow because the confirmation in the elevated session was declined or timed out.`r`n     Command Path      : x`r`n`r`n_______________________`r`n`r`nError No2`r`n     Message           : Exception calling `"Invoke`" with `"0`" argument(s): `"Not set: the Low-severity threat action was not changed to Allow because the confirmation in the elevated session was declined or timed out.`"`r`n     Command Path      : y"
		$D = Get-CDStatusDetail ("0 set, 1 error(s):`r`n" + $Dump)
		([regex]::Matches($D, 'declined or timed out')).Count | Should -Be 1
	}

	It 'keeps a wrapper whose inner text appears nowhere else (nothing is lost)' {
		$Dump = "Error No1`r`n     Message           : Something else failed.`r`n     Command Path      : x`r`n`r`n_______________________`r`n`r`nError No2`r`n     Message           : Exception calling `"Invoke`" with `"0`" argument(s): `"Unique inner cause.`"`r`n     Command Path      : y"
		$D = Get-CDStatusDetail ("Error:`r`n" + $Dump)
		$D | Should -Match 'Unique inner cause'
		$D | Should -Match 'Something else failed'
	}

	It 'Start-ConfigureDefenderGUI rethrows the real launch error even when the audit helper cannot be called' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'FunctionsWindows\Start-ConfigureDefenderGUI.ps1') -Raw
		$T | Should -Match '\$LaunchError = \$_'
		$T | Should -Match 'if \(Get-Command -Name Write-MyCatchAudit[^\r\n]*\$LaunchError \}'
		$T | Should -Match 'throw \$LaunchError'
	}
}

# ============================================================
Describe '0.6.6: Trace-SmartAppControl quotes the path and arguments correctly' {
	BeforeAll {
		$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\Trace-SmartAppControl.ps1'), [ref]$null, [ref]$null)
		foreach ($Name in 'ConvertTo-CiArgument', 'ConvertTo-CiCommandLine')
		{
			$Fn = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
			. ([scriptblock]::Create($Fn.Extent.Text))
		}
	}

	It 'always quotes the path and leaves plain arguments alone' {
		ConvertTo-CiCommandLine -Path 'C:\Users\Public\cd-live-check.exe' -ArgumentList @('-a', 'b') | Should -BeExactly '"C:\Users\Public\cd-live-check.exe" -a b'
	}

	It 'quotes an argument with white space, an empty argument and an embedded quote' {
		ConvertTo-CiCommandLine -Path 'C:\a b\x.exe' -ArgumentList @('one two', '', 'say "hi"') | Should -BeExactly '"C:\a b\x.exe" "one two" "" "say \"hi\""'
	}

	It 'doubles a trailing backslash so it cannot swallow the closing quote' {
		ConvertTo-CiCommandLine -Path 'C:\x.exe' -ArgumentList @('C:\some dir\') | Should -BeExactly '"C:\x.exe" "C:\some dir\\"'
	}

	It 'does not change how runas is called (still /trustlevel:0x20000, one command-line argument)' {
		$T = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\Trace-SmartAppControl.ps1') -Raw
		$T | Should -Match 'runas\.exe.*/trustlevel:0x20000 \$CmdLine'
	}
}

Describe 'Suite hygiene' {
	It 'leaves the persisted catch-audit log (CatchAudit.jsonl) unchanged' {
		$After = if (Test-Path -LiteralPath $Script:CatchAuditPath) { (Get-FileHash -LiteralPath $Script:CatchAuditPath -Algorithm SHA256).Hash } else { 'ABSENT' }
		$After | Should -BeExactly $Script:CatchAuditHashBefore
	}

	It 'leaves the real catch-audit spill folder unchanged' {
		(& $Script:GetSpillList) | Should -BeExactly $Script:SpillBefore
	}

	It 'wrote no ConfigureDefender entry to the real Application event log' {
		(& $Script:GetAuditEventCount) | Should -Be $Script:AuditEventsBefore
	}
}
