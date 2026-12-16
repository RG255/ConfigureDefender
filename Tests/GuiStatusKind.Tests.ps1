#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
	.SYNOPSIS
	The status bar colours failures red and successes green from the message text (Get-CDStatusKind in Scripts\GUI-Helpers.ps1).
#>
BeforeAll {
	$Script:ModulePath = Split-Path -Parent $PSScriptRoot
	$Ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $Script:ModulePath 'Scripts\GUI-Helpers.ps1'), [ref]$null, [ref]$null)
	$Func = $Ast.Find({ param($N) $N -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $N.Name -eq 'Get-CDStatusKind' }, $true)
	. ([scriptblock]::Create($Func.Extent.Text))
	$Script:GuiText = Get-Content -LiteralPath (Join-Path $Script:ModulePath 'Scripts\ConfigureDefenderGUI.ps1') -Raw
}

Describe 'Get-CDStatusKind' {
	It 'Error: <_>' -ForEach @(
		'Error: something broke', 'Error loading ASR Rules: x', 'Error on High : x', 'NOT applied: Real-time monitoring. Tamper Protection is on.',
		'Operation failed. Details are in C:\x.log', 'Save failed: x', 'Open failed: x', 'Could not turn off SAC allow logging: x',
		'Not added: the path was refused', 'Unknown event type - cannot add.', 'Logging not started: x', 'Log Allows error: x',
		'WARNING: could not turn SAC allow logging off', 'Removed 3, 1 error(s).', '2 set to Block, 1 error(s).',
		'New entry added, but the old one could not be removed: x'
	) { Get-CDStatusKind $_ | Should -Be 'Error' }

	It 'Success: <_>' -ForEach @(
		'Set Real-time monitoring = $true (confirmed by re-reading Defender).', 'Added ASR exclusion: C:\x', 'Added allowed application: x.exe',
		'New entry added', 'Removed 2 missing application(s).', 'Saved 4 event(s) to C:\x', 'Loaded 4 row(s) from C:\x. Type in Find',
		'Settings loaded (12 entries).', 'ASR Rules loaded (16 rules).', 'Controlled Folders loaded (3 entries).', 'Threat Actions loaded.',
		'Events loaded (0 events).', 'History: 5 detection(s)', '3 rule(s) set to Block.', '2 threat level(s) set to Audit.',
		'SAC allow logging ON (auto-off in 5 min). Launch the app now.', 'SAC allow logging turned OFF.', 'Showing 3 row(s).',
		'Allowed Applications: 2 of 9 shown.'
	) { Get-CDStatusKind $_ | Should -Be 'Success' }

	It 'Neutral: <_>' -ForEach @(
		'Ready', 'Opening elevated session...', 'No items selected.', 'No rules selected.', 'Select one event row.', 'Nothing to save (no SAC allows).',
		'Reading captured allows and blocks...', 'Remove missing cancelled; nothing was removed.', 'Detailed view is available for Smart App Control events only.'
	) { Get-CDStatusKind $_ | Should -Be 'Neutral' }

	It 'the Help window describes the History tab and the green/red status bar' {
		$Help = [regex]::Match($Script:GuiText, '(?s)\$HelpRtb\.Text\s*=\s*@"\r?\n(.*?)\r?\n"@').Groups[1].Value
		$Help | Should -Match '(?m)^HISTORY TAB\r?$'
		$Help | Should -Match '(?m)^STATUS BAR'
		$Help | Should -Match 'GREEN text'
		$Help | Should -Match 'RED text'
	}

	It 'in the Events section of the Help every bullet is preceded by a blank line' {
		$Help = [regex]::Match($Script:GuiText, '(?s)\$HelpRtb\.Text\s*=\s*@"\r?\n(.*?)\r?\n"@').Groups[1].Value
		$Events = [regex]::Match($Help, '(?s)EVENTS TAB\r?\n-+\r?\n(.*?)\r?\nHISTORY TAB').Groups[1].Value
		$Lines = @($Events -split '\r?\n')
		$Bad = @(for ($i = 1; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match '^\s+- ' -and $Lines[$i - 1].Trim() -ne '') { $Lines[$i] } })
		@($Lines | Where-Object { $_ -match '^\s+- ' }).Count | Should -BeGreaterThan 3
		$Bad.Count | Should -Be 0
	}

	It 'the status label handler applies the colours' {
		$Script:GuiText | Should -Match 'switch \(Get-CDStatusKind \$Raw\)'
		$Script:GuiText | Should -Match "'Error'\s+\{ \`$StatusLabel\.ForeColor = \[System\.Drawing\.Color\]::FromArgb\(192, 0, 0\)"
		$Script:GuiText | Should -Match "'Success' \{ \`$StatusLabel\.ForeColor = \[System\.Drawing\.Color\]::FromArgb\(0, 128, 0\)"
	}
}
