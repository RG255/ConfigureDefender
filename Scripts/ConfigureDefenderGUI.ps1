#requires -Version 5.0
<#
	.SYNOPSIS
	Windows Forms GUI for the ConfigureDefender module.

	.DESCRIPTION
	Provides a tabbed graphical interface to view and manage Microsoft Defender
	configuration.  Read operations run directly in this (non-elevated) process.
	Write operations are dispatched via a persistent elevated NamedPipe server
	opened on first use and kept alive until this window closes.

	Tabs
	----
	  1. ASR Rules         - view and toggle rules; toolbar toggle reveals ASR Exclusions panel
	  2. Exclusions        - toolbar selects: ASR / Paths / Extensions / Processes / IPs
	  3. Controlled Folders- list / add / remove protected folders; toolbar toggle reveals Allowed Apps
	  4. Settings          - view and edit Defender settings incl. Network Protection & CFA State
	  5. Threat Actions    - set default action per threat severity level
	  6. Events            - view recent ASR and CFA events from the event log
	  7. History           - view threat detection history with filter and date range controls

	Source files (dot-sourced from this entry point)
	-------------------------------------------------
	  GUI-Helpers.ps1          - Shared dialog functions (Show-ExclPathDialog, etc.) and
	                             input validators (Test-CDExclusionPath, Test-CDIPAddress, etc.)
	  GUI-Tab-ASR.ps1          - Tab 1: ASR Rules + ASR Exclusions split panel
	  GUI-Tab-Exclusions.ps1   - Tab 2: unified Exclusions tab (ASR/Path/Ext/Proc/IP)
	  GUI-Tab-CFA.ps1          - Tab 3: Controlled Folders + Allowed Apps split panel
	  GUI-Tab-Settings.ps1     - Tab 4: Settings
	  GUI-Tab-ThreatEvents.ps1 - Tabs 5-6: Threat Actions + Events
	  GUI-Tab-History.ps1      - Tab 7: Threat Detection History

	.NOTES
	Elevation pattern
	-----------------
	  # On first admin operation:
	  Open-CDPipeSession

	  # Call a module function on the elevated server (function-call request: the name and the parameters are data, no script text):
	  $SRP = Get-CDSRP
	  $SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDASRRule' -Parameters @{ GUID = $GUID; Action = 'Blocked' }
	  $Result = $SRP.DataObject.Result
	  $Err    = $SRP.DataObject.Error

	  # On GUI close:
	  Close-CDPipeSession
#>

#region Module Load
Remove-Module ConfigureDefender -Force -ErrorAction SilentlyContinue
# Import the module that lives NEXT TO this script (this file is in <module>\Scripts), so it always matches the version it ships with;
# a hardcoded -RequiredVersion had to be bumped by hand on every branch and silently loaded an older copy if it was missed.
# -Global: when Start-ConfigureDefenderGUI runs this script, the module it belongs to has just been removed; a local import would
# vanish with this script's scope and leave the console with no working ConfigureDefender after the window closes.
Import-Module (Join-Path (Split-Path -Parent $PSScriptRoot) 'ConfigureDefender.psd1') -Force -Global -ErrorAction Stop
#endregion

#region Assemblies
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
#endregion

#region Helpers
function Get-CDSRP
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	# Returns the SendRequestParams hashtable, opening (or re-opening) the pipe session
	# if needed. Checks health on EVERY call via Test-CDPipeSession, not only on the
	# first - a session that was open at the start of the GUI session can die later
	# (server process killed, machine slept, etc.), and until 2026-08-13 that state
	# was invisible here: this function only ever inspected `-not $SRP`, which is
	# false forever once a session has been opened once, so every call after the
	# first skipped the health check that Open-CDPipeSession itself performs.
	# Uses Get-CDSendRequestParam (a ConfigureDefender module function) rather than
	# $Mod.Invoke() because Invoke() does not reliably resolve $script: variables
	# from a scriptblock defined outside the module.
	$SRP = Get-CDSendRequestParam
	if (-not $SRP -or -not (Test-CDPipeSession))
	{
		# Show a non-modal wait dialog - pipe open is slow (UAC + process start)
		$WaitDlg                 = New-Object System.Windows.Forms.Form
		$WaitDlg.Text            = 'Configure Defender'
		$WaitDlg.Size            = New-Object System.Drawing.Size(340, 90)
		$WaitDlg.StartPosition   = 'Manual'
		$WaitDlg.Location        = New-Object System.Drawing.Point(
			[int]($Form.Left + ($Form.Width  - 340) / 2),
			[int]($Form.Top  + ($Form.Height -  90) / 2)
		)
		$WaitDlg.FormBorderStyle = 'FixedDialog'
		$WaitDlg.MaximizeBox     = $false
		$WaitDlg.MinimizeBox     = $false
		$WaitDlg.ControlBox      = $false

		$WaitLbl           = New-Object System.Windows.Forms.Label
		$WaitLbl.Text      = 'Initialising...'
		$WaitLbl.Location  = New-Object System.Drawing.Point(10, 22)
		$WaitLbl.Size      = New-Object System.Drawing.Size(310, 22)
		$WaitLbl.TextAlign = 'MiddleCenter'
		$WaitDlg.Controls.Add($WaitLbl)

		try
		{
			$WaitDlg.Show($Form)
			[System.Windows.Forms.Application]::DoEvents()
			$StatusLabel.Text = 'Opening elevated session...'
			Open-CDPipeSession
			$SRP = Get-CDSendRequestParam
		}
		catch
		{
			throw
		}
		finally
		{
			$WaitDlg.Close()
			$WaitDlg.Dispose()
		}
	}
	$SRP
}

# Traced with -Option 5, 6 or 7 only: per-row, runs once per ASR rule row.
function Get-ASRItemColor ([string]$Action)
{
	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	switch ($Action)
	{
		'Blocked'  { [System.Drawing.Color]::DarkRed }
		'Audit'    { [System.Drawing.Color]::DarkGoldenrod }
		'Warn'     { [System.Drawing.Color]::DarkOrange }
		'Disabled' { [System.Drawing.Color]::Gray }
		default    { [System.Drawing.Color]::LightGray }
	}
}

function Show-CDHelp
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	if ($script:HelpForm -and -not $script:HelpForm.IsDisposed)
	{
		$script:HelpForm.BringToFront()
		return
	}

	$script:HelpForm                 = New-Object System.Windows.Forms.Form
	$script:HelpForm.Text            = 'Configure Defender - Help'
	$script:HelpForm.Size            = New-Object System.Drawing.Size(520, 620)
	$script:HelpForm.MinimumSize     = New-Object System.Drawing.Size(400, 400)
	$script:HelpForm.FormBorderStyle = 'Sizable'
	$script:HelpForm.StartPosition   = 'Manual'

	# Position to the right of the main form; fall back to the left if off-screen
	$Screen   = [System.Windows.Forms.Screen]::FromControl($Form).WorkingArea
	$HelpLeft = $Form.Right + 10
	if ($HelpLeft + 520 -gt $Screen.Right) { $HelpLeft = [Math]::Max($Screen.Left, $Form.Left - 530) }
	$HelpTop  = [Math]::Max($Screen.Top, [Math]::Min($Form.Top, $Screen.Bottom - 620))
	$script:HelpForm.Location = New-Object System.Drawing.Point($HelpLeft, $HelpTop)

	$HelpRtb              = New-Object System.Windows.Forms.RichTextBox
	$HelpRtb.Dock         = 'Fill'
	$HelpRtb.ReadOnly     = $true
	$HelpRtb.BackColor    = [System.Drawing.SystemColors]::Window
	$HelpRtb.BorderStyle  = 'None'
	$HelpRtb.Font         = New-Object System.Drawing.Font('Segoe UI', 9)
	$HelpRtb.ScrollBars   = 'Vertical'
	$HelpRtb.Text         = @"
CONFIGURE DEFENDER - QUICK GUIDE
=================================

GENERAL
-------
The GUI connects to an elevated Defender management service via a named
pipe.  The first operation that requires administrative access will prompt
for UAC elevation; subsequent operations in the same session reuse the
elevated connection without further prompting.  Read (Refresh) operations
do not require elevation.

ASR RULES TAB
-------------
Lists all Attack Surface Reduction rules and their current action
(Blocked / Audit / Warn / Disabled).

  - Right-click one or more selected rules to change their action via
    the Set Action drop-down on the toolbar.
  - To manage ASR exclusions use the Exclusions tab (ASR category).
    ASR exclusions apply globally to all ASR rules.

EXCLUSIONS TAB
--------------
Manages Defender-wide exclusions grouped by category.

  - Click a category button (ASR / Paths / Extensions / Processes / IPs)
    to view and manage that exclusion type.  Each click fetches fresh
    data from Windows Defender.
  - Double-click an exclusion to edit it.
  - Use Remove Selected to delete one or more highlighted exclusions.

CONTROLLED FOLDERS (CFA) TAB
-----------------------------
Lists folders protected by Controlled Folder Access.

  - Use Add / Remove Selected to manage protected folders.
  - Click Allowed Apps [+] to show the Allowed Applications panel below.
  - The divider between the folders list and the apps panel can be
    dragged up or down to adjust the split.
  - In the Apps panel, double-click an app path to edit it.
  - Rm Missing removes entries whose application file no longer exists.

SETTINGS TAB
------------
Shows all configurable Windows Defender settings.

  - Double-click a setting row to change its value.
  - Changes take effect immediately via the elevated service.

THREAT ACTIONS TAB
------------------
Sets the default remediation action per threat severity level
(Low / Moderate / High / Severe).

  - Select one or more rows, then use Set Action to apply an action.

EVENTS TAB
----------
Displays recent ASR, CFA and Smart App Control (SAC) events. ASR/CFA come
from the Windows Defender log; SAC comes from the Code Integrity log.

  - Use the Filter combo to show All, ASR, CFA or SAC events.

  - Use the Since combo to limit results by date; choose Custom Date to
    pick a specific day. Note: SAC blocks only occur when a blocked app
    is launched, so the default "Since Boot" is often empty - widen it to
    Last 7 Days to see recent SAC blocks.

  - Select one ASR/CFA row, then click Add as Exclusion to add that file
    path as an exclusion. (SAC blocks cannot be fixed with an exclusion;
    they need the Smart App Control on/off toggle or a WDAC allow rule.)

  - Select a SAC row and click Details (or double-click it) to see the
    full block record - reason, SHA256, requested/validated signing level,
    signer, reputation and SAC policy. The dialog text is selectable and
    has Copy All / Copy SHA256 buttons.

  - "Why did an app PASS?" SAC only logs blocks by default; allow
    decisions live in the disabled CodeIntegrity/Verbose channel. To
    capture them, run Scripts\Trace-SmartAppControl.ps1 from an elevated
    PowerShell (it enables Verbose, captures, and disables it again).
    Then choose the SAC-Allow filter here and Refresh to see the allow
    decisions (green) with the validated signing level / reputation that
    earned trust - compare these against the red block rows.

HISTORY TAB
-----------
Lists the threats Windows Defender has detected on this PC, one row per
detection: when it was detected, the threat name, severity, status, the
action taken, the source, the user and the process.

  - Click Refresh to load the list. After the first load, changing the
    Filter or Since combo reloads it automatically.

  - Use the Filter combo to show All detections, only those still Active,
    those Remediated, or those where the action Failed.

  - Use the Since combo to limit results by date (All Time / Last 7 Days /
    Last 30 Days / Last Year / Custom Date). Custom Date asks you to pick
    a day.

  - Click Resources [+] to show the files and web addresses involved in
    the selected detection in a panel below the list ([-] hides it).

  - Row colours: orange = still active, red = the action failed,
    green = cleaned, quarantined or removed, grey = allowed or no action,
    black = anything else.

STATUS BAR (bottom of the window)
---------------------------------
The left side shows the result of the last action.

  - GREEN text = it worked (a change was applied and confirmed, or a list
    was loaded).

  - RED text = it failed or was not applied. Read the message: it says why.

  - Normal black text = progress or a hint (Ready, No items selected...).

  - Long error text is cut short; hover over the status bar to see the
    full detail.

  - A Settings change can be refused even though Defender accepted the
    command. When Tamper Protection is on, Defender silently ignores
    changes to protection settings such as Real-time monitoring. The tool
    re-reads the setting and shows a red "NOT applied" message naming
    Tamper Protection. Turn it off in Windows Security > Virus & threat
    protection > Virus & threat protection settings, then try again.

  - Help (bottom right) opens this window.
"@
	$script:HelpForm.Controls.Add($HelpRtb)
	$script:HelpForm.Add_FormClosed({ param($Closed) $Closed.Dispose() })
	$script:HelpForm.Show($Form)
}
#endregion

#region Main Form
$Form                 = New-Object System.Windows.Forms.Form
$Form.Text            = 'Configure Defender  v{0}' -f (Get-Module ConfigureDefender).Version
$Form.Size            = New-Object System.Drawing.Size(1080, 650)
$Form.StartPosition   = 'CenterScreen'
$Form.FormBorderStyle = 'Sizable'
$Form.MaximizeBox     = $true

# Close handler - always shut down the pipe session cleanly. This is FormClosed, NOT FormClosing: WinForms runs
# FormClosing handlers in registration order, and the Events tab registers its own "turn SAC logging off" FormClosing
# handler later. Closing the pipe in a FormClosing handler registered here (first) meant that later handler found no
# session and silently skipped the disable. FormClosed fires after every FormClosing handler has finished.
$Form.Add_FormClosed({
		# Stop and dispose the SAC auto-off timer. A Windows Forms timer outlives its window: left running, it fired
		# later inside the NEXT GUI session started from the same console and threw "You cannot call a method on a
		# null-valued expression" into the unhandled-exception dialog.
		if ($script:LogAllowsTimer)
		{
			try { $script:LogAllowsTimer.Stop(); $script:LogAllowsTimer.Dispose() }
			catch { Write-MyCatchAudit -Source 'ConfigureDefenderGUI: stopping the SAC auto-off timer on close' -ErrorRecord $_ }
			$script:LogAllowsTimer = $null
		}
		Close-CDPipeSession
		# Auto-disable catch auditing (2026-08-20) - only when THIS launch turned it on via
		# Start-ConfigureDefenderGUI -EnableCatchAudit, marked by this flag, so a separate manual
		# Enable-MyCatchAudit call made before launching (a deliberate longer diagnostic session
		# spanning multiple GUI launches) is left untouched.
		If ($env:CDCatchAuditAutoDisable -eq '1')
		{
			$null = Disable-MyCatchAudit
			$env:CDCatchAuditAutoDisable = $null
		}
	})
#endregion

#region Status Bar
$StatusBar    = New-Object System.Windows.Forms.StatusStrip
$StatusLabel  = New-Object System.Windows.Forms.ToolStripStatusLabel
$StatusLabel.Text      = 'Ready'
$StatusLabel.Spring    = $true
$StatusBar.Items.Add($StatusLabel) | Out-Null

# Keep the status bar to ONE line. Many handlers assign the raw server error text to $StatusLabel.Text; that text can
# be thousands of characters over 100+ lines, and the auto-sizing StatusStrip grew taller than the window and covered
# the whole GUI. Whatever is assigned is cut down to a short summary (Get-CDStatusSummary) and the full text is kept
# as the hover tooltip.
$StatusBar.ShowItemToolTips = $true
$script:StatusFontNormal    = $StatusLabel.Font
$script:StatusFontBold      = New-Object System.Drawing.Font($StatusLabel.Font, [System.Drawing.FontStyle]::Bold)
$script:StatusSummarising   = $false
$StatusLabel.Add_TextChanged({
		# Guarded: this runs for EVERY assignment to the status bar, so a failure here must never throw into the code that
		# set the text. On failure fall back to a plain one-line truncation and record the problem.
		try
		{
			if ($script:StatusSummarising) { return }
			$Raw   = [string]$StatusLabel.Text; $script:StatusFullText = $Raw
			# Red for failures, green for successes, default for everything else (classified from the text, see Get-CDStatusKind).
			switch (Get-CDStatusKind $Raw)
			{
				'Error'   { $StatusLabel.ForeColor = [System.Drawing.Color]::FromArgb(192, 0, 0); $StatusLabel.Font = $script:StatusFontBold }
				'Success' { $StatusLabel.ForeColor = [System.Drawing.Color]::FromArgb(0, 128, 0); $StatusLabel.Font = $script:StatusFontBold }
				default   { $StatusLabel.ForeColor = [System.Drawing.SystemColors]::ControlText; $StatusLabel.Font = $script:StatusFontNormal }
			}
			# Shorten to 140 so the hint fits inside the window; single lines up to 220 characters are left as they are
			$Short = Get-CDStatusSummary $Raw -MaxLength 220 -ShortenTo 140
			if ($Short -ne $Raw)
			{
				$script:StatusSummarising = $true
				try
				{
					$StatusLabel.ToolTipText = Get-CDStatusDetail $Raw
					$StatusLabel.Text        = $Short + '  [hover here for the full error list]'
				}
				finally { $script:StatusSummarising = $false }
			}
			else { $StatusLabel.ToolTipText = '' }
		}
		catch
		{
			$script:StatusSummarising = $false
			Write-MyCatchAudit -Source 'ConfigureDefenderGUI: status bar text summariser' -ErrorRecord $_
			$Plain = ([string]$StatusLabel.Text -replace '\s+', ' ')
			if ($Plain.Length -gt 140)
			{
				$script:StatusSummarising = $true
				try { $StatusLabel.Text = $Plain.Substring(0, 137) + '...' }
				finally { $script:StatusSummarising = $false }
			}
		}
	})

# Copying the status text: a visible "Copy" button at the right of the bar, a right-click menu on the bar ("Copy status message" /
# "Copy full error list" = the hover tooltip text) and a double-click on the message.
# The menu goes on the StatusStrip only: a ToolStripStatusLabel is a ToolStripItem and has no ContextMenuStrip property.
$script:StatusFullText = ''
$CtxStatus      = New-Object System.Windows.Forms.ContextMenuStrip
$CtxStatusMsg   = $CtxStatus.Items.Add('Copy status message')
$CtxStatusFull  = $CtxStatus.Items.Add('Copy full error list')
$CtxStatusMsg.Add_Click({ [void](Copy-CDText $script:StatusFullText) })
$CtxStatusFull.Add_Click({ [void](Copy-CDText $(if ($StatusLabel.ToolTipText) { [string]$StatusLabel.ToolTipText } else { $script:StatusFullText })) })
$StatusBar.ContextMenuStrip   = $CtxStatus
$StatusLabel.Add_DoubleClick({ [void](Copy-CDText $script:StatusFullText) })

$CopyStatusLbl             = New-Object System.Windows.Forms.ToolStripStatusLabel
$CopyStatusLbl.Text        = 'Copy'
$CopyStatusLbl.Alignment   = 'Right'
$CopyStatusLbl.ForeColor   = [System.Drawing.Color]::Blue
$CopyStatusLbl.ToolTipText = 'Copy the status message to the clipboard (right-click the bar for the full error list)'
$CopyStatusLbl.Add_Click({
		$Full = if ($StatusLabel.ToolTipText) { [string]$StatusLabel.ToolTipText } else { $script:StatusFullText }
		if (Copy-CDText $Full) { $CopyStatusLbl.Text = 'Copied' } else { $CopyStatusLbl.Text = 'Copy failed' }
		$script:CopyResetTimer = New-Object System.Windows.Forms.Timer
		$script:CopyResetTimer.Interval = 1500
		$script:CopyResetTimer.Add_Tick({ $CopyStatusLbl.Text = 'Copy'; $script:CopyResetTimer.Stop(); $script:CopyResetTimer.Dispose() })
		$script:CopyResetTimer.Start()
	})
$StatusBar.Items.Add($CopyStatusLbl) | Out-Null

$HelpStatusLbl            = New-Object System.Windows.Forms.ToolStripStatusLabel
$HelpStatusLbl.Text       = 'Help'
$HelpStatusLbl.Alignment  = 'Right'
$HelpStatusLbl.ForeColor  = [System.Drawing.Color]::Blue
$HelpStatusLbl.ToolTipText = 'Open Help window'
$HelpStatusLbl.Add_Click({ Show-CDHelp })
$StatusBar.Items.Add($HelpStatusLbl) | Out-Null

$Form.Controls.Add($StatusBar)
#endregion

#region Tab Control
$TabControl      = New-Object System.Windows.Forms.TabControl
$TabControl.Dock = 'Fill'
$TabControl.Font = New-Object System.Drawing.Font('Segoe UI', 9)
$Form.Controls.Add($TabControl)

function New-Tab
{
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'GUI helper that only builds an in-memory WinForms TabPage; changes no system state')]
	Param ([string]$Title)
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Tab      = New-Object System.Windows.Forms.TabPage
	$Tab.Text = $Title
	$TabControl.TabPages.Add($Tab)
	$Tab
}

# Traced with -Option 5, 6 or 7 only: runs on every list refresh, filter keystrokes included (high-frequency UI event).
function Add-EmptyPlaceholder ([System.Windows.Forms.ListView]$Lv, [string]$Text = '(nothing configured)')
{
	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	if ($Lv.Items.Count -eq 0)
	{
		$Pi           = New-Object System.Windows.Forms.ListViewItem($Text)
		$Pi.ForeColor = [System.Drawing.Color]::Gray
		$Pi.Tag       = '$placeholder'
		$Lv.Items.Add($Pi) | Out-Null
	}
}
#endregion


# Shared helpers (dialogs + validators) - must be first
. "$PSScriptRoot\GUI-Helpers.ps1"

# Tab sections - Settings is first (leftmost, default tab)
. "$PSScriptRoot\GUI-Tab-Settings.ps1"
. "$PSScriptRoot\GUI-Tab-ASR.ps1"
. "$PSScriptRoot\GUI-Tab-Exclusions.ps1"
. "$PSScriptRoot\GUI-Tab-CFA.ps1"
. "$PSScriptRoot\GUI-Tab-ThreatEvents.ps1"
. "$PSScriptRoot\GUI-Tab-History.ps1"

#region Initial Load
$TabControl.Add_SelectedIndexChanged({
		Enter-GuiBusy
		try
		{
			switch ($TabControl.SelectedIndex)
			{
				0 { $TsBtnSettingsRefresh.PerformClick() }
				1 { $TsBtnRefresh.PerformClick() }
				2 {
					# Exclusions: update view from cache only - do not open the pipe until
					# the user explicitly clicks a category button or Refresh
					if ($script:ExclCategory) { Update-ExclView $script:ExclCategory }
				}
				3 { $TsBtnCFRefresh.PerformClick() }
				4 { $TsBtnThreatRefresh.PerformClick() }
				5 { $TsBtnEvRefresh.PerformClick() }
				6 { $TsBtnHistRefresh.PerformClick() }
			}
		}
		finally
		{
			Exit-GuiBusy
		}
	})
$Form.Add_Shown({ $TsBtnSettingsRefresh.PerformClick() })
#endregion

# Show the form
try { [System.Windows.Forms.Application]::Run($Form) } finally { $Form.Dispose() }
