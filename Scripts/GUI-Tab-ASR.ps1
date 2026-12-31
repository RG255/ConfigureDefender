#region Tab 2 - ASR Rules

$TabASR = New-Tab 'ASR Rules'

# Shared action handler - used by both toolbar dropdown and right-click context menu
$ASRActionHandler = {
	$Action   = $this.Tag
	$Selected = @($LvASR.SelectedItems | Where-Object { $_.Tag -ne '$placeholder' })
	if ($Selected.Count -eq 0) { $StatusLabel.Text = 'No rules selected.'; return }
	try
	{
		$SRP      = Get-CDSRP
		$Guids    = @($Selected | ForEach-Object { [string]$_.Tag })
		# The whole selection is ONE request, so a confirmation lists every lowering change and No applies none of them.
		$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDASRRule' -Parameters @{ GUID = [string[]]$Guids; Action = [string]$Action }
		$Failed = $null
		if ($SRP.DataObject.Error) { $Failed = [string]$SRP.DataObject.Error }
		$Now = @{}; foreach ($R in @(Get-CDASRRule)) { $Now[[string]$R.GUID] = [string]$R.Action }; foreach ($Row in $LvASR.Items) { if ($Now.ContainsKey([string]$Row.Tag)) { $Row.Text = $Now[[string]$Row.Tag]; $Row.ForeColor = Get-ASRItemColor $Now[[string]$Row.Tag] } }
		# The rule for Windows Server is ignored by Defender on Windows 10/11: say so instead of counting it as set.
		$ServerRule = 'a8f5898e-1dc8-49a9-9878-85004b8a61e6'
		$Skipped    = [int]($Guids -contains $ServerRule -and $Now[$ServerRule] -ne [string]$Action)
		if (-not $Failed)
		{ $StatusLabel.Text = "$($Guids.Count - $Skipped) rule(s) set to $Action." + $(if ($Skipped) { ' The rule for Windows Server only was skipped.' } else { '' }) }
		else
		{ $StatusLabel.Text = Format-CDRequestFailure -Message $Failed -What "$($Guids.Count) selected ASR rule(s)" }
	}
	catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
}

# ToolStrip toolbar
$ToolStripASR      = New-Object System.Windows.Forms.ToolStrip
$ToolStripASR.Dock = 'Top'

$TsBtnRefresh              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnRefresh.Text         = 'Refresh'
$TsBtnRefresh.DisplayStyle = 'Text'
$TsBtnRefresh.ToolTipText  = 'Refresh ASR rules from Windows Defender'
$ToolStripASR.Items.Add($TsBtnRefresh) | Out-Null

$TsBtnSelectAll              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnSelectAll.Text         = 'Select All'
$TsBtnSelectAll.DisplayStyle = 'Text'
$TsBtnSelectAll.ToolTipText  = 'Select all rules in the list'
$TsBtnSelectAll.Add_Click({ $LvASR.Items | ForEach-Object { $_.Selected = $true } })
$ToolStripASR.Items.Add($TsBtnSelectAll) | Out-Null

$ToolStripASR.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

# Set Action dropdown button
$TsBtnSetAction                   = New-Object System.Windows.Forms.ToolStripDropDownButton
$TsBtnSetAction.Text              = 'Set Action'
$TsBtnSetAction.DisplayStyle      = 'Text'
$TsBtnSetAction.ShowDropDownArrow = $true
foreach ($ActionName in @('Disabled', 'Audit', 'Blocked', 'Warn'))
{
	$Item     = New-Object System.Windows.Forms.ToolStripMenuItem($ActionName)
	$Item.Tag = $ActionName
	$Item.Add_Click($ASRActionHandler)
	$TsBtnSetAction.DropDownItems.Add($Item) | Out-Null
}
$ToolStripASR.Items.Add($TsBtnSetAction) | Out-Null

# ListView
$LvASR               = New-Object System.Windows.Forms.ListView
$LvASR.Dock          = 'Fill'
$LvASR.View          = 'Details'
$LvASR.FullRowSelect = $true
$LvASR.GridLines     = $true
$LvASR.MultiSelect   = $true
$LvASR.Columns.Add('Action',       80) | Out-Null
$LvASR.Columns.Add('GUID',        280) | Out-Null
$LvASR.Columns.Add('Description', 470) | Out-Null

# Right-click context menu (same actions as toolbar dropdown)
$CtxASR = New-Object System.Windows.Forms.ContextMenuStrip
foreach ($ActionName in @('Disabled', 'Audit', 'Blocked', 'Warn'))
{
	$MenuItem     = New-Object System.Windows.Forms.ToolStripMenuItem($ActionName)
	$MenuItem.Tag = $ActionName
	$MenuItem.Add_Click($ASRActionHandler)
	$CtxASR.Items.Add($MenuItem) | Out-Null
}
$LvASR.ContextMenuStrip = $CtxASR

$LvASR.Add_SizeChanged({
		$w = $LvASR.ClientSize.Width - 80 - 280 - 22
		if ($w -gt 100) { $LvASR.Columns[2].Width = $w }
	})

$LvASR.Add_KeyDown({
		if ($_.Control -and $_.KeyCode -eq 'A')
		{ $LvASR.Items | ForEach-Object { $_.Selected = $true } }
	})

$TabASR.Controls.Add($LvASR)
$TabASR.Controls.Add($ToolStripASR)

$TsBtnRefresh.Add_Click({
		Enter-GuiBusy
		$LvASR.Items.Clear()
		try
		{
			$Rules = Get-CDASRRule
			foreach ($Rule in $Rules)
			{
				$Li = New-Object System.Windows.Forms.ListViewItem($Rule.Action)
				$Li.SubItems.Add($Rule.GUID)        | Out-Null
				$Li.SubItems.Add($Rule.Description) | Out-Null
				$Li.Tag       = $Rule.GUID
				$Li.ForeColor = Get-ASRItemColor $Rule.Action
				$LvASR.Items.Add($Li) | Out-Null
			}
			Add-EmptyPlaceholder $LvASR
			$StatusLabel.Text = "ASR Rules loaded ($($Rules.Count) rules)."
		}
		catch { $StatusLabel.Text = 'Error loading ASR Rules: ' + $_.Exception.Message }
		finally
		{
			Exit-GuiBusy
		}
	})
#endregion
