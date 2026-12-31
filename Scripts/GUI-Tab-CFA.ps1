#region Tab 4 - Controlled Folders
$TabCF = New-Tab 'Controlled Folders'

# SplitContainer: top = protected folders, bottom = allowed apps (collapsed by default)
$SplitCF                  = New-Object System.Windows.Forms.SplitContainer
$SplitCF.Dock             = 'Fill'
$SplitCF.Orientation      = 'Horizontal'
$SplitCF.SplitterDistance = 200
$SplitCF.Panel2Collapsed  = $true

$ToolStripCF      = New-Object System.Windows.Forms.ToolStrip
$ToolStripCF.Dock = 'Top'

$TsBtnCFRefresh              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnCFRefresh.Text         = 'Refresh'
$TsBtnCFRefresh.DisplayStyle = 'Text'
$TsBtnCFRefresh.ToolTipText  = 'Refresh protected folders from Windows Defender'
$ToolStripCF.Items.Add($TsBtnCFRefresh) | Out-Null

$TsBtnCFAdd              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnCFAdd.Text         = 'Add'
$TsBtnCFAdd.DisplayStyle = 'Text'
$TsBtnCFAdd.ToolTipText  = 'Add a protected folder'
$ToolStripCF.Items.Add($TsBtnCFAdd) | Out-Null

$TsBtnCFRemove              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnCFRemove.Text         = 'Remove Selected'
$TsBtnCFRemove.DisplayStyle = 'Text'
$TsBtnCFRemove.ToolTipText  = 'Remove selected folder(s)'
$ToolStripCF.Items.Add($TsBtnCFRemove) | Out-Null

$ToolStripCF.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null

# Allowed Apps toggle button
$TsBtnAppsToggle              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnAppsToggle.Text         = 'Allowed Apps [+]'
$TsBtnAppsToggle.DisplayStyle = 'Text'
$TsBtnAppsToggle.ToolTipText  = 'Show/hide the Allowed Apps panel'
$TsBtnAppsToggle.Add_Click({
		$SplitCF.Panel2Collapsed = -not $SplitCF.Panel2Collapsed
		$TsBtnAppsToggle.Text = if ($SplitCF.Panel2Collapsed) { 'Allowed Apps [+]' } else { 'Allowed Apps [-]' }
		if (-not $SplitCF.Panel2Collapsed -and -not $script:AllowedAppsCache)
		{ $TsBtnAppsRefresh.PerformClick() }
	})
$ToolStripCF.Items.Add($TsBtnAppsToggle) | Out-Null

$LvCF               = New-Object System.Windows.Forms.ListView
$LvCF.Dock          = 'Fill'
$LvCF.View          = 'Details'
$LvCF.FullRowSelect = $true
$LvCF.GridLines     = $true
$LvCF.MultiSelect   = $true
$LvCF.Columns.Add('Folder', 800) | Out-Null
$LvCF.Add_SizeChanged({
		$w = $LvCF.ClientSize.Width - 22
		if ($w -gt 100) { $LvCF.Columns[0].Width = $w }
	})

$SplitCF.Panel1.Controls.Add($LvCF)
$SplitCF.Panel1.Controls.Add($ToolStripCF)

$TsBtnCFRefresh.Add_Click({
		Enter-GuiBusy
		$LvCF.Items.Clear()
		try
		{
			$Folders = Get-CDControlledFolder
			foreach ($F in $Folders)
			{ $LvCF.Items.Add((New-Object System.Windows.Forms.ListViewItem($F))) | Out-Null }
			Add-EmptyPlaceholder $LvCF
			$StatusLabel.Text = "Controlled Folders loaded ($(@($Folders).Count) entries)."
		}
		catch { $StatusLabel.Text = 'Error loading Controlled Folders: ' + $_.Exception.Message }
		finally { Exit-GuiBusy }
		if (-not $SplitCF.Panel2Collapsed) { $TsBtnAppsRefresh.PerformClick() }
	})

$TsBtnCFAdd.Add_Click({
		$FBD = New-Object System.Windows.Forms.FolderBrowserDialog
		$FBD.Description         = 'Select a folder to protect with Controlled Folder Access'
		$FBD.ShowNewFolderButton = $false
		$FbdOk = $false; $FbdPath = $null
		try { $FbdOk = ($FBD.ShowDialog($Form) -eq 'OK'); $FbdPath = $FBD.SelectedPath } finally { $FBD.Dispose() }
		if ($FbdOk)
		{
			$F = $FbdPath
			try
			{
				$SRP     = Get-CDSRP
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDControlledFolder' -Parameters @{ Folder = [string]$F; Add = $true }
				if ($SRP.DataObject.Error)
				{ $StatusLabel.Text = "Error: $($SRP.DataObject.Error)" }
				else
				{ $TsBtnCFRefresh.PerformClick() }
			}
			catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
		}
	})

$TsBtnCFRemove.Add_Click({
		$Selected = @($LvCF.SelectedItems | Where-Object { $_.Tag -ne '$placeholder' })
		if ($Selected.Count -eq 0) { $StatusLabel.Text = 'No items selected.'; return }
		try
		{
			$SRP      = Get-CDSRP
			$Ok       = 0
			$Failures = @()
			foreach ($Li in $Selected)
			{
				$F       = $Li.Text
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDControlledFolder' -Parameters @{ Folder = [string]$F; Remove = $true }
				if ($SRP.DataObject.Error) { $Failures += "'$F': $($SRP.DataObject.Error)" } else { $Ok++ }
			}
			if ($Ok -gt 0) { $TsBtnCFRefresh.PerformClick() }
			if ($Failures.Count -gt 0) { $StatusLabel.Text = Get-CDRemoveSummary -Removed $Ok -Failure $Failures }
		}
		catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
	})

# --- Allowed Applications (bottom panel) ---
$ToolStripApps      = New-Object System.Windows.Forms.ToolStrip
$ToolStripApps.Dock = 'Top'

$TsBtnAppsRefresh              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnAppsRefresh.Text         = 'Refresh'
$TsBtnAppsRefresh.DisplayStyle = 'Text'
$TsBtnAppsRefresh.ToolTipText  = 'Refresh allowed apps from Windows Defender'
$ToolStripApps.Items.Add($TsBtnAppsRefresh) | Out-Null

$TsBtnAppsAdd              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnAppsAdd.Text         = 'Add'
$TsBtnAppsAdd.DisplayStyle = 'Text'
$TsBtnAppsAdd.ToolTipText  = 'Add an allowed application'
$ToolStripApps.Items.Add($TsBtnAppsAdd) | Out-Null

$TsBtnAppsRemove              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnAppsRemove.Text         = 'Remove'
$TsBtnAppsRemove.DisplayStyle = 'Text'
$TsBtnAppsRemove.ToolTipText  = 'Remove selected app(s)'
$ToolStripApps.Items.Add($TsBtnAppsRemove) | Out-Null

$TsBtnAppsRemoveMissing              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnAppsRemoveMissing.Text         = 'Rm Missing'
$TsBtnAppsRemoveMissing.DisplayStyle = 'Text'
$TsBtnAppsRemoveMissing.ToolTipText  = 'List the entries whose application file no longer exists (fixed local drives only) and remove them after you confirm'
$ToolStripApps.Items.Add($TsBtnAppsRemoveMissing) | Out-Null

$ToolStripApps.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator)) | Out-Null
$ToolStripApps.Items.Add((New-Object System.Windows.Forms.ToolStripLabel('Filter:'))) | Out-Null

$AppsFilterBox           = New-Object System.Windows.Forms.TextBox
$AppsFilterHost          = New-Object System.Windows.Forms.ToolStripControlHost($AppsFilterBox)
$AppsFilterHost.AutoSize = $false
$AppsFilterHost.Size     = New-Object System.Drawing.Size(160, 22)
$ToolStripApps.Items.Add($AppsFilterHost) | Out-Null

$LvApps               = New-Object System.Windows.Forms.ListView
$LvApps.Dock          = 'Fill'
$LvApps.View          = 'Details'
$LvApps.FullRowSelect = $true
$LvApps.GridLines     = $true
$LvApps.MultiSelect   = $true
$LvApps.Columns.Add('Status',  60) | Out-Null
$LvApps.Columns.Add('Path',   700) | Out-Null
$LvApps.Add_SizeChanged({
		$w = $LvApps.ClientSize.Width - 60 - 22
		if ($w -gt 100) { $LvApps.Columns[1].Width = $w }
	})

$SplitCF.Panel2.Controls.Add($LvApps)
$SplitCF.Panel2.Controls.Add($ToolStripApps)
$TabCF.Controls.Add($SplitCF)

# Traced with -Option 5, 6 or 7 only: runs on every filter keystroke (high-frequency UI event).
function Update-AllowedAppsView
{
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'GUI helper that only refreshes an in-memory WinForms control''s displayed state; changes no system/Defender state.')]
	Param ()

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }

	$LvApps.Items.Clear()
	if (-not $script:AllowedAppsCache) { Add-EmptyPlaceholder $LvApps; return }
	$Filter = $AppsFilterBox.Text.Trim()
	$ToShow = if ($Filter) { $script:AllowedAppsCache | Where-Object { ([string]$_).IndexOf($Filter, [StringComparison]::OrdinalIgnoreCase) -ge 0 } } else { $script:AllowedAppsCache }
	foreach ($A in $ToShow)
	{
		# Existence was worked out ONCE when the list was refreshed (a disk or network path can be slow); a filter keystroke must not redo it
		$Exists = -not ($script:AllowedAppsMissing -and $script:AllowedAppsMissing[[string]$A])
		$Li     = New-Object System.Windows.Forms.ListViewItem($(if ($Exists) { 'OK' } else { 'Missing' }))
		$Li.SubItems.Add($A) | Out-Null
		$Li.ForeColor = if ($Exists) { [System.Drawing.Color]::Black } else { [System.Drawing.Color]::Red }
		$LvApps.Items.Add($Li) | Out-Null
	}
	$Count = @($ToShow).Count
	$Total = $script:AllowedAppsCache.Count
	Add-EmptyPlaceholder $LvApps
	$StatusLabel.Text = if ($Filter) { "Allowed Applications: $Count of $Total shown." } else { "Allowed Applications loaded ($Total entries)." }
}

$TsBtnAppsRefresh.Add_Click({
		Enter-GuiBusy
		try
		{
			$SRP = Get-CDSRP
			$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Get-CDAllowedApplication'
			if ($SRP.DataObject.Error)
			{ $StatusLabel.Text = "Error: $($SRP.DataObject.Error)"; return }
			$script:AllowedAppsCache = @($SRP.DataObject.Result)
			$script:AllowedAppsMissing = @{}
			foreach ($AppPath in $script:AllowedAppsCache) { if ($AppPath) { $script:AllowedAppsMissing[[string]$AppPath] = [bool](Test-CDEntryMissing $AppPath) } }
			Update-AllowedAppsView
		}
		catch { $StatusLabel.Text = 'Error loading Allowed Applications: ' + $_.Exception.Message }
		finally { Exit-GuiBusy }
	})

$AppsFilterBox.Add_TextChanged({ Update-AllowedAppsView })

function Show-AllowedAppDialog ([string]$Title, [string]$Initial = '')
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Dlg                 = New-Object System.Windows.Forms.Form
	$Dlg.Text            = $Title
	$Dlg.Size            = New-Object System.Drawing.Size(620, 130)
	$Dlg.StartPosition   = 'CenterParent'
	$Dlg.FormBorderStyle = 'FixedDialog'
	$Dlg.MaximizeBox     = $false
	$Dlg.MinimizeBox     = $false

	$Lbl          = New-Object System.Windows.Forms.Label
	$Lbl.Text     = 'Application path (one existing executable file, e.g. C:\App\app.exe; no wildcards or folders):'
	$Lbl.Location = New-Object System.Drawing.Point(10, 10)
	$Lbl.Size     = New-Object System.Drawing.Size(590, 18)
	$Dlg.Controls.Add($Lbl)

	$Txt          = New-Object System.Windows.Forms.TextBox
	$Txt.Text     = $Initial
	$Txt.Location = New-Object System.Drawing.Point(10, 30)
	$Txt.Size     = New-Object System.Drawing.Size(440, 22)
	$Dlg.Controls.Add($Txt)

	$BtnBrowse          = New-Object System.Windows.Forms.Button
	$BtnBrowse.Text     = 'Browse...'
	$BtnBrowse.Location = New-Object System.Drawing.Point(455, 28)
	$BtnBrowse.Size     = New-Object System.Drawing.Size(75, 25)
	$BtnBrowse.Add_Click({
			$OFD        = New-Object System.Windows.Forms.OpenFileDialog
			$OFD.Title  = 'Select an application'
			$OFD.Filter = 'Executable files (*.exe)|*.exe|All files (*.*)|*.*'
			try { if ($OFD.ShowDialog() -eq 'OK') { $Txt.Text = $OFD.FileName } } finally { $OFD.Dispose() }
		})
	$Dlg.Controls.Add($BtnBrowse)

	$BtnOK              = New-Object System.Windows.Forms.Button
	$BtnOK.Text         = 'OK'
	$BtnOK.DialogResult = 'OK'
	$BtnOK.Location     = New-Object System.Drawing.Point(420, 62)
	$BtnOK.Size         = New-Object System.Drawing.Size(70, 25)
	$Dlg.Controls.Add($BtnOK)
	$Dlg.AcceptButton   = $BtnOK

	$BtnCnl              = New-Object System.Windows.Forms.Button
	$BtnCnl.Text         = 'Cancel'
	$BtnCnl.DialogResult = 'Cancel'
	$BtnCnl.Location     = New-Object System.Drawing.Point(495, 62)
	$BtnCnl.Size         = New-Object System.Drawing.Size(70, 25)
	$Dlg.Controls.Add($BtnCnl)
	$Dlg.CancelButton    = $BtnCnl

	try { if ($Dlg.ShowDialog($Form) -eq 'OK' -and $Txt.Text.Trim()) { $Txt.Text.Trim() } else { $null } } finally { $Dlg.Dispose() }
}

$TsBtnAppsAdd.Add_Click({
		$A = Show-AllowedAppDialog 'Add Allowed Application'
		if ($A)
		{
			if (-not (Confirm-AllowedAppPath $A)) { return }
			try
			{
				$SRP     = Get-CDSRP
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDAllowedApplication' -Parameters @{ Path = [string]$A; Add = $true; Force = $true }
				if ($SRP.DataObject.Error)
				{ $StatusLabel.Text = "Error: $($SRP.DataObject.Error)" }
				else
				{ $TsBtnAppsRefresh.PerformClick() }
			}
			catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
		}
	})

$LvApps.Add_DoubleClick({
		$Li = $LvApps.FocusedItem
		if (-not $Li -or $Li.Tag -eq '$placeholder') { return }
		$OldPath = $Li.SubItems[1].Text
		$NewPath = Show-AllowedAppDialog 'Edit Allowed Application' $OldPath
		if ($NewPath -and $NewPath -ne $OldPath)
		{
			if (-not (Confirm-AllowedAppPath $NewPath)) { return }
			try
			{
				$SRP    = Get-CDSRP
				# Add the new entry FIRST: if it fails the original is untouched. Removing first lost the
				# original whenever the add then failed.
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDAllowedApplication' -Parameters @{ Path = [string]$NewPath; Add = $true; Force = $true }
				if ($SRP.DataObject.Error)
				{
					$TsBtnAppsRefresh.PerformClick()   # show what Defender holds now; the message below must not be overwritten
					$StatusLabel.Text = "Edit stopped at the first step (add the new entry; the old entry was not touched). " + (Format-CDRequestFailure -Message $SRP.DataObject.Error -What 'edit, add new entry')
					return
				}
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDAllowedApplication' -Parameters @{ Path = [string]$OldPath; Remove = $true }
				$Partial = if ($SRP.DataObject.Error) { "Half-finished edit: the new entry was added, but removing the old one failed, so BOTH may now be listed. " + (Format-CDRequestFailure -Message $SRP.DataObject.Error -What 'edit, remove old entry') } else { $null }
				$TsBtnAppsRefresh.PerformClick()   # refresh first: it sets "loaded", which must not overwrite the error
				if ($Partial) { $StatusLabel.Text = $Partial }
			}
			catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
		}
	})

$TsBtnAppsRemove.Add_Click({
		$Selected = @($LvApps.SelectedItems | Where-Object { $_.Tag -ne '$placeholder' })
		if ($Selected.Count -eq 0) { $StatusLabel.Text = 'No items selected.'; return }
		try
		{
			$SRP      = Get-CDSRP
			$Ok       = 0
			$Failures = @()
			foreach ($Li in $Selected)
			{
				$A       = $Li.SubItems[1].Text
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDAllowedApplication' -Parameters @{ Path = [string]$A; Remove = $true }
				if ($SRP.DataObject.Error) { $Failures += "'$A': $($SRP.DataObject.Error)" } else { $Ok++ }
			}
			if ($Ok -gt 0) { $TsBtnAppsRefresh.PerformClick() }
			if ($Failures.Count -gt 0) { $StatusLabel.Text = Get-CDRemoveSummary -Removed $Ok -Failure $Failures }
		}
		catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
	})

# Rm Missing: the list is judged here (this session sees the user's own drives), shown, and removed only after a Yes. The
# elevated server is never asked to decide what is missing.
$TsBtnAppsRemoveMissing.Add_Click({
		try
		{
			$TsBtnAppsRefresh.PerformClick()
			$Missing = @($script:AllowedAppsCache | Where-Object { $_ -and $script:AllowedAppsMissing -and $script:AllowedAppsMissing[[string]$_] } | ForEach-Object { [string]$_ })
			if ($Missing.Count -eq 0) { $StatusLabel.Text = 'No missing applications to remove.'; return }
			$Answer = [System.Windows.Forms.MessageBox]::Show((Get-CDRemoveMissingPrompt -Entries $Missing), 'Remove missing applications', 'YesNo', 'Warning', 'Button2')
			if ($Answer -ne 'Yes') { $StatusLabel.Text = 'Remove missing cancelled; nothing was removed.'; return }
			$SRP      = Get-CDSRP
			$Ok       = 0
			$Failures = @()
			foreach ($A in $Missing)
			{
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDAllowedApplication' -Parameters @{ Path = [string]$A; Remove = $true }
				if ($SRP.DataObject.Error) { $Failures += "'$A': $($SRP.DataObject.Error)" } else { $Ok++ }
			}
			if ($Ok -gt 0) { $TsBtnAppsRefresh.PerformClick() }
			$StatusLabel.Text = Get-CDRemoveSummary -Removed $Ok -What ' missing application(s)' -Failure $Failures
		}
		catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
	})
#endregion


