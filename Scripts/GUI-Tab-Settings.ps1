#region Tab 1 - Settings

$TabSettings = New-Tab 'Settings'

$ToolStripSettings      = New-Object System.Windows.Forms.ToolStrip
$ToolStripSettings.Dock = 'Top'

$TsBtnSettingsRefresh              = New-Object System.Windows.Forms.ToolStripButton
$TsBtnSettingsRefresh.Text         = 'Refresh'
$TsBtnSettingsRefresh.DisplayStyle = 'Text'
$TsBtnSettingsRefresh.ToolTipText  = 'Refresh all settings from Windows Defender'
$ToolStripSettings.Items.Add($TsBtnSettingsRefresh) | Out-Null

$LvSettings               = New-Object System.Windows.Forms.ListView
$LvSettings.Dock          = 'Fill'
$LvSettings.View          = 'Details'
$LvSettings.FullRowSelect = $true
$LvSettings.GridLines     = $true
$LvSettings.MultiSelect   = $false
$LvSettings.Columns.Add('Setting',  220) | Out-Null
$LvSettings.Columns.Add('Value',    100) | Out-Null
$LvSettings.Columns.Add('Description', 500) | Out-Null
$LvSettings.Add_SizeChanged({
		$w = $LvSettings.ClientSize.Width - 220 - 100 - 22
		if ($w -gt 100) { $LvSettings.Columns[2].Width = $w }
	})

$TabSettings.Controls.Add($LvSettings)
$TabSettings.Controls.Add($ToolStripSettings)

function Update-SettingsView
{
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'GUI helper that only refreshes an in-memory WinForms control''s displayed state; changes no system/Defender state.')]
	Param ()
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$LvSettings.Items.Clear()
	if (-not $script:SettingsCache) { return }
	foreach ($S in $script:SettingsCache)
	{
		try
		{
			$DisplayVal = if ($S.PSObject.Properties['Available'] -and -not $S.Available) {
				'Not available'
			} elseif ($S.Name -eq 'DisableTamperProtection') {
				if ($S.Value) { 'On' } else { 'Off' }
			} elseif ($S.Type -eq 'Bool') {
				if ($S.Value) { 'True' } else { 'False' }
			} elseif ($S.Type -eq 'Enum' -and $S.Options) {
				$IntVal = try { [int]$S.Value } catch { 0 }
				$OptEntry = $S.Options.GetEnumerator() | Where-Object { [int]$_.Key -eq $IntVal } | Select-Object -First 1
				if ($OptEntry) { "$($OptEntry.Value) ($IntVal)" } else { "$($S.Value)" }
			} else {
				"$($S.Value)"
			}
			$Li = New-Object System.Windows.Forms.ListViewItem($S.FriendlyName)
			$Li.SubItems.Add($DisplayVal)    | Out-Null
			$Li.SubItems.Add($(if ($S.PSObject.Properties['ReadOnly'] -and $S.ReadOnly) { '(read-only) ' + $S.Description } else { $S.Description })) | Out-Null
			$Li.Tag = $S
			$LvSettings.Items.Add($Li) | Out-Null
		}
		catch
		{
			$Li = New-Object System.Windows.Forms.ListViewItem($S.FriendlyName)
			$Li.SubItems.Add("(error: $($_.Exception.Message))") | Out-Null
			$Li.SubItems.Add($S.Description) | Out-Null
			$LvSettings.Items.Add($Li) | Out-Null
		}
	}
	$StatusLabel.Text = "Settings loaded ($($script:SettingsCache.Count) entries)."
}

$TsBtnSettingsRefresh.Add_Click({
		Enter-GuiBusy
		try
		{
			$script:SettingsCache = @(Get-CDSetting)
			Update-SettingsView
		}
		catch { Write-OperationError -Operation 'Get-CDSetting' -ErrorInfo $_; Write-MyCatchAudit -Source 'GUI-Tab-Settings: refreshing the settings list' -ErrorRecord $_ }
		finally
		{
			Exit-GuiBusy
		}
	})

# Edit dialog - adapts controls to Bool/Enum/Int type
function Show-SettingEditDialog ([PSCustomObject]$Setting)
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Dlg                 = New-Object System.Windows.Forms.Form
	$Dlg.Text            = "Edit: $($Setting.FriendlyName)"
	$Dlg.Size            = New-Object System.Drawing.Size(420, 210)
	$Dlg.StartPosition   = 'CenterParent'
	$Dlg.FormBorderStyle = 'FixedDialog'
	$Dlg.MaximizeBox     = $false
	$Dlg.MinimizeBox     = $false

	$LblDesc          = New-Object System.Windows.Forms.Label
	$LblDesc.Text     = $Setting.Description
	$LblDesc.UseMnemonic = $false
	$LblDesc.Location = New-Object System.Drawing.Point(10, 10)
	$LblDesc.Size     = New-Object System.Drawing.Size(390, 36)
	$LblDesc.ForeColor = [System.Drawing.Color]::DimGray
	$Dlg.Controls.Add($LblDesc)

	$ResultValue = $null

	if ($Setting.Type -eq 'Bool')
	{
		$RbTrue          = New-Object System.Windows.Forms.RadioButton
		$RbTrue.Text     = 'True'
		$RbTrue.Location = New-Object System.Drawing.Point(10, 55)
		$RbTrue.AutoSize = $true
		$RbTrue.Checked  = [bool]$Setting.Value

		$RbFalse          = New-Object System.Windows.Forms.RadioButton
		$RbFalse.Text     = 'False'
		$RbFalse.Location = New-Object System.Drawing.Point(10, 80)
		$RbFalse.AutoSize = $true
		$RbFalse.Checked  = -not [bool]$Setting.Value

		$Dlg.Controls.AddRange(@($RbTrue, $RbFalse))

		$BtnOK              = New-Object System.Windows.Forms.Button
		$BtnOK.Text         = 'OK'
		$BtnOK.DialogResult = 'OK'
		$BtnOK.Location     = New-Object System.Drawing.Point(240, 135)
		$BtnOK.Size         = New-Object System.Drawing.Size(70, 25)
		$Dlg.Controls.Add($BtnOK)
		$Dlg.AcceptButton   = $BtnOK

		$BtnCnl              = New-Object System.Windows.Forms.Button
		$BtnCnl.Text         = 'Cancel'
		$BtnCnl.DialogResult = 'Cancel'
		$BtnCnl.Location     = New-Object System.Drawing.Point(320, 135)
		$BtnCnl.Size         = New-Object System.Drawing.Size(70, 25)
		$Dlg.Controls.Add($BtnCnl)
		$Dlg.CancelButton    = $BtnCnl

		if ($Dlg.ShowDialog($Form) -eq 'OK')
		{ $ResultValue = $RbTrue.Checked }
	}
	elseif ($Setting.Type -eq 'Enum')
	{
		$Cmb          = New-Object System.Windows.Forms.ComboBox
		$Cmb.Location = New-Object System.Drawing.Point(10, 55)
		$Cmb.Size     = New-Object System.Drawing.Size(380, 22)
		$Cmb.DropDownStyle = 'DropDownList'

		# Populate using GetEnumerator to avoid positional int-indexer on OrderedDictionary
		$CurrentIdx = -1; $Idx = 0
		foreach ($Entry in $Setting.Options.GetEnumerator())
		{
			$Cmb.Items.Add("$($Entry.Value) ($($Entry.Key))") | Out-Null
			if ([int]$Entry.Key -eq [int]$Setting.Value) { $CurrentIdx = $Idx }
			$Idx++
		}
		$Cmb.SelectedIndex = $CurrentIdx
		$Dlg.Controls.Add($Cmb)
		if ($CurrentIdx -lt 0)
		{
			# The live value is not one of the choices. Controlled Folder Access, for example, can be 3 or 4 (Block /
			# Audit Disk Modification), which this list does not offer. Preselecting the FIRST entry meant a bare OK
			# wrote it - for that setting "Disabled". Select nothing, say so, and treat OK with no choice as no change.
			$LblNote           = New-Object System.Windows.Forms.Label
			$LblNote.Text      = "Current value is $($Setting.Value), which is not one of these choices. Nothing changes unless you pick one."
			$LblNote.UseMnemonic = $false
			$LblNote.Location  = New-Object System.Drawing.Point(10, 85)
			$LblNote.Size      = New-Object System.Drawing.Size(390, 36)
			$LblNote.ForeColor = [System.Drawing.Color]::DarkRed
			$Dlg.Controls.Add($LblNote)
		}

		$BtnOK              = New-Object System.Windows.Forms.Button
		$BtnOK.Text         = 'OK'
		$BtnOK.DialogResult = 'OK'
		$BtnOK.Location     = New-Object System.Drawing.Point(240, 135)
		$BtnOK.Size         = New-Object System.Drawing.Size(70, 25)
		$Dlg.Controls.Add($BtnOK)
		$Dlg.AcceptButton   = $BtnOK

		$BtnCnl              = New-Object System.Windows.Forms.Button
		$BtnCnl.Text         = 'Cancel'
		$BtnCnl.DialogResult = 'Cancel'
		$BtnCnl.Location     = New-Object System.Drawing.Point(320, 135)
		$BtnCnl.Size         = New-Object System.Drawing.Size(70, 25)
		$Dlg.Controls.Add($BtnCnl)
		$Dlg.CancelButton    = $BtnCnl

		if ($Dlg.ShowDialog($Form) -eq 'OK')
		{
			# Get the integer key for the selected item
			$SelIdx = $Cmb.SelectedIndex
			$Keys   = @($Setting.Options.Keys)
			if ($SelIdx -ge 0) { $ResultValue = [int]$Keys[$SelIdx] }   # nothing selected = no change ($null)
		}
	}
	elseif ($Setting.Type -eq 'Int')
	{
		$Nud          = New-Object System.Windows.Forms.NumericUpDown
		$Nud.Location = New-Object System.Drawing.Point(10, 55)
		$Nud.Size     = New-Object System.Drawing.Size(120, 22)
		$Nud.Minimum  = $Setting.Min
		$Nud.Maximum  = $Setting.Max
		$Nud.Value    = [Math]::Max($Setting.Min, [Math]::Min($Setting.Max, [int]$Setting.Value))
		$Dlg.Controls.Add($Nud)

		$BtnOK              = New-Object System.Windows.Forms.Button
		$BtnOK.Text         = 'OK'
		$BtnOK.DialogResult = 'OK'
		$BtnOK.Location     = New-Object System.Drawing.Point(240, 135)
		$BtnOK.Size         = New-Object System.Drawing.Size(70, 25)
		$Dlg.Controls.Add($BtnOK)
		$Dlg.AcceptButton   = $BtnOK

		$BtnCnl              = New-Object System.Windows.Forms.Button
		$BtnCnl.Text         = 'Cancel'
		$BtnCnl.DialogResult = 'Cancel'
		$BtnCnl.Location     = New-Object System.Drawing.Point(320, 135)
		$BtnCnl.Size         = New-Object System.Drawing.Size(70, 25)
		$Dlg.Controls.Add($BtnCnl)
		$Dlg.CancelButton    = $BtnCnl

		if ($Dlg.ShowDialog($Form) -eq 'OK')
		{ $ResultValue = [int]$Nud.Value }
	}

	$Dlg.Dispose()
	$ResultValue
}

$LvSettings.Add_DoubleClick({
		$Li = $LvSettings.FocusedItem
		if (-not $Li) { return }
		$Setting = $Li.Tag
		if ($Setting.PSObject.Properties['ReadOnly'] -and $Setting.ReadOnly) { $StatusLabel.Text = "$($Setting.FriendlyName) cannot be changed here. $($Setting.Note)"; return }
		if ($Setting.PSObject.Properties['Available'] -and -not $Setting.Available) { $StatusLabel.Text = "$($Setting.FriendlyName) is not available: Defender does not return it on this PC, so it cannot be changed or confirmed here."; return }
		$NewVal  = Show-SettingEditDialog $Setting
		if ($null -ne $NewVal)
		{
			try
			{
				$SRP    = Get-CDSRP
				$Name   = $Setting.Name
				$ValStr = if ($NewVal -is [bool]) { if ($NewVal) { '$true' } else { '$false' } } else { "$NewVal" }
				# 6>$null: NamedPipe prints the server's full error report on the console for a failed request; this tab shows the
				# cause itself (known Tamper Protection block) and re-emits any other error text below.
				$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDSetting' -Parameters @{ Name = [string]$Name; Value = $NewVal } 6>$null
				$ReqError = $SRP.DataObject.Error
				$TamperText = $null
				if ($ReqError -and (($ReqError -replace '\s+', ' ') -match '(Tamper Protection is on and is blocking this change.*?then try again\.)'))
				{ $TamperText = $Matches[1] }
				elseif ($ReqError)
				{ Write-Information -MessageData $ReqError -InformationAction Continue }
				# Never show the value we TYPED as if it were Defender's. Tamper Protection (or a policy) can accept a
				# change without error and leave the setting alone, so re-read the real values every time - after a
				# failure as well, so the list falls back to what Defender actually holds.
				$script:SettingsCache = @(Get-CDSetting)
				Update-SettingsView
				$Now = $script:SettingsCache | Where-Object { $_.Name -eq $Name } | Select-Object -First 1
				if ($TamperText)
				{ $StatusLabel.Text = "NOT applied: $($Setting.FriendlyName). $TamperText" }
				elseif ($ReqError)
				{ $StatusLabel.Text = "Error: $ReqError" }
				elseif ($Now -and $Now.PSObject.Properties['Available'] -and -not $Now.Available)
				{ $StatusLabel.Text = "NOT confirmed: Defender does not return $($Setting.FriendlyName), so the result is uncertain. The list shows what Defender reports now." }
				elseif ($Now -and -not (Test-CDSettingMatch $Now.Value $NewVal))
				{ $StatusLabel.Text = "NOT applied: $($Setting.FriendlyName) is still $($Now.Value) (wanted $ValStr). Tamper Protection or a policy may be blocking the change." }
				else
				{ $StatusLabel.Text = "Set $($Setting.FriendlyName) = $ValStr (confirmed by re-reading Defender)." }
			}
			catch { $StatusLabel.Text = 'Error: ' + $_.Exception.Message }
		}
	})
#endregion

