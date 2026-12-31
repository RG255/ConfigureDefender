#requires -Version 5.0
Function New-CDConfirmForm
{
	<#
		.SYNOPSIS
		Builds (does not show) the Yes / No confirmation form used by Confirm-CDElevatedAction.

		.DESCRIPTION
		Internal helper, separate from the code that shows the form so a test can build it and look at it. The message sits in a
		read-only, multiline, word-wrapping text box with a vertical scroll bar, so a long list is never cut off and an ampersand in a
		path is shown as typed. The optional question (and the advice to choose No) sits below it in a label that is always visible.
		Default button and Esc are No; the text box is not a tab stop and starts with nothing selected.

		.PARAMETER Title
		The window title.

		.PARAMETER Message
		The text for the scrolling box. Names and paths only, never a secret.

		.PARAMETER Question
		Optional text shown below the box, outside the scrolling area.

		.OUTPUTS
		Hashtable with Form, TextBox, Question, BtnYes and BtnNo.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only builds a form object in memory; it changes no system state.')]
	[CmdletBinding()]
	[OutputType([hashtable])]
	param
	(
		[Parameter(Mandatory)][string]$Title,
		[Parameter(Mandatory)][string]$Message,
		[AllowEmptyString()][string]$Question = ''
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		Add-Type -AssemblyName System.Windows.Forms
		Add-Type -AssemblyName System.Drawing

		$Form                 = New-Object System.Windows.Forms.Form
		$Form.Text            = $Title
		$Form.TopMost         = $true
		$Form.StartPosition   = 'CenterScreen'
		$Form.FormBorderStyle = 'FixedDialog'
		$Form.MaximizeBox     = $false
		$Form.MinimizeBox     = $false
		$Form.ShowInTaskbar   = $true
		$Form.ClientSize      = New-Object System.Drawing.Size(560, 400)

		$TextBox               = New-Object System.Windows.Forms.TextBox
		$TextBox.Multiline     = $true
		$TextBox.ReadOnly      = $true
		$TextBox.WordWrap      = $true
		$TextBox.ScrollBars    = [System.Windows.Forms.ScrollBars]::Vertical
		$TextBox.TabStop       = $false
		$TextBox.BackColor     = [System.Drawing.SystemColors]::Window
		$TextBox.Location      = New-Object System.Drawing.Point(12, 12)
		$TextBox.Size          = New-Object System.Drawing.Size(536, 290)
		$TextBox.Text          = $Message
		$TextBox.SelectionStart  = 0
		$TextBox.SelectionLength = 0
		$Form.Controls.Add($TextBox)

		$QuestionLabel             = New-Object System.Windows.Forms.Label
		$QuestionLabel.UseMnemonic = $false
		$QuestionLabel.Text        = $Question
		$QuestionLabel.Location    = New-Object System.Drawing.Point(12, 310)
		$QuestionLabel.Size        = New-Object System.Drawing.Size(536, 44)
		$QuestionLabel.Font        = New-Object System.Drawing.Font($QuestionLabel.Font, [System.Drawing.FontStyle]::Bold)
		$Form.Controls.Add($QuestionLabel)

		$BtnNo              = New-Object System.Windows.Forms.Button
		$BtnNo.Text         = 'No'
		$BtnNo.DialogResult = [System.Windows.Forms.DialogResult]::No
		$BtnNo.Location     = New-Object System.Drawing.Point(468, 362)
		$Form.Controls.Add($BtnNo)

		$BtnYes              = New-Object System.Windows.Forms.Button
		$BtnYes.Text         = 'Yes'
		$BtnYes.DialogResult = [System.Windows.Forms.DialogResult]::Yes
		$BtnYes.Location     = New-Object System.Drawing.Point(380, 362)
		$Form.Controls.Add($BtnYes)

		$Form.AcceptButton = $BtnNo
		$Form.CancelButton = $BtnNo
		$Form.ActiveControl = $BtnNo

		return @{ Form = $Form; TextBox = $TextBox; Question = $QuestionLabel; BtnYes = $BtnYes; BtnNo = $BtnNo }
	}
	catch
	{
		Write-MyCatchAudit -Source 'New-CDConfirmForm: building the confirmation form' -ErrorRecord $_
		throw
	}
}
