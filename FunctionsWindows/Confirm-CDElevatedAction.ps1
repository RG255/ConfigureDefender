#requires -Version 5.0
Function Confirm-CDElevatedAction
{
	<#
		.SYNOPSIS
		Asks the user Yes / No in a dialog shown by the ELEVATED process itself; returns True only for Yes.

		.DESCRIPTION
		Internal helper for changes that lower protection (a broad exclusion added with -AllowBroad, a protection switched off).
		The question is asked here, in the process that makes the change, because a normal-integrity process cannot send input to an
		elevated window, so another program that takes over an open session cannot answer it. The default button is No, the dialog is
		topmost, and it answers No by itself after the timeout. With no interactive desktop, or when the dialog cannot be made
		visible, the answer is No at once.

		Two Windows rules shape the code. (1) The elevated server is started with a hidden window, and Windows applies that start-up
		state to the FIRST window the process shows, so the function consumes that first show on the unshown form. (2) A background
		process may not take the foreground (foreground lock): the GUI grants the server that right just before it sends the request
		(AllowSetForegroundWindow), the dialog then asks for the foreground, falls back to sharing the foreground window's input queue
		for a moment, and always flashes its taskbar button so it can be found.

		.PARAMETER Title
		The dialog title.

		.PARAMETER Message
		The question. Names and paths only, never a secret.

		.PARAMETER TimeoutSeconds
		Seconds before the dialog closes with No (default 60).

		.OUTPUTS
		System.Boolean
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[Parameter(Mandatory)][string]$Title,
		[Parameter(Mandatory)][string]$Message,
		[ValidateRange(5, 3600)][int]$TimeoutSeconds = 60
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Form = $null; $Timer = $null
	try
	{
		if (-not [Environment]::UserInteractive) { return $false }
		Add-Type -AssemblyName System.Windows.Forms
		Add-Type -AssemblyName System.Drawing
		if (-not ('CDNative.Win' -as [type]))
		{
			$Def = @(
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool ShowWindow(System.IntPtr h, int n);'
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool IsWindowVisible(System.IntPtr h);'
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool SetForegroundWindow(System.IntPtr h);'
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool BringWindowToTop(System.IntPtr h);'
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern System.IntPtr GetForegroundWindow();'
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(System.IntPtr h, out uint pid);'
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool attach);'
				'[System.Runtime.InteropServices.DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();'
				'[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)] public struct FLASHWINFO { public uint cbSize; public System.IntPtr hwnd; public uint dwFlags; public uint uCount; public uint dwTimeout; }'
				'[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool FlashWindowEx(ref FLASHWINFO f);'
			) -join "`n"
			Add-Type -Namespace CDNative -Name Win -MemberDefinition $Def
		}

		$Form                 = New-Object System.Windows.Forms.Form
		$Form.Text            = $Title
		$Form.TopMost         = $true
		$Form.StartPosition   = 'CenterScreen'
		$Form.FormBorderStyle = 'FixedDialog'
		$Form.MaximizeBox     = $false
		$Form.MinimizeBox     = $false
		$Form.ShowInTaskbar   = $true
		$Form.ClientSize      = New-Object System.Drawing.Size(560, 380)

		$Label           = New-Object System.Windows.Forms.Label
		$Label.Text      = $Message
		$Label.Location  = New-Object System.Drawing.Point(12, 12)
		$Label.Size      = New-Object System.Drawing.Size(536, 320)
		$Form.Controls.Add($Label)

		$BtnNo              = New-Object System.Windows.Forms.Button
		$BtnNo.Text         = 'No'
		$BtnNo.DialogResult = [System.Windows.Forms.DialogResult]::No
		$BtnNo.Location     = New-Object System.Drawing.Point(468, 340)
		$Form.Controls.Add($BtnNo)

		$BtnYes              = New-Object System.Windows.Forms.Button
		$BtnYes.Text         = 'Yes'
		$BtnYes.DialogResult = [System.Windows.Forms.DialogResult]::Yes
		$BtnYes.Location     = New-Object System.Drawing.Point(380, 340)
		$Form.Controls.Add($BtnYes)

		$Form.AcceptButton = $BtnNo
		$Form.CancelButton = $BtnNo

		# Consume the start-up window state (hidden) on the form that is not shown yet, so the real show below is honoured.
		$Handle = $Form.Handle
		[void][CDNative.Win]::ShowWindow($Handle, 1)
		[void][CDNative.Win]::ShowWindow($Handle, 0)

		$State = @{ NotVisible = $false }
		$Form.Add_Shown({
				$Form.Activate()
				[void][CDNative.Win]::BringWindowToTop($Form.Handle)
				[void][CDNative.Win]::SetForegroundWindow($Form.Handle)
				if ([CDNative.Win]::GetForegroundWindow() -ne $Form.Handle)
				{
					# Still refused: share the foreground window's input queue for a moment, which allows the switch.
					$Fg = [CDNative.Win]::GetForegroundWindow()
					$FgPid = [uint32]0
					$FgThread = [CDNative.Win]::GetWindowThreadProcessId($Fg, [ref]$FgPid)
					$Mine = [CDNative.Win]::GetCurrentThreadId()
					if ($FgThread -ne 0 -and $FgThread -ne $Mine)
					{
						[void][CDNative.Win]::AttachThreadInput($Mine, $FgThread, $true)
						[void][CDNative.Win]::BringWindowToTop($Form.Handle)
						[void][CDNative.Win]::SetForegroundWindow($Form.Handle)
						[void][CDNative.Win]::AttachThreadInput($Mine, $FgThread, $false)
					}
				}
				# Whatever happened above, flash the taskbar button until the dialog is in front, so it can always be found.
				$Fl = New-Object CDNative.Win+FLASHWINFO
				$Fl.cbSize    = [uint32][System.Runtime.InteropServices.Marshal]::SizeOf($Fl)
				$Fl.hwnd      = $Form.Handle
				$Fl.dwFlags   = [uint32]15
				$Fl.uCount    = [uint32]10
				$Fl.dwTimeout = [uint32]0
				[void][CDNative.Win]::FlashWindowEx([ref]$Fl)
				if (-not [CDNative.Win]::IsWindowVisible($Form.Handle)) { [void][CDNative.Win]::ShowWindow($Form.Handle, 5) }
				if (-not [CDNative.Win]::IsWindowVisible($Form.Handle))
				{
					$State['NotVisible'] = $true
					$Form.DialogResult = [System.Windows.Forms.DialogResult]::No
					$Form.Close()
				}
			})

		$Timer          = New-Object System.Windows.Forms.Timer
		$Timer.Interval = $TimeoutSeconds * 1000
		$Timer.Add_Tick({ $Form.DialogResult = [System.Windows.Forms.DialogResult]::No; $Form.Close() })
		$Timer.Start()

		$Answer = $Form.ShowDialog()
		if ($State['NotVisible']) { Write-Warning 'The confirmation dialog could not be made visible, so the change was refused.' }
		return ($Answer -eq [System.Windows.Forms.DialogResult]::Yes)
	}
	catch
	{
		Write-MyCatchAudit -Source 'Confirm-CDElevatedAction: asking for confirmation in the elevated process' -ErrorRecord $_
		return $false
	}
	finally
	{
		if ($Timer) { $Timer.Stop(); $Timer.Dispose() }
		if ($Form) { $Form.Dispose() }
	}
}
