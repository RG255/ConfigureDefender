#region Shared helpers - dialog functions and input validation
# Dot-sourced before all GUI-Tab-*.ps1 files so every tab can call these.

# ---------------------------------------------------------------------------
# Forwarders for module-INTERNAL functions that the GUI calls
# ---------------------------------------------------------------------------
# ConfigureDefenderGUI.ps1 removes and re-imports the module as its very first step, so everything in the GUI (this file, the
# tab scripts, every event handler) can see only the module's EXPORTED functions. Write-MyFunctionTrace, Write-MyCatchAudit and Test-CDEntryMissing are
# internal (as are Test-CDBroadExclusionPath and the rest). Calling one directly fails with "The term '...' is not recognized".
# The functions below carry the SAME names as the internal ones and are defined in the GUI scope; they forward into the module's own scope, where the real ones live (inside that scope the module's
# function is found first, so there is no recursion). Call sites stay as they were, and the silent-failure sweep still sees a
# Write-MyCatchAudit call. A GUI script that needs another internal function needs a forwarder here too - a Pester test checks.

function Write-MyFunctionTrace
{
	<#
		.SYNOPSIS
		GUI-scope forwarder to the module's internal Write-MyFunctionTrace (same parameters).
	#>
	[CmdletBinding()]
	param
	(
		[String]$Detail = '',
		[ValidateRange(0, 18)][Int]$SkipFrames = 0
	)

	# never traced: this forwards the trace itself, so a stamp would recurse.
	try
	{
		$Mod = Get-Module ConfigureDefender
		if (-not $Mod) { return }
		# Two extra frames (this forwarder and the script block) so the log names the GUI function that called us.
		& $Mod { param($D, $K) Write-MyFunctionTrace -Detail $D -SkipFrames $K } $Detail ($SkipFrames + 2)
	}
	catch
	{
		Write-MyCatchAudit -Source 'GUI Write-MyFunctionTrace forwarder: writing a function-trace line' -ErrorRecord $_
	}
}

# never traced: forwards the catch audit, which the trace facility itself uses.
function Write-MyCatchAudit
{
	<#
		.SYNOPSIS
		GUI-scope forwarder to the module's internal Write-MyCatchAudit (same parameters).
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)][String]$Source,
		[Parameter(Mandatory)][System.Management.Automation.ErrorRecord]$ErrorRecord,
		[Switch]$Teardown
	)

	try
	{
		$Mod = Get-Module ConfigureDefender
		if (-not $Mod) { return }
		& $Mod { param($S, $E, $T) if ($T) { Write-MyCatchAudit -Source $S -ErrorRecord $E -Teardown } else { Write-MyCatchAudit -Source $S -ErrorRecord $E } } $Source $ErrorRecord ([bool]$Teardown)
	}
	catch
	{
		# The audit itself failed. Do not throw from a catch block's audit call; make it visible instead.
		Write-Warning ('Could not write to the catch audit: ' + $_.Exception.Message)
	}
}

# Traced with -Option 5, 6 or 7 only: per-item, runs once per allowed application in the list.
function Test-CDEntryMissing
{
	<#
		.SYNOPSIS
		GUI-scope forwarder to the module's internal Test-CDEntryMissing (True only when the path is certainly gone).
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param([AllowEmptyString()][AllowNull()][string]$Entry)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	try
	{
		$Mod = Get-Module ConfigureDefender
		if (-not $Mod) { return $false }
		return [bool](& $Mod { param($E) Test-CDEntryMissing $E } $Entry)
	}
	catch
	{
		Write-MyCatchAudit -Source 'GUI Test-CDEntryMissing forwarder: asking the module whether a stored path is missing' -ErrorRecord $_
		return $false   # doubt never marks an entry as missing
	}
}

function Test-CDBroadExclusionPath
{
	<#
		.SYNOPSIS
		GUI-scope forwarder to the module's internal Test-CDBroadExclusionPath (True for a broad exclusion: see that function for what is broad). -Kind is Path, Extension or Process.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param([AllowEmptyString()][AllowNull()][string]$Path, [ValidateSet('Path', 'Extension', 'Process', 'IpAddress')][string]$Kind = 'Path')

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	try
	{
		$Mod = Get-Module ConfigureDefender
		if (-not $Mod) { return $false }
		return [bool](& $Mod { param($P, $K) Test-CDBroadExclusionPath -Path $P -Kind $K } $Path $Kind)
	}
	catch
	{
		Write-MyCatchAudit -Source 'GUI Test-CDBroadExclusionPath forwarder: asking the module whether an exclusion path is broad' -ErrorRecord $_
		return $false
	}
}

function Test-CDAllowedApplicationPath
{
	<#
		.SYNOPSIS
		GUI-scope forwarder to the module's internal Test-CDAllowedApplicationPath (Verdict Ok / Reject / NeedsForce, plus Reason).
	#>
	[CmdletBinding()]
	[OutputType([PSCustomObject])]
	param([AllowEmptyString()][AllowNull()][string]$Path)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	try
	{
		$Mod = Get-Module ConfigureDefender
		if ($Mod) { return (& $Mod { param($P) Test-CDAllowedApplicationPath $P } $Path) }
	}
	catch
	{
		Write-MyCatchAudit -Source 'GUI Test-CDAllowedApplicationPath forwarder: asking the module to judge an allowed-application path' -ErrorRecord $_
	}
	return [PSCustomObject]@{ Verdict = 'NeedsForce'; Reason = 'The path could not be checked.' }
}

function Confirm-AllowedAppPath
{
	<#
		.SYNOPSIS
		Returns $true when an allowed-application path may be sent to Defender: valid, or not verifiable / not an executable and
		the user confirms. Otherwise shows why and returns $false.

		.DESCRIPTION
		Runs in the GUI session, which sees the user's mapped and removable drives (the elevated server does not). A refusal
		is shown in an OK box. A path that could not be verified, or an existing non-executable file, asks Yes / No with No as the
		default. The caller sends -Force with every path this function accepts.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param([AllowEmptyString()][string]$Path)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$V = Test-CDAllowedApplicationPath $Path
	if ($V.Verdict -eq 'Ok') { return $true }
	if ($V.Verdict -eq 'Reject')
	{
		[System.Windows.Forms.MessageBox]::Show("'$Path' cannot be added as an allowed application.`n`n$($V.Reason)", 'Invalid application', 'OK', 'Warning') | Out-Null
		return $false
	}
	$Answer = [System.Windows.Forms.MessageBox]::Show("$($V.Reason)`n`n'$Path'`n`nAdd it as an allowed application anyway?", 'Allowed application not verified', 'YesNo', 'Warning', 'Button2')
	return ($Answer -eq 'Yes')
}

# Traced with -Option 5, 6 or 7 only: formatter, builds the prompt text only.
function Get-CDRemoveMissingPrompt
{
	<#
		.SYNOPSIS
		The confirmation text for removing Missing allowed-application entries: the entries themselves, capped, plus what the removal does.
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Entries, [int]$MaxShown = 25)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	$Shown = @($Entries | Select-Object -First $MaxShown)
	$Text  = "Remove these $($Entries.Count) entries from the Controlled Folder Access allowed applications?`n`n" + ($Shown -join "`n")
	if ($Entries.Count -gt $Shown.Count) { $Text += "`n...and $($Entries.Count - $Shown.Count) more." }
	$Text + "`n`nOnly entries on a fixed local drive whose file is gone are listed. The files themselves are not touched. Entries on network, removable or detached drives are never listed."
}

# ---------------------------------------------------------------------------
# Busy cursor: one place for what every load handler used to repeat
# ---------------------------------------------------------------------------
# Handlers call Enter-GuiBusy first and Exit-GuiBusy in their finally block (the try/catch/finally stays in the handler, so a
# return inside it behaves exactly as before). Two handlers used to forget to reset the real cursor; now none can.

function Enter-GuiBusy
{
	<#
		.SYNOPSIS
		Shows the busy cursor and a status message, and lets the window repaint before the slow work starts.
	#>
	[CmdletBinding()]
	param([string]$Text = 'Loading...')

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$StatusLabel.Text   = $Text
	$Form.UseWaitCursor = $true
	[System.Windows.Forms.Application]::DoEvents()
}

function Exit-GuiBusy
{
	<#
		.SYNOPSIS
		Puts the cursor back: clears the form's busy flag AND resets the live cursor (clearing only the flag can leave it spinning).
	#>
	[CmdletBinding()]
	param()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Form.UseWaitCursor = $false
	[System.Windows.Forms.Cursor]::Current = [System.Windows.Forms.Cursors]::Default
}
# ---------------------------------------------------------------------------
# Requests to the elevated server: function calls only, never script text
# ---------------------------------------------------------------------------

function Copy-CDText
{
	<#
		.SYNOPSIS
		Puts text on the clipboard (retrying while another program holds it); returns True when it worked. Used by the status bar copy commands.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param([AllowEmptyString()][AllowNull()][string]$Text)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	if ([string]::IsNullOrEmpty($Text)) { return $false }
	try
	{
		# copy = $true keeps the text after the GUI closes; 5 tries, 100 ms apart, because the clipboard is often briefly locked.
		[System.Windows.Forms.Clipboard]::SetDataObject($Text, $true, 5, 100)
		return $true
	}
	catch
	{
		Write-MyCatchAudit -Source 'Copy-CDText: copying text to the clipboard' -ErrorRecord $_
		return $false
	}
}

function Test-CDRequestBusy
{
	<#
		.SYNOPSIS
		True while a request to the elevated server is in flight (Invoke-CDRequest pumps window messages while it waits, so a timer can fire then).
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param()

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	return [bool]$script:CDRequestBusy
}

function Grant-CDServerForeground
{
	<#
		.SYNOPSIS
		Lets the elevated server bring its confirmation dialog to the front (Windows foreground lock); returns True when the grant was made.

		.DESCRIPTION
		AllowSetForegroundWindow works only while THIS process holds the foreground, so it is called when a request starts (the user has
		just clicked in the GUI). It names the server process when its PID is in the response object (ServerPID), otherwise it allows any
		process (ASFW_ANY) - the right lasts until the user next gives input to another window or the server takes the foreground.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param([AllowNull()]$ServerPid)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	try
	{
		if (-not ('CDNative.Fg' -as [type]))
		{
			Add-Type -Namespace CDNative -Name Fg -MemberDefinition '[System.Runtime.InteropServices.DllImport("user32.dll")] public static extern bool AllowSetForegroundWindow(int pid);'
		}
		$Target = -1
		if ($null -ne $ServerPid -and [int]$ServerPid -gt 0) { $Target = [int]$ServerPid }
		return [bool][CDNative.Fg]::AllowSetForegroundWindow($Target)
	}
	catch
	{
		Write-MyCatchAudit -Source 'Grant-CDServerForeground: allowing the elevated server to take the foreground' -ErrorRecord $_
		return $false
	}
}

function Invoke-CDRequest
{
	<#
		.SYNOPSIS
		Sends one function-call request to the elevated server and returns the response object.

		.DESCRIPTION
		Every elevated action is a call to one of this module's own exported functions (listed in RequestPolicy.psd1): the request
		carries the function NAME and the parameters as data (NamedPipe 0.20 FunctionCall), so no value is ever parsed as PowerShell
		and nothing needs quoting. The function validates its own parameters on the server. The session's own request parameters
		are copied, so its stored Type is left alone.

		.PARAMETER SRP
		The session's request parameters (from Get-CDSRP).

		.PARAMETER Function
		Name of the module function to call.

		.PARAMETER Parameters
		Hashtable of parameter name -> value. Switch parameters are given as $true.

		.EXAMPLE
		$SRP.DataObject = Invoke-CDRequest -SRP $SRP -Function 'Set-CDExclusionPath' -Parameters @{ Path = $Val; Add = $true }
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)][System.Collections.IDictionary]$SRP,
		[Parameter(Mandatory)][ValidatePattern('^[A-Za-z][A-Za-z0-9\-]{0,127}$')][string]$Function,
		[hashtable]$Parameters = @{}
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	if ($script:CDRequestBusy) { throw 'Another request to the administrator session is still running. Wait for it to finish and try again.' }
	try
	{
		$Call = @{}
		foreach ($Key in $SRP.Keys) { $Call[$Key] = $SRP[$Key] }
		$Call['Type'] = 'FunctionCall'
		# The response object a previous request returned may not carry a Parameters member yet; Send-Request needs one.
		$DO = $Call['DataObject']
		if ($DO -is [System.Collections.IDictionary]) { $DO['Parameters'] = $Parameters }
		elseif ($null -ne $DO.PSObject.Properties['Parameters']) { $DO.Parameters = $Parameters }
		else { Add-Member -InputObject $DO -NotePropertyName 'Parameters' -NotePropertyValue $Parameters -Force }
		# In the GUI the send runs on a worker runspace while this thread keeps pumping messages, so the window stays responsive
		# (and repaints) while the elevated server waits for the user's answer to a confirmation dialog. Without a form (tests, scripts) it is a plain call.
		$NpMod = Get-Module NamedPipe
		$SendBody = { param($Fn, $CallArgs) $Fn | Send-Request @CallArgs }
		$SendCmd = Get-Command -Name Send-Request -ErrorAction SilentlyContinue
		# A stand-in Send-Request (tests) is not NamedPipe's: it cannot run on a worker, so it is called directly.
		if ($null -eq $Form -or $null -eq $NpMod -or $null -eq $SendCmd -or $SendCmd.ModuleName -ne 'NamedPipe') { return (& $SendBody $Function $Call) }
		# The form is disabled and the busy flag set BEFORE anything is pumped, so no click, double-click or timer can start a second
		# request on the same pipe while this one waits (a timer that finds the flag set retries later: Test-CDRequestBusy).
		$WasEnabled = $Form.Enabled
		$Worker = $null
		$Form.Enabled = $false
		$script:CDRequestBusy = $true
		try
		{
			# A GUI Yes / No box that has just closed hands the focus back to the main form asynchronously. Let that settle first, so it cannot
			# land on top of the server's dialog, then grant the server the foreground while this process still holds it.
			for ($Settle = 0; $Settle -lt 6; $Settle++) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 25 }
			[void](Grant-CDServerForeground ($Call['DataObject'].ServerPID))
			$Worker = [powershell]::Create()
			$null = $Worker.AddScript({ param($Np, $Body, $Fn, $CallArgs) Import-Module -Name $Np -ErrorAction Stop; & ([scriptblock]::Create($Body)) $Fn $CallArgs }).AddArgument((Join-Path $NpMod.ModuleBase 'NamedPipe.psd1')).AddArgument($SendBody.ToString()).AddArgument($Function).AddArgument($Call)
			$Async = $Worker.BeginInvoke()
			$Clock = [System.Diagnostics.Stopwatch]::StartNew()
			$Told  = $false
			while (-not $Async.IsCompleted)
			{
				[System.Windows.Forms.Application]::DoEvents()
				if (-not $Told -and $Clock.Elapsed.TotalSeconds -ge 2 -and $null -ne $StatusLabel)
				{
					$StatusLabel.Text = 'Waiting for the administrator session... if a confirmation dialog is open, answer it there (it times out and refuses after 60 seconds).'
					$Told = $true
				}
				Start-Sleep -Milliseconds 30
			}
			$Out = @($Worker.EndInvoke($Async))
			if ($Worker.HadErrors -and $Worker.Streams.Error.Count -gt 0) { throw $Worker.Streams.Error[0].Exception }
			if ($Out.Count -eq 1) { return $Out[0] }
			return $Out
		}
		finally
		{
			$Form.Enabled = $WasEnabled
			$script:CDRequestBusy = $false
			if ($Worker) { $Worker.Dispose() }
		}
	}
	catch
	{
		Write-MyCatchAudit -Source 'Invoke-CDRequest: sending a function-call request' -ErrorRecord $_
		throw
	}
}

# ---------------------------------------------------------------------------
# Status bar text helper
# ---------------------------------------------------------------------------

function Get-CDStatusKind
{
	<#
		.SYNOPSIS
		Classifies a status-bar message as 'Error' (red), 'Success' (green) or 'Neutral' (default colour).

		.DESCRIPTION
		Handlers assign plain text to the status label from over a hundred places, so the colour is decided from the text
		in one place (the label's TextChanged handler). Failures are tested first: 'Removed 3, 1 error(s).' is an error.
		Prompts and hints ('No items selected.', 'Select one event row.', 'Ready') stay neutral.
	#>
	param ([string]$Text)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ($Text -match '^(Error|NOT applied|NOT confirmed|Half-finished edit|Edit stopped|Result uncertain|Operation failed|Save failed|Open failed|Could not|Not added|Unknown|Logging not started|Log Allows|WARNING)' -or
		$Text -match ', [1-9]\d* error\(s\)' -or $Text -match 'could not be removed')
	{ return 'Error' }
	if ($Text -match '^(Set |Added |New entry added|Removed |Saved |Loaded |Showing |History:|SAC allow logging (ON|OFF|turned OFF|auto-off))' -or
		$Text -match '^\d+ .*\bset( to|\.)' -or $Text -match '\bloaded \(' -or $Text -match '^Threat Actions loaded' -or $Text -match '^[^:]+: \d+ of \d+ shown')
	{ return 'Success' }
	return 'Neutral'
}

function Get-CDRemoveSummary
{
	<#
		.SYNOPSIS
		The final status text after removing entries: how many went, how many did not, and why the first one failed.
	#>
	param ([int]$Removed, [string]$What = '', [string[]]$Failure = @())

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ($Failure.Count -eq 0) { return "Removed $Removed$What." }
	return "Removed $Removed$What, $($Failure.Count) error(s). First one: $($Failure[0])"
}

function Get-CDStatusSummary
{
	<#
		.SYNOPSIS
		Reduces a status message to one short line that is safe to show in the status bar.

		.DESCRIPTION
		A request that fails on the server returns the whole error history as text (thousands of characters over
		more than a hundred lines). Put in the status bar as it stands, that text made the auto-sizing status strip
		taller than the window and covered the entire GUI. Short single-line text is returned unchanged. Anything
		else is cut down to the text before the first line break, followed by the most useful 'Message :' line of
		the error dump (the last one that is not a wrapper such as 'Exception calling ...'), on one line and at most
		MaxLength characters.

		.PARAMETER Text
		The message as assigned to the status label.

		.PARAMETER MaxLength
		Text up to this length on a single line is returned unchanged. Default 220 characters.

		.PARAMETER ShortenTo
		Longest result when the text does have to be shortened. Default is MaxLength. The GUI passes a smaller value
		so that a hint can be appended without running off the right-hand edge of the window.
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param([AllowEmptyString()][AllowNull()][string]$Text, [int]$MaxLength = 220, [int]$ShortenTo = 0)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ([string]::IsNullOrEmpty($Text)) { return '' }
	if ($Text.Length -le $MaxLength -and $Text -notmatch "[\r\n]") { return $Text }
	if ($ShortenTo -le 0) { $ShortenTo = $MaxLength }

	$Lines  = @($Text -split "\r?\n")
	$Prefix = ($Lines[0]).Trim()

	$Cause = ''
	$Found = [regex]::Matches($Text, '(?ms)^\s*Message\s*:\s*(.*?)(?=^\s*(?:Command Path|Exception Type|Target Object|Full Error ID|Full Error Reason|Stack Trace|Line No\.|Offset|Line)\s*:|^\s*_{5,}|\z)')
	$Messages = @($Found | ForEach-Object { ($_.Groups[1].Value -replace '\s+', ' ').Trim() } | Where-Object { $_ } | Select-Object -Unique)
	# Drop a wrapper ('Exception calling "Invoke" with "0" argument(s): "<inner>"') when its inner text is another message in the list;
	# a wrapper whose inner text appears nowhere else is kept, so nothing is lost.
	$Messages = @($Messages | Where-Object {
			$M = $_
			if ($M -match '^Exception calling "[^"]*" with "\d+" argument\(s\): "(.*)"\.?$') { $Inner = $Matches[1].Trim(); -not @($Messages | Where-Object { $_ -ne $M -and $_.Trim() -eq $Inner }).Count }
			else { $true }
		})
	if ($Messages.Count -gt 0)
	{
		$Direct = @($Messages | Where-Object { $_ -notmatch '^Exception calling' })
		$Cause  = if ($Direct.Count -gt 0) { $Direct[-1] } else { $Messages[-1] }
	}
	else
	{
		$Next  = [string]($Lines | Select-Object -Skip 1 | Where-Object { $_.Trim() } | Select-Object -First 1)
		$Cause = ($Next -replace '\s+', ' ').Trim()
	}

	# A refusal can arrive twice (the server's own message and the pipe wrapper's copy of it): show it once.
	if ($Cause -and ($Cause -eq $Prefix -or $Prefix.Contains($Cause))) { $Cause = '' }
	elseif ($Cause -and $Cause.Contains($Prefix)) { $Prefix = '' }

	$Summary = (($Prefix, $Cause | Where-Object { $_ }) -join ' ').Trim()
	if ($Summary.Length -gt $ShortenTo) { $Summary = $Summary.Substring(0, $ShortenTo - 3) + '...' }
	$Summary
}

# Traced with -Option 5, 6 or 7 only: formatter fired by the status bar TextChanged event.
function Get-CDStatusDetail
{
	<#
		.SYNOPSIS
		Builds the hover text for a status message that had to be shortened: the caller's message and a numbered list
		of every error message in the dump.

		.DESCRIPTION
		The raw dump is hundreds of lines of stack traces, which as a tooltip would run off the screen. This keeps
		what is useful - each error's 'Message :' text, in order, one line each (cut at 400 characters), the whole
		thing capped at 3000 characters. The full dump is still printed to the console. Text with no 'Message :'
		lines is returned cut to 3000 characters.
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param([AllowEmptyString()][AllowNull()][string]$Text)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	if ([string]::IsNullOrEmpty($Text)) { return '' }
	$Lines  = @($Text -split "\r?\n")
	$Found  = [regex]::Matches($Text, '(?ms)^\s*Message\s*:\s*(.*?)(?=^\s*(?:Command Path|Exception Type|Target Object|Full Error ID|Full Error Reason|Stack Trace|Line No\.|Offset|Line)\s*:|^\s*_{5,}|\z)')
	$Messages = @($Found | ForEach-Object { ($_.Groups[1].Value -replace '\s+', ' ').Trim() } | Where-Object { $_ } | Select-Object -Unique)
	# Drop a wrapper ('Exception calling "Invoke" with "0" argument(s): "<inner>"') when its inner text is another message in the list;
	# a wrapper whose inner text appears nowhere else is kept, so nothing is lost.
	$Messages = @($Messages | Where-Object {
			$M = $_
			if ($M -match '^Exception calling "[^"]*" with "\d+" argument\(s\): "(.*)"\.?$') { $Inner = $Matches[1].Trim(); -not @($Messages | Where-Object { $_ -ne $M -and $_.Trim() -eq $Inner }).Count }
			else { $true }
		})

	if ($Messages.Count -eq 0)
	{
		if ($Text.Length -gt 3000) { return $Text.Substring(0, 3000) }
		return $Text
	}

	$Out = [System.Collections.Generic.List[string]]::new()
	$Head = ($Lines[0]).Trim()
	if ($Head) { $Out.Add($Head) }
	$Out.Add('Errors reported (full dump is in the console):')
	$N = 0
	foreach ($M in $Messages)
	{
		$N++
		$One = if ($M.Length -gt 400) { $M.Substring(0, 397) + '...' } else { $M }
		$Out.Add(('{0}. {1}' -f $N, $One))
	}
	$Detail = $Out -join "`r`n"
	if ($Detail.Length -gt 3000) { $Detail = $Detail.Substring(0, 2997) + '...' }
	$Detail
}

function Get-CDEntryKey
{
	<#
		.SYNOPSIS
		The comparison key of an exclusion path or process entry: trimmed, lower case, without trailing dots, spaces and slashes.

		.DESCRIPTION
		Windows ignores a trailing dot or backslash, so 'C:\Tools', 'C:\Tools\' and 'C:\Tools.' are one entry. A drive root keeps its slash.
		Used to recognise an edit that changes nothing.
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param([AllowEmptyString()][AllowNull()][string]$Entry)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	if ([string]::IsNullOrEmpty($Entry)) { return '' }
	$K = $Entry.Trim()
	while ($K.Length -gt 3 -and $K -match '[\\/. ]$') { $K = $K.Substring(0, $K.Length - 1) }
	return $K.ToLowerInvariant()
}

function Format-CDRequestFailure
{
	<#
		.SYNOPSIS
		Builds the status-bar text for a failed request, saying "nothing was changed" only when that is true.

		.DESCRIPTION
		A refusal ("Not changed:", "Not set:", "Not added:", "Not removed:", including one wrapped in an error dump) means Defender was
		never written to, so the text says nothing was changed. Anything else, "Not confirmed:" included, may have changed something, so
		the text says the result is uncertain and that the list shows what Defender reports now.

		.PARAMETER Message
		The error text from the request (DataObject.Error or an exception message).

		.PARAMETER What
		Short description of the request, for example "3 ASR rule(s)".
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param([AllowEmptyString()][AllowNull()][string]$Message, [string]$What = 'the request')

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Text = if ($null -eq $Message) { '' } else { $Message }
	$Flat = $Text -replace '\s+', ' '
	$Unconfirmed = $Flat -match 'Not confirmed:'
	$Refusal = (-not $Unconfirmed) -and ($Flat -match '(^|Message : |: ")\s*(Error: )?Not (added|removed|changed|set):')
	if ($Refusal) { return "NOT applied, nothing was changed ($What): $Text" }
	return "Result uncertain ($What): $Text The list shows what Defender reports now."
}

# ---------------------------------------------------------------------------
# Setting comparison helper
# ---------------------------------------------------------------------------

function Test-CDSettingMatch
{
	<#
		.SYNOPSIS
		True when a value read back from Defender equals the value that was asked for.

		.DESCRIPTION
		Booleans compare as booleans, integers and enums as integers, anything else as text. A value that cannot be
		compared counts as NOT a match, so an odd or missing value is reported as unconfirmed, never as success. (Set-CDSetting does the
		same check on the server side; the GUI repeats it on the re-read value so it never trusts what it typed.)
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param($Actual, $Wanted)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	try
	{
		if ($Wanted -is [bool])      { return ([bool]$Actual -eq $Wanted) }
		if ($Wanted -is [ValueType]) { return ([int64]$Actual -eq [int64]$Wanted) }
		return ([string]$Actual -eq [string]$Wanted)
	}
	catch { return $false }
}

# ---------------------------------------------------------------------------
# Path validation helper
# ---------------------------------------------------------------------------

function Test-ExclusionPath ([string]$Path)
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	# One rule for every entry point (typed, edited, or picked with Browse): Test-CDExclusionPath. This used to be a
	# third, different rule set that rejected UNC paths and '?' wildcards the typed-in route accepts, and it set the
	# status bar from inside a modal dialog where nobody could see it.
	if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
	$Path = $Path.Trim()

	if ($Path.Length -gt 32767)
	{
		[System.Windows.Forms.MessageBox]::Show("That path is too long (maximum 32767 characters):`n`n$Path", 'Path too long', 'OK', 'Warning') | Out-Null
		return $false
	}
	if (-not (Test-CDExclusionPath $Path))
	{
		[System.Windows.Forms.MessageBox]::Show("'$Path' is not a valid exclusion path.`n`nPath must be absolute and start with a drive letter (C:\), UNC path (\\server\share\), or a system-wide environment variable (%ProgramFiles%\). Do not use per-user variables such as %APPDATA%: Defender expands them as the SYSTEM account, not as you.`nInvalid characters: < > `" |", 'Invalid Path', 'OK', 'Warning') | Out-Null
		return $false
	}

	return $true
}

# ---------------------------------------------------------------------------
# Error logging helper (sanitizes console, logs details)
# ---------------------------------------------------------------------------

function Write-OperationError ([string]$Operation, [object]$ErrorInfo)
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
	$logPath = Join-Path $env:TEMP "ConfigureDefender-$(Get-Date -Format 'yyyyMMdd').log"

	$logMessage = "$timestamp | $Operation | $($ErrorInfo.Exception.Message) | $($ErrorInfo.InvocationInfo.ScriptName):$($ErrorInfo.InvocationInfo.ScriptLineNumber)"
	Add-Content -LiteralPath $logPath -Value $logMessage -ErrorAction SilentlyContinue

	$StatusLabel.Text = "Operation failed. Details are in $logPath"
}

# ---------------------------------------------------------------------------
# Dialog functions
# ---------------------------------------------------------------------------

function Show-ExclPathDialog ([string]$Title, [string]$Initial = '')
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Dlg                 = New-Object System.Windows.Forms.Form
	$Dlg.Text            = $Title
	$Dlg.Size            = New-Object System.Drawing.Size(580, 130)
	$Dlg.StartPosition   = 'CenterParent'
	$Dlg.FormBorderStyle = 'FixedDialog'
	$Dlg.MaximizeBox     = $false
	$Dlg.MinimizeBox     = $false

	$Lbl          = New-Object System.Windows.Forms.Label
	$Lbl.Text     = 'Path to exclude - wildcards allowed (e.g. C:\Temp\*.tmp):'
	$Lbl.Location = New-Object System.Drawing.Point(10, 10)
	$Lbl.Size     = New-Object System.Drawing.Size(545, 18)
	$Dlg.Controls.Add($Lbl)

	$Txt          = New-Object System.Windows.Forms.TextBox
	$Txt.Text     = $Initial
	$Txt.Location = New-Object System.Drawing.Point(10, 30)
	$Txt.Size     = New-Object System.Drawing.Size(340, 22)
	$Dlg.Controls.Add($Txt)

	$BtnFile          = New-Object System.Windows.Forms.Button
	$BtnFile.Text     = 'File...'
	$BtnFile.Location = New-Object System.Drawing.Point(355, 28)
	$BtnFile.Size     = New-Object System.Drawing.Size(55, 25)
	$BtnFile.Add_Click({
			$OFD        = New-Object System.Windows.Forms.OpenFileDialog
			$OFD.Title  = 'Select a file to exclude'
			$OFD.Filter = 'All files (*.*)|*.*'
			$OfdOk = $false; $OfdName = $null
			try { $OfdOk = ($OFD.ShowDialog() -eq 'OK'); $OfdName = $OFD.FileName } finally { $OFD.Dispose() }
			if ($OfdOk) {
				$FileName = $OfdName
				if (Test-ExclusionPath -Path $FileName) {
					$Txt.Text = $FileName
				}
			}
		})
	$Dlg.Controls.Add($BtnFile)

	$BtnFolder          = New-Object System.Windows.Forms.Button
	$BtnFolder.Text     = 'Folder...'
	$BtnFolder.Location = New-Object System.Drawing.Point(415, 28)
	$BtnFolder.Size     = New-Object System.Drawing.Size(60, 25)
	$BtnFolder.Add_Click({
			$FBD             = New-Object System.Windows.Forms.FolderBrowserDialog
			$FBD.Description = 'Select a folder to exclude'
			$FbdOk = $false; $FbdPath = $null
			try { $FbdOk = ($FBD.ShowDialog() -eq 'OK'); $FbdPath = $FBD.SelectedPath } finally { $FBD.Dispose() }
			if ($FbdOk) {
				$FolderPath = $FbdPath
				if (Test-ExclusionPath -Path $FolderPath) {
					$Txt.Text = $FolderPath
				}
			}
		})
	$Dlg.Controls.Add($BtnFolder)

	$BtnOK              = New-Object System.Windows.Forms.Button
	$BtnOK.Text         = 'OK'
	$BtnOK.DialogResult = 'OK'
	$BtnOK.Location     = New-Object System.Drawing.Point(380, 62)
	$BtnOK.Size         = New-Object System.Drawing.Size(70, 25)
	$Dlg.Controls.Add($BtnOK)
	$Dlg.AcceptButton   = $BtnOK

	$BtnCnl              = New-Object System.Windows.Forms.Button
	$BtnCnl.Text         = 'Cancel'
	$BtnCnl.DialogResult = 'Cancel'
	$BtnCnl.Location     = New-Object System.Drawing.Point(455, 62)
	$BtnCnl.Size         = New-Object System.Drawing.Size(70, 25)
	$Dlg.Controls.Add($BtnCnl)
	$Dlg.CancelButton    = $BtnCnl

	try
	{
		if ($Dlg.ShowDialog($Form) -eq 'OK' -and $Txt.Text.Trim())
		{ $Txt.Text.Trim() }
		else
		{ $null }
	}
	finally { $Dlg.Dispose() }
}

function Show-ExclProcessDialog ([string]$Title, [string]$Initial = '')
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Dlg                 = New-Object System.Windows.Forms.Form
	$Dlg.Text            = $Title
	$Dlg.Size            = New-Object System.Drawing.Size(640, 130)
	$Dlg.StartPosition   = 'CenterParent'
	$Dlg.FormBorderStyle = 'FixedDialog'
	$Dlg.MaximizeBox     = $false
	$Dlg.MinimizeBox     = $false

	$Lbl          = New-Object System.Windows.Forms.Label
	$Lbl.Text     = 'Process name or full path (e.g. notepad.exe or C:\App\app.exe):'
	$Lbl.Location = New-Object System.Drawing.Point(10, 10)
	$Lbl.Size     = New-Object System.Drawing.Size(605, 18)
	$Dlg.Controls.Add($Lbl)

	$Txt          = New-Object System.Windows.Forms.TextBox
	$Txt.Text     = $Initial
	$Txt.Location = New-Object System.Drawing.Point(10, 30)
	$Txt.Size     = New-Object System.Drawing.Size(360, 22)
	$Dlg.Controls.Add($Txt)

	$BtnBrowse          = New-Object System.Windows.Forms.Button
	$BtnBrowse.Text     = 'Browse...'
	$BtnBrowse.Location = New-Object System.Drawing.Point(375, 28)
	$BtnBrowse.Size     = New-Object System.Drawing.Size(70, 25)
	$BtnBrowse.Add_Click({
			$OFD        = New-Object System.Windows.Forms.OpenFileDialog
			$OFD.Title  = 'Select a process executable to exclude'
			$OFD.Filter = 'Executable files (*.exe)|*.exe|All files (*.*)|*.*'
			try { if ($OFD.ShowDialog() -eq 'OK') { $Txt.Text = $OFD.FileName } } finally { $OFD.Dispose() }
		})
	$Dlg.Controls.Add($BtnBrowse)

	$BtnRunning          = New-Object System.Windows.Forms.Button
	$BtnRunning.Text     = 'Running...'
	$BtnRunning.Location = New-Object System.Drawing.Point(450, 28)
	$BtnRunning.Size     = New-Object System.Drawing.Size(75, 25)
	$BtnRunning.Add_Click({
			$Picker                 = New-Object System.Windows.Forms.Form
			$Picker.Text            = 'Select Running Process'
			$Picker.Size            = New-Object System.Drawing.Size(340, 500)
			$Picker.StartPosition   = 'CenterParent'
			$Picker.FormBorderStyle = 'Sizable'
			$Picker.MinimumSize     = New-Object System.Drawing.Size(260, 300)

			$PnlTop          = New-Object System.Windows.Forms.Panel
			$PnlTop.Dock     = 'Top'
			$PnlTop.Height   = 32
			$PnlTop.Padding  = New-Object System.Windows.Forms.Padding(4, 4, 4, 0)

			$ProcFilter          = New-Object System.Windows.Forms.TextBox
			$ProcFilter.Dock     = 'Fill'
			$ProcFilter.Text     = ''
			$PnlTop.Controls.Add($ProcFilter)

			$LvPicker               = New-Object System.Windows.Forms.ListView
			$LvPicker.Dock          = 'Fill'
			$LvPicker.View          = 'Details'
			$LvPicker.FullRowSelect = $true
			$LvPicker.HeaderStyle   = 'None'
			$LvPicker.MultiSelect   = $false
			$LvPicker.Columns.Add('Process', -2) | Out-Null

			# Collect unique process names with .exe suffix
			$AllProcs = @(Get-Process | Select-Object -ExpandProperty Name -Unique | Sort-Object | ForEach-Object { "$($_).exe" })

			$ProcFilter.Add_TextChanged({
					$F = $ProcFilter.Text.Trim()
					$LvPicker.Items.Clear()
					$AllProcs | Where-Object { -not $F -or ([string]$_).IndexOf($F, [StringComparison]::OrdinalIgnoreCase) -ge 0 } | ForEach-Object {
						$LvPicker.Items.Add((New-Object System.Windows.Forms.ListViewItem($_))) | Out-Null
					}
					if ($LvPicker.Items.Count -gt 0) { $LvPicker.Columns[0].Width = -2 }
				})

			# Initial population
			$AllProcs | ForEach-Object { $LvPicker.Items.Add((New-Object System.Windows.Forms.ListViewItem($_))) | Out-Null }
			if ($LvPicker.Items.Count -gt 0) { $LvPicker.Columns[0].Width = -2 }

			$LvPicker.Add_DoubleClick({
					if ($LvPicker.SelectedItems.Count -gt 0)
					{ $Txt.Text = $LvPicker.SelectedItems[0].Text; $Picker.Close() }
				})

			$PnlBot         = New-Object System.Windows.Forms.Panel
			$PnlBot.Dock    = 'Bottom'
			$PnlBot.Height  = 35

			$BtnSel          = New-Object System.Windows.Forms.Button
			$BtnSel.Text     = 'Select'
			$BtnSel.Size     = New-Object System.Drawing.Size(75, 25)
			$BtnSel.Location = New-Object System.Drawing.Point(4, 5)
			$BtnSel.Add_Click({
					if ($LvPicker.SelectedItems.Count -gt 0)
					{ $Txt.Text = $LvPicker.SelectedItems[0].Text; $Picker.Close() }
				})
			$PnlBot.Controls.Add($BtnSel)

			# Fill must be added first so WinForms lays out Top/Bottom panels before expanding Fill
			$Picker.Controls.Add($LvPicker)
			$Picker.Controls.Add($PnlTop)
			$Picker.Controls.Add($PnlBot)

			try { $Picker.ShowDialog($Dlg) | Out-Null } finally { $Picker.Dispose() }
		})
	$Dlg.Controls.Add($BtnRunning)

	$BtnOK              = New-Object System.Windows.Forms.Button
	$BtnOK.Text         = 'OK'
	$BtnOK.DialogResult = 'OK'
	$BtnOK.Location     = New-Object System.Drawing.Point(450, 62)
	$BtnOK.Size         = New-Object System.Drawing.Size(70, 25)
	$Dlg.Controls.Add($BtnOK)
	$Dlg.AcceptButton   = $BtnOK

	$BtnCnl              = New-Object System.Windows.Forms.Button
	$BtnCnl.Text         = 'Cancel'
	$BtnCnl.DialogResult = 'Cancel'
	$BtnCnl.Location     = New-Object System.Drawing.Point(525, 62)
	$BtnCnl.Size         = New-Object System.Drawing.Size(75, 25)
	$Dlg.Controls.Add($BtnCnl)
	$Dlg.CancelButton    = $BtnCnl

	try { if ($Dlg.ShowDialog($Form) -eq 'OK' -and $Txt.Text.Trim()) { $Txt.Text.Trim() } else { $null } } finally { $Dlg.Dispose() }
}

function Show-SimpleTextDialog ([string]$Title, [string]$LabelText, [string]$Initial = '')
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Dlg                 = New-Object System.Windows.Forms.Form
	$Dlg.Text            = $Title
	$Dlg.Size            = New-Object System.Drawing.Size(480, 125)
	$Dlg.StartPosition   = 'CenterParent'
	$Dlg.FormBorderStyle = 'FixedDialog'
	$Dlg.MaximizeBox     = $false
	$Dlg.MinimizeBox     = $false

	$Lbl          = New-Object System.Windows.Forms.Label
	$Lbl.Text     = $LabelText
	$Lbl.Location = New-Object System.Drawing.Point(10, 10)
	$Lbl.Size     = New-Object System.Drawing.Size(450, 18)
	$Dlg.Controls.Add($Lbl)

	$Txt          = New-Object System.Windows.Forms.TextBox
	$Txt.Text     = $Initial
	$Txt.Location = New-Object System.Drawing.Point(10, 30)
	$Txt.Size     = New-Object System.Drawing.Size(450, 22)
	$Dlg.Controls.Add($Txt)

	$BtnOK              = New-Object System.Windows.Forms.Button
	$BtnOK.Text         = 'OK'
	$BtnOK.DialogResult = 'OK'
	$BtnOK.Location     = New-Object System.Drawing.Point(295, 58)
	$BtnOK.Size         = New-Object System.Drawing.Size(70, 25)
	$Dlg.Controls.Add($BtnOK)
	$Dlg.AcceptButton   = $BtnOK

	$BtnCnl              = New-Object System.Windows.Forms.Button
	$BtnCnl.Text         = 'Cancel'
	$BtnCnl.DialogResult = 'Cancel'
	$BtnCnl.Location     = New-Object System.Drawing.Point(370, 58)
	$BtnCnl.Size         = New-Object System.Drawing.Size(70, 25)
	$Dlg.Controls.Add($BtnCnl)
	$Dlg.CancelButton    = $BtnCnl

	try { if ($Dlg.ShowDialog($Form) -eq 'OK' -and $Txt.Text.Trim()) { $Txt.Text.Trim() } else { $null } } finally { $Dlg.Dispose() }
}

# ---------------------------------------------------------------------------
# Validation functions
# ---------------------------------------------------------------------------

function Test-CDExclusionProcess ([string]$Value)
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
	# Disallowed characters (wildcards * and ? are permitted by Defender)
	if ($Value -match '[<>"|]') { return $false }
	# Colon only valid as drive separator at position 1
	$ColonIdx = $Value.IndexOf(':')
	if ($ColonIdx -eq 0 -or $ColonIdx -gt 1) { return $false }
	if ($ColonIdx -eq 1 -and $Value[0] -notmatch '[A-Za-z]') { return $false }
	# If it contains a backslash it must be an absolute path (drive or UNC)
	if ($Value.Contains('\'))
	{ return ($Value -match '^[A-Za-z]:\\' -or $Value -match '^\\\\') }
	# Bare process name - no forward slashes
	return (-not $Value.Contains('/'))
}

function Test-CDExclusionExtension ([string]$Value)
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
	# Optional leading dot then only valid extension characters - no path chars, wildcards, or spaces
	return ($Value -match '^\.?[^\s\\/:*?"<>|]+$')
}

function Test-CDExclusionPath ([string]$Value)
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	if ([string]::IsNullOrWhiteSpace($Value)) { return $false }
	# Disallowed characters (wildcards * and ? are permitted by Defender)
	if ($Value -match '[<>"|]') { return $false }
	# Colon is only valid as drive separator (must be exactly at position 1)
	$ColonIdx = $Value.IndexOf(':')
	if ($ColonIdx -gt 1) { return $false }          # colon after position 1
	if ($ColonIdx -eq 0) { return $false }           # leading colon
	if ($ColonIdx -eq 1 -and $Value[0] -notmatch '[A-Za-z]') { return $false }
	# Must be absolute: drive-letter path, UNC, or %EnvVar% prefix
	return ($Value -match '^[A-Za-z]:\\' -or $Value -match '^\\\\' -or $Value -match '^%[^%]+%\\')
}

function Test-CDIPAddress ([string]$Value)
{
	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	# Plain IPv4 or IPv6
	$Addr = $null
	if ([System.Net.IPAddress]::TryParse($Value, [ref]$Addr)) { return $true }
	# CIDR notation: x.x.x.x/n or ipv6addr/n
	if ($Value -match '^(.+)/(\d+)$')
	{
		$IpPart    = $Matches[1]
		$PrefixLen = [int]$Matches[2]
		if ([System.Net.IPAddress]::TryParse($IpPart, [ref]$Addr))
		{
			$MaxPrefix = if ($Addr.AddressFamily -eq 'InterNetwork') { 32 } else { 128 }
			return ($PrefixLen -ge 0 -and $PrefixLen -le $MaxPrefix)
		}
	}
	return $false
}
# ---------------------------------------------------------------------------
# Exclusions tab: one table describes every category (ASR / Paths / Extensions / Processes / IPs)
# ---------------------------------------------------------------------------
# The tab used to carry five copies of the same view, refresh, add, edit and remove code. Everything that differs between the
# categories is a row here; the logic below it is written once. Kind picks the dialog and the validator.
$script:ExclTypes = [ordered]@{
	ASR  = @{ Button = 'ASR';        Tip = 'Show ASR-specific exclusions';        Label = 'ASR Exclusions';       Column = 'ASR Exclusion'; Get = 'Get-CDASRExclusion';       Set = 'Set-CDASRExclusion';       Param = 'Path';      Kind = 'Path';      AddTitle = 'Add ASR Exclusion';            EditTitle = 'Edit ASR Exclusion' }
	Path = @{ Button = 'Paths';      Tip = 'Show path exclusions';                Label = 'Exclusion Paths';      Column = 'Path';          Get = 'Get-CDExclusionPath';      Set = 'Set-CDExclusionPath';      Param = 'Path';      Kind = 'Path';      AddTitle = 'Add Exclusion Path';           EditTitle = 'Edit Exclusion Path' }
	Ext  = @{ Button = 'Extensions'; Tip = 'Show file extension exclusions';      Label = 'Exclusion Extensions'; Column = 'Extension';     Get = 'Get-CDExclusionExtension'; Set = 'Set-CDExclusionExtension'; Param = 'Extension'; Kind = 'Extension'; AddTitle = 'Add Exclusion Extension';      EditTitle = 'Edit Exclusion Extension'; Prompt = 'File extension to exclude (e.g. .tmp or tmp):' }
	Proc = @{ Button = 'Processes';  Tip = 'Show process exclusions';             Label = 'Exclusion Processes';  Column = 'Process';       Get = 'Get-CDExclusionProcess';   Set = 'Set-CDExclusionProcess';   Param = 'Process';   Kind = 'Process';   AddTitle = 'Add Exclusion Process';        EditTitle = 'Edit Exclusion Process' }
	IP   = @{ Button = 'IPs';        Tip = 'Show IP address exclusions';          Label = 'Exclusion IPs';        Column = 'IP Address';    Get = 'Get-CDExclusionIpAddress'; Set = 'Set-CDExclusionIpAddress'; Param = 'IpAddress'; Kind = 'IP';        AddTitle = 'Add Exclusion IP Address';     EditTitle = 'Edit Exclusion IP Address'; Prompt = 'IP address to exclude (IPv4 or IPv6):' }
}

# Traced with -Option 5, 6 or 7 only: formatter, builds the request once per entry (a multi-remove calls it for each one).
function Get-ExclRequest
{
	<#
		.SYNOPSIS
		Builds the function-call request (Function and Parameters, ready to splat into Invoke-CDRequest) that adds or removes one exclusion entry.

		.DESCRIPTION
		The value travels as data. A value with a control character is refused here, before anything is sent; the server function checks it again.
	#>
	[CmdletBinding()]
	[OutputType([hashtable])]
	param
	(
		[Parameter(Mandatory)][ValidateScript({ $script:ExclTypes.Contains($_) })][string]$Category,
		[Parameter(Mandatory)][string]$Value,
		[Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Verb,
		[switch]$AllowBroad
	)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }
	try
	{
		if ($Value -match '[\x00-\x1F]') { throw 'The value contains control characters and cannot be sent to the elevated server.' }
		$Type = $script:ExclTypes[$Category]
		$Params = @{ ([string]$Type.Param) = $Value; ([string]$Verb) = $true }
		# -AllowBroad means the caller has had the user confirm (Confirm-ExclValue); it is sent only when the value really is broad. The server refuses a broad Add without it.
		if ($AllowBroad -and $Verb -eq 'Add' -and $Type.Kind -in 'Path', 'Extension', 'Process', 'IP' -and (Test-CDBroadExclusionPath -Path $Value -Kind $(if ($Type.Kind -eq 'IP') { 'IpAddress' } else { $Type.Kind }))) { $Params['AllowBroad'] = $true }
		@{ Function = $Type.Set; Parameters = $Params }
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-ExclRequest: building an exclusion request' -ErrorRecord $_
		throw
	}
}

# Traced with -Option 5, 6 or 7 only: runs on every filter keystroke (high-frequency UI event).
function Get-ExclFiltered
{
	<#
		.SYNOPSIS
		The entries whose text contains the typed filter, compared literally and ignoring case.
	#>
	[CmdletBinding()]
	param($Items, [AllowEmptyString()][string]$Filter)

	If ((4 -band ($env:MyFunctionTraceEnabled -as [Int])) -and (Get-Command -Name Write-MyFunctionTrace -ErrorAction SilentlyContinue)) { Write-MyFunctionTrace }


	if (-not $Filter) { return $Items }
	@($Items | Where-Object { ([string]$_).IndexOf($Filter, [System.StringComparison]::OrdinalIgnoreCase) -ge 0 })
}

function Get-ExclValidation
{
	<#
		.SYNOPSIS
		$null when the value is acceptable for the category; otherwise an object with the Title and Message to show.
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)][ValidateScript({ $script:ExclTypes.Contains($_) })][string]$Category,
		[AllowEmptyString()][string]$Value
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	switch ($script:ExclTypes[$Category].Kind)
	{
		'Path'
		{
			if (-not (Test-CDExclusionPath $Value))
			{ return [PSCustomObject]@{ Title = 'Invalid Path'; Message = "'$Value' is not a valid exclusion path.`n`nPath must be absolute and start with a drive letter (C:\), UNC path (\\server\share\), or a system-wide environment variable (%ProgramFiles%\). Do not use per-user variables such as %APPDATA%: Defender expands them as the SYSTEM account, not as you.`nInvalid characters: < > `" |" } }
		}
		'Process'
		{
			if (-not (Test-CDExclusionProcess $Value))
			{ return [PSCustomObject]@{ Title = 'Invalid Process'; Message = "'$Value' is not a valid process exclusion.`n`nEnter a bare process name (e.g. app.exe) or an absolute path (e.g. C:\Folder\app.exe or \\server\share\app.exe).`nInvalid characters: < > `" |" } }
		}
		'Extension'
		{
			if (-not (Test-CDExclusionExtension $Value))
			{ return [PSCustomObject]@{ Title = 'Invalid Extension'; Message = "'$Value' is not a valid file extension.`n`nEnter an extension with or without a leading dot (e.g. tmp or .tmp). No spaces, wildcards, or path characters." } }
		}
		'IP'
		{
			if (-not (Test-CDIPAddress $Value))
			{ return [PSCustomObject]@{ Title = 'Invalid IP Address'; Message = "'$Value' is not a valid IP address or CIDR range (e.g. 192.168.1.1 or 10.0.0.0/8)." } }
		}
	}
	return $null
}

function Confirm-ExclValue
{
	<#
		.SYNOPSIS
		True when the value is valid for the category (and, for a BROAD path, the user confirms it); otherwise shows why in a
		message box and returns False.

		.DESCRIPTION
		A path, extension or process value that is BROAD (Test-CDBroadExclusionPath) is valid but asks
		a Yes / No question first, defaulting to No.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param([Parameter(Mandatory)][string]$Category, [AllowEmptyString()][string]$Value)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Problem = Get-ExclValidation -Category $Category -Value $Value
	if ($null -ne $Problem)
	{
		[System.Windows.Forms.MessageBox]::Show($Problem.Message, $Problem.Title, 'OK', 'Warning') | Out-Null
		return $false
	}
	$Kind = [string]$script:ExclTypes[$Category].Kind
	$BroadKind = if ($Kind -eq 'IP') { 'IpAddress' } else { $Kind }
	if ($Kind -in 'Path', 'Extension', 'Process', 'IP' -and (Test-CDBroadExclusionPath -Path $Value -Kind $BroadKind))
	{
		$Answer = [System.Windows.Forms.MessageBox]::Show(
			"'$Value' is a BROAD exclusion (a whole drive or share, a core system folder, a wide wildcard, an executable or script file type, a general interpreter, or a very wide IP range). It would exempt a large part of the system from Defender scanning.`n`nAdd this broad exclusion anyway?",
			'Broad exclusion', 'YesNo', 'Warning', 'Button2')
		return ($Answer -eq 'Yes')
	}
	return $true
}

function Show-ExclDialog
{
	<#
		.SYNOPSIS
		Shows the add or edit dialog that suits the category and returns what was typed ($null if cancelled).
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)][string]$Category,
		[Parameter(Mandatory)][ValidateSet('Add', 'Edit')][string]$Mode,
		[string]$Initial = ''
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }
	$Type  = $script:ExclTypes[$Category]
	$Title = if ($Mode -eq 'Edit') { $Type.EditTitle } else { $Type.AddTitle }
	switch ($Type.Kind)
	{
		'Path'    { Show-ExclPathDialog $Title $Initial }
		'Process' { Show-ExclProcessDialog $Title $Initial }
		default   { Show-SimpleTextDialog $Title $Type.Prompt $Initial }
	}
}

#endregion
