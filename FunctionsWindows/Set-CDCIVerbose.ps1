#requires -Version 5.0
Function Set-CDCIVerbose
{
	<#
		.SYNOPSIS
		Enables or disables the Microsoft-Windows-CodeIntegrity/Verbose channel (SAC allow logging) and
		manages a self-deleting watchdog scheduled task that guarantees it is turned off again.

		.DESCRIPTION
		Smart App Control records BLOCKS in the Operational log but successful ALLOW decisions only in
		the CodeIntegrity/Verbose channel - a high-volume Debug channel disabled by default. Toggling a
		channel modifies event-log configuration and requires elevation, so this runs on the elevated
		NamedPipe server. Reading the captured allows afterwards does NOT need elevation.

		Uses the in-process EventLogConfiguration API (Get-WinEvent -ListLog + SaveChanges), NOT
		wevtutil.exe: the elevated pipe server has no console and launching an external process there
		can deadlock and hang the GUI.

		The enable/disable flag is saved on its OWN SaveChanges - a Debug channel rejects the flag combined
		with size/mode changes ("The parameter is incorrect"). Widening to 128 MB (the channel keeps its
		manifest LogMode = Retain and rejects Circular, so it STOPS when full - hence the large cap) is
		done as separate, best-effort saves; if the channel rejects them the default 1 MB stands and
		logging still works. On enable a watchdog scheduled task
		(runs as SYSTEM, registered BEFORE the channel is switched on, and removed again if the switch-on fails)
		disables the channel again then self-deletes - always with an
		AtStartup trigger (so a reboot turns it off even after a GUI crash), plus a timed trigger when
		-WatchdogMinutes is given. On disable the default cap is restored and the watchdog removed.

		.PARAMETER Disable
		Disable the channel, restore the default cap, and remove the watchdog. Omit to enable.

		.PARAMETER WatchdogMinutes
		When enabling, also auto-disable this many minutes from now (in addition to the always-present
		next-reboot safety). 0 = reboot-only safety (stays on until manually stopped).

		.OUTPUTS
		PSCustomObject with Channel, Enabled, MaxSizeMB and Watchdog.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Toggles a single event-log channel via the GUI toggle / pipe; no per-item confirmation applies.')]
	[CmdletBinding()]
	param
	(
		[switch]$Disable,

		[ValidateRange(0, 1440)]
		[int]$WatchdogMinutes = 0
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Channel      = 'Microsoft-Windows-CodeIntegrity/Verbose'
	$TaskName     = 'ConfigureDefender-SACVerboseWatchdog'
	$DefaultBytes = 1052672

	if ($Disable)
	{
		# Critical: disable the channel (its own SaveChanges). Genuinely fatal to the caller if it
		# fails, so catch-audit for visibility and rethrow to preserve the existing fail-loud contract.
		try
		{
			$Log = Get-WinEvent -ListLog $Channel -ErrorAction Stop
			$Log.IsEnabled = $false
			$Log.SaveChanges()
		}
		catch
		{
			Write-MyCatchAudit -Source 'Set-CDCIVerbose (-Disable): disable channel' -ErrorRecord $_
			throw
		}
		# Best-effort: restore the default cap / mode while disabled (separate saves).
		try { $C = Get-WinEvent -ListLog $Channel -ErrorAction Stop; $C.MaximumSizeInBytes = $DefaultBytes; $C.SaveChanges() } catch { Write-MyCatchAudit -Source 'Set-CDCIVerbose (-Disable): restore default MaximumSizeInBytes' -ErrorRecord $_ }
		try { $C = Get-WinEvent -ListLog $Channel -ErrorAction Stop; $C.LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Retain; $C.SaveChanges() } catch { If ($_.Exception.Message -notmatch 'The parameter is incorrect') { Write-MyCatchAudit -Source 'Set-CDCIVerbose (-Disable): restore default LogMode' -ErrorRecord $_ } }   # same known refusal (the mode is already Retain); only an unexpected failure is worth recording
		try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch { Write-MyCatchAudit -Source 'Set-CDCIVerbose (-Disable): unregister watchdog task' -ErrorRecord $_ }
		# The unregister is silent, so check the task is really gone; a task left behind would switch the channel off again at the next start.
		$WatchdogLeft = $false
		try { $WatchdogLeft = [bool](Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) } catch { Write-MyCatchAudit -Source 'Set-CDCIVerbose (-Disable): checking the watchdog task is gone' -ErrorRecord $_ }
		if ($WatchdogLeft) { Write-Warning "The watchdog scheduled task $TaskName could not be removed. Remove it elsewhere (Task Scheduler, as administrator)." }
	}
	else
	{
		# Best-effort: widen to 128 MB so a long session does not fill up (this Debug channel keeps its
		# manifest LogMode = Retain and rejects Circular, so it STOPS when full - hence the large cap).
		# Circular is still attempted in case a future build allows it. Separate saves, each on its own;
		# a rejected size/mode change just leaves the 1 MB default and logging still works.
		try { $C = Get-WinEvent -ListLog $Channel -ErrorAction Stop; $C.MaximumSizeInBytes = 134217728; $C.SaveChanges() } catch { Write-MyCatchAudit -Source 'Set-CDCIVerbose (enable): widen MaximumSizeInBytes to 128MB' -ErrorRecord $_ }
		try { $C = Get-WinEvent -ListLog $Channel -ErrorAction Stop; $C.LogMode = [System.Diagnostics.Eventing.Reader.EventLogMode]::Circular; $C.SaveChanges() } catch { If ($_.Exception.Message -notmatch 'The parameter is incorrect') { Write-MyCatchAudit -Source 'Set-CDCIVerbose (enable): set LogMode Circular' -ErrorRecord $_ } }   # this channel is Retain-only and ALWAYS refuses Circular; only an unexpected failure is worth recording

		# Critical: register the watchdog BEFORE the channel is switched on, so the channel is never on with no safety
		# net: if registering fails nothing has been enabled yet. AtStartup always, plus a timed trigger when requested.
		# The action disables the channel again and deletes the task; it runs even if the GUI is killed, and names every
		# program by its full System32 path rather than searching PATH as SYSTEM.
		try
		{
			Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
			$Sys32 = Join-Path -Path $env:SystemRoot -ChildPath 'System32'
			$WdCmd = "& '$Sys32\wevtutil.exe' sl '$Channel' /e:false; & '$Sys32\schtasks.exe' /delete /tn '$TaskName' /f"
			$Act   = New-ScheduledTaskAction -Execute "$Sys32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -WindowStyle Hidden -Command "{0}"' -f $WdCmd)
			$Trg   = @(New-ScheduledTaskTrigger -AtStartup)
			if ($WatchdogMinutes -gt 0) { $Trg += New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($WatchdogMinutes) }
			$Prn   = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
			# Run on battery and catch up a missed start, otherwise the safety net can silently not run on a laptop.
			$Set   = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
			$null  = Register-ScheduledTask -TaskName $TaskName -Action $Act -Trigger $Trg -Principal $Prn -Settings $Set -Force
		}
		catch
		{
			Write-MyCatchAudit -Source 'Set-CDCIVerbose (enable): register watchdog scheduled task' -ErrorRecord $_
			throw
		}

		# Critical: enable the channel (its own SaveChanges). Same fail-loud-but-audited treatment as the -Disable branch
		# above; if it fails the watchdog just registered has nothing to guard, so it is removed again.
		try
		{
			$On = Get-WinEvent -ListLog $Channel -ErrorAction Stop
			$On.IsEnabled = $true
			$On.SaveChanges()
		}
		catch
		{
			Write-MyCatchAudit -Source 'Set-CDCIVerbose (enable): enable channel' -ErrorRecord $_
			try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch { Write-MyCatchAudit -Source 'Set-CDCIVerbose (enable): remove watchdog after the channel failed to enable' -ErrorRecord $_ }
			throw
		}
	}

	Write-CDAuditEvent -EventId 4009 -Message ("Smart App Control allow logging (Code Integrity verbose channel) {0}{1}" -f $(if ($Disable) { 'disabled' } else { 'enabled' }), $(if (-not $Disable -and $WatchdogMinutes -gt 0) { " (auto-off in $WatchdogMinutes minutes and at next start)" } elseif (-not $Disable) { ' (auto-off at next start)' } else { '' }))

	try
	{
		$Now = Get-WinEvent -ListLog $Channel -ErrorAction SilentlyContinue
		[PSCustomObject]@{
			Channel   = $Channel
			Enabled   = [bool]($Now.IsEnabled)
			MaxSizeMB = if ($Now) { [math]::Round($Now.MaximumSizeInBytes / 1MB, 0) } else { 0 }
			Watchdog  = if ($Disable -and $WatchdogLeft) { 'NOT removed' } elseif ($Disable) { 'removed' } elseif ($WatchdogMinutes -gt 0) { "reboot + $WatchdogMinutes min" } else { 'reboot only' }
		}
	}
	catch
	{
		Write-MyCatchAudit -Source 'Set-CDCIVerbose: building result object' -ErrorRecord $_
		throw
	}
}
