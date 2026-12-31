#requires -Version 5.0
Function Set-CDExclusionProcess
{
	<#
		.SYNOPSIS
		Adds or removes a process exclusion from Defender scanning.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4002 (process exclusion added or removed)) with the names or paths involved, never a secret.
		Process exclusions exempt a named process from all Defender real-time scanning.
		The value can be a process name (e.g. 'myapp.exe') or a full path.
		A general interpreter or shell (powershell.exe, pwsh.exe, cmd.exe, wscript.exe, ...; see Test-CDBroadExclusionPath), by name or by any path, is BROAD and is refused on Add unless -AllowBroad is given.

		.PARAMETER Process
		The process name or full path to add or remove.

		.PARAMETER Add
		Add the process to the exclusion list.

		.PARAMETER Remove
		Remove the process from the exclusion list.

		.PARAMETER AllowBroad
		Add even when the entry is BROAD (see Test-CDBroadExclusionPath). Without it a broad entry is refused. With it the elevated process asks Yes / No itself (default No; declined or timed out = refused). Add only: not valid with -Remove.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDExclusionProcess writes a process exclusion - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Add')]
	param
	(
		[Parameter(Mandatory)]
		[ValidatePattern('^[^\x00-\x1F]{1,32767}\z')]
		[string]$Process,

		[Parameter(ParameterSetName = 'Add')]
		[switch]$Add,

		[Parameter(ParameterSetName = 'Remove')]
		[switch]$Remove,

		[Parameter(ParameterSetName = 'Add')]
		[switch]$AllowBroad
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Verb  = 'added'
	$Broad = $false
	try
	{
		Assert-CDSwitchTrue -Bound $PSBoundParameters -Name 'Add', 'Remove'
		switch ($PSCmdlet.ParameterSetName)
		{
			'Add'
			{
				$Broad = Assert-CDExclusionPath -Path $Process -Kind Process -AllowBroad:$AllowBroad
				if ($Broad) { Write-Warning "Broad exclusion: process '$Process' is a general interpreter or shell, or contains a wildcard." }
				Add-MpPreference -ExclusionProcess $Process
				Confirm-CDChange -Description "process exclusion '$Process' added" -Check { Test-CDPreferenceEntry -Property ExclusionProcess -Value $Process -Present $true }
			}
			'Remove'
			{
				$Verb = 'removed'
				Remove-MpPreference -ExclusionProcess $Process
				Confirm-CDChange -Description "process exclusion '$Process' removed" -Check { Test-CDPreferenceEntry -Property ExclusionProcess -Value $Process -Present $false }
			}
		}
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4002 -Subject ("process exclusion {0}: {1}" -f $Verb, $Process) -ErrorMessage $_.Exception.Message)
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDExclusionProcess: writing process exclusion' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4002 -Message ("Defender process exclusion {0}: {1}{2}" -f $Verb, $Process, $(if ($Broad) { ' (BROAD)' } else { '' }))
}
