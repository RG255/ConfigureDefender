#requires -Version 5.0
Function Set-CDExclusionPath
{
	<#
		.SYNOPSIS
		Adds or removes a file/folder path exclusion from Defender scanning.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Wildcards are supported (e.g. C:\Temp\*.tmp). UNC paths (\\server\share\...) are allowed.
		The path is validated when it is ADDED only: Remove must always work, so an entry that is already in the list
		(a UNC path, or something another tool added) can still be taken out. The length limit is the Windows extended-path
		maximum (32767 characters), so a long entry that is already in the list can be added again.

		A BROAD path (a drive or share root, a core system folder on any drive, a wide wildcard - see Test-CDBroadExclusionPath) is
		REFUSED on Add unless -AllowBroad is given; with it the path is added with a warning and the Application event log entry says BROAD.

		Every successful add or remove writes an Application event log entry (source ConfigureDefender, event 4002) with the path.

		.PARAMETER Path
		The file, folder, or wildcard path to add or remove.

		.PARAMETER Add
		Add the path to the exclusion list.

		.PARAMETER Remove
		Remove the path from the exclusion list.

		.PARAMETER AllowBroad
		Add even when the entry is BROAD (see Test-CDBroadExclusionPath). Without it a broad entry is refused. With it the elevated process asks Yes / No itself (default No; declined or timed out = refused). Add only: not valid with -Remove.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDExclusionPath writes a path exclusion - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Add')]
	param
	(
		[Parameter(Mandatory)]
		[ValidateNotNullOrEmpty()]
		[ValidatePattern('^[^\x00-\x1F]{1,32767}\z')]
		[string]$Path,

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
				$Broad = Assert-CDExclusionPath -Path $Path -Kind Path -AllowBroad:$AllowBroad
				if ($Broad) { Write-Warning "Broad exclusion: '$Path' covers a whole drive or a core system folder." }
				Add-MpPreference -ExclusionPath $Path
				Confirm-CDChange -Description "exclusion path '$Path' added" -Check { Test-CDPreferenceEntry -Property ExclusionPath -Value $Path -Present $true }
			}
			'Remove'
			{
				$Verb = 'removed'
				Remove-MpPreference -ExclusionPath $Path
				Confirm-CDChange -Description "exclusion path '$Path' removed" -Check { Test-CDPreferenceEntry -Property ExclusionPath -Value $Path -Present $false }
			}
		}
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4002 -Subject ("path exclusion {0}: {1}" -f $Verb, $Path) -ErrorMessage $_.Exception.Message)
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDExclusionPath: writing path exclusion' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4002 -Message ("Defender path exclusion {0}: {1}{2}" -f $Verb, $Path, $(if ($Broad) { ' (BROAD path)' } else { '' }))
}
