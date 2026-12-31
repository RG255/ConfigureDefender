#requires -Version 5.0
Function Set-CDExclusionExtension
{
	<#
		.SYNOPSIS
		Adds or removes a file extension exclusion from Defender scanning.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4002 (extension exclusion added or removed)) with the names or paths involved, never a secret.
		Specify the extension with or without a leading dot (e.g. 'tmp' or '.tmp').
		An executable or script file type (exe, dll, ps1, js, msi, ...; see Test-CDBroadExclusionPath) is BROAD and is refused on Add unless -AllowBroad is given.

		.PARAMETER Extension
		The file extension to add or remove.

		.PARAMETER Add
		Add the extension to the exclusion list.

		.PARAMETER Remove
		Remove the extension from the exclusion list.

		.PARAMETER AllowBroad
		Add even when the entry is BROAD (see Test-CDBroadExclusionPath). Without it a broad entry is refused. With it the elevated process asks Yes / No itself (default No; declined or timed out = refused). Add only: not valid with -Remove.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDExclusionExtension writes a file-extension exclusion - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Add')]
	param
	(
		[Parameter(Mandatory)]
		[ValidatePattern('^[^\x00-\x1F]{1,255}\z')]
		[string]$Extension,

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
				$Broad = Assert-CDExclusionPath -Path $Extension -Kind Extension -AllowBroad:$AllowBroad
				if ($Broad) { Write-Warning "Broad exclusion: extension '$Extension' covers every file of that type." }
				Add-MpPreference -ExclusionExtension $Extension
				Confirm-CDChange -Description "extension exclusion '$Extension' added" -Check { Test-CDPreferenceEntry -Property ExclusionExtension -Value $Extension -Present $true -Normalize Extension }
			}
			'Remove'
			{
				$Verb = 'removed'
				Remove-MpPreference -ExclusionExtension $Extension
				Confirm-CDChange -Description "extension exclusion '$Extension' removed" -Check { Test-CDPreferenceEntry -Property ExclusionExtension -Value $Extension -Present $false -Normalize Extension }
			}
		}
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4002 -Subject ("extension exclusion {0}: {1}" -f $Verb, $Extension) -ErrorMessage $_.Exception.Message)
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDExclusionExtension: writing extension exclusion' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4002 -Message ("Defender extension exclusion {0}: {1}{2}" -f $Verb, $Extension, $(if ($Broad) { ' (BROAD)' } else { '' }))
}
