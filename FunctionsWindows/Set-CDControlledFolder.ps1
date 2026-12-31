#requires -Version 5.0
Function Set-CDControlledFolder
{
	<#
		.SYNOPSIS
		Adds or removes a Controlled Folder Access protected folder.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4006 (protected folder added or removed)) with the names or paths involved, never a secret.

		.PARAMETER Folder
		The folder path to add or remove.

		.PARAMETER Add
		Add the folder to the protected list.

		.PARAMETER Remove
		Remove the folder from the protected list.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDControlledFolder writes a Controlled Folder Access folder entry - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Add')]
	param
	(
		[Parameter(Mandatory)]
		[ValidatePattern('^[^\x00-\x1F]{1,32767}\z')]
		[string]$Folder,

		[Parameter(ParameterSetName = 'Add')]
		[switch]$Add,

		[Parameter(ParameterSetName = 'Remove')]
		[switch]$Remove
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Verb = 'added'
	try
	{
		Assert-CDSwitchTrue -Bound $PSBoundParameters -Name 'Add', 'Remove'
		switch ($PSCmdlet.ParameterSetName)
		{
			'Add'
			{
				if ([string]::IsNullOrWhiteSpace($Folder)) { throw 'Not added: the folder cannot be empty or only spaces.' }
				Add-MpPreference -ControlledFolderAccessProtectedFolders $Folder
				Confirm-CDChange -Description "protected folder '$Folder' added" -Check { Test-CDPreferenceEntry -Property ControlledFolderAccessProtectedFolders -Value $Folder -Present $true }
			}
			'Remove'
			{
				$Verb = 'removed'
				Remove-MpPreference -ControlledFolderAccessProtectedFolders $Folder
				Confirm-CDChange -Description "protected folder '$Folder' removed" -Check { Test-CDPreferenceEntry -Property ControlledFolderAccessProtectedFolders -Value $Folder -Present $false }
			}
		}
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4006 -Subject ("Controlled Folder Access protected folder {0}: {1}" -f $Verb, $Folder) -ErrorMessage $_.Exception.Message)
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDControlledFolder: writing protected-folder entry' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4006 -Message ("Defender Controlled Folder Access protected folder {0}: {1}" -f $Verb, $Folder)
}
