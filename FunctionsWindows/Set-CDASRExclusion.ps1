#requires -Version 5.0
Function Set-CDASRExclusion
{
	<#
		.SYNOPSIS
		Adds or removes an ASR exclusion path.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4002 (ASR-only exclusion added or removed)) with the names or paths involved, never a secret.
		ASR exclusions exempt a path from all ASR rules.
				The path is validated when it is ADDED only (not empty, none of < > " | or control characters, at most 32767 characters; the same rule as Set-CDExclusionPath). Remove always works, so an entry already in the list can be taken out.

		.PARAMETER Path
		The file or folder path to add or remove.

		.PARAMETER Add
		Add the path to the ASR exclusion list.

		.PARAMETER Remove
		Remove the path from the ASR exclusion list.

		.PARAMETER AllowBroad
		Add even when the entry is BROAD (see Test-CDBroadExclusionPath). Without it a broad entry is refused. Add only: not valid with -Remove.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDASRExclusion writes an ASR exclusion - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Add')]
	param
	(
		[Parameter(Mandatory)]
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
		switch ($PSCmdlet.ParameterSetName)
		{
			'Add'
			{
				$Broad = Assert-CDExclusionPath -Path $Path -Kind Path -AllowBroad:$AllowBroad
				if ($Broad) { Write-Warning "Broad exclusion: '$Path' covers a whole drive or a core system folder." }
				Add-MpPreference -AttackSurfaceReductionOnlyExclusions $Path
			}
			'Remove' { $Verb = 'removed'; Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $Path }
		}
	}
	catch
	{
		if ($_.Exception.Message -notlike 'Not added:*') { Write-MyCatchAudit -Source 'Set-CDASRExclusion: writing ASR exclusion' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4002 -Message ("Defender ASR-only exclusion {0}: {1}{2}" -f $Verb, $Path, $(if ($Broad) { ' (BROAD path)' } else { '' }))
}
