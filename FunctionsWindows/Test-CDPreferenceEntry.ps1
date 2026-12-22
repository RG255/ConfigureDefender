#requires -Version 5.0
Function Test-CDPreferenceEntry
{
	<#
		.SYNOPSIS
		True when a Defender list preference does (or does not) hold an entry; used by the read-back step.

		.DESCRIPTION
		Internal helper. Reads Get-MpPreference and looks for the value in the named list property (for example ExclusionPath),
		ignoring case and a trailing backslash. With -Normalize Extension a leading dot or wildcard is ignored too.

		.PARAMETER Property
		The MpPreference list property.

		.PARAMETER Value
		The entry.

		.PARAMETER Present
		True to test that the entry is in the list, False that it is not.

		.PARAMETER Normalize
		Path (default), Extension or None.

		.OUTPUTS
		System.Boolean
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[Parameter(Mandatory)][string]$Property,
		[Parameter(Mandatory)][AllowEmptyString()][string]$Value,
		[bool]$Present = $true,
		[ValidateSet('Path', 'Extension', 'None')][string]$Normalize = 'Path'
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$Fix = {
			param([string]$S)
			$T = $S.Trim()
			if ($Normalize -eq 'Extension') { $T = $T -replace '^[*.]+', '' }
			elseif ($Normalize -eq 'Path') { $T = $T.TrimEnd('\') }
			$T.ToLowerInvariant()
		}
		$Want  = & $Fix $Value
		$List  = @((Get-MpPreference -ErrorAction Stop).$Property | Where-Object { $_ })
		$Found = $false
		foreach ($Item in $List) { if ((& $Fix ([string]$Item)) -eq $Want) { $Found = $true; break } }
		return ($Found -eq $Present)
	}
	catch
	{
		Write-MyCatchAudit -Source 'Test-CDPreferenceEntry: reading a Defender list' -ErrorRecord $_
		throw
	}
}
