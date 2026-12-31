#requires -Version 5.0
Function Get-CDLongPath
{
	<#
		.SYNOPSIS
		Expands the short (8.3) names in a path to the long form, or returns $null when that cannot be done.

		.DESCRIPTION
		Internal helper for Test-CDBroadExclusionPath. Uses the Windows GetLongPathName call, so the path must exist on this
		computer; a name that does not resolve returns $null and the caller treats it as broad.

		.PARAMETER Path
		The folder or file path that contains a short name.

		.OUTPUTS
		System.String
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param
	(
		[Parameter(Mandatory)][string]$Path
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if (-not ('ConfigureDefenderNative.CDLongPathNative' -as [type]))
		{
			$Def = '[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)] public static extern uint GetLongPathName(string shortPath, System.Text.StringBuilder longPath, uint bufferSize);'
			Add-Type -Name 'CDLongPathNative' -Namespace 'ConfigureDefenderNative' -MemberDefinition $Def
		}
		$Sb = New-Object System.Text.StringBuilder 4096
		$Len = [ConfigureDefenderNative.CDLongPathNative]::GetLongPathName($Path, $Sb, 4096)
		if ($Len -eq 0 -or $Len -gt 4096) { return $null }
		return $Sb.ToString()
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-CDLongPath: expanding a short path name' -ErrorRecord $_
		return $null
	}
}
