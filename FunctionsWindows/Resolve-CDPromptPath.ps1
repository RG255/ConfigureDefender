#requires -Version 5.0
Function Resolve-CDPromptPath
{
	<#
		.SYNOPSIS
		Returns the path as it should be SHOWN in a confirmation box: dots resolved ("C:\a\..\b" -> "C:\b"), long paths shortened in the middle.

		.DESCRIPTION
		Internal helper. Only the text of the question changes, never what is sent to Defender. Segments "." and ".." are resolved
		by text (no disk access, wildcards allowed); a ".." above the root is dropped. A value that is not a rooted path (a bare name,
		an extension, an IP range) is returned unchanged apart from the shortening.

		.PARAMETER Path
		The value as sent.

		.PARAMETER ShortenOnly
		Only shorten, do not resolve dots (shows the text as sent).

		.PARAMETER MaxLength
		Longest text returned (default 120); a longer path keeps its start and end around "...".
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param
	(
		[AllowNull()][AllowEmptyString()][string]$Path,
		[ValidateRange(20, 2000)][int]$MaxLength = 120,
		[switch]$ShortenOnly
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if ([string]::IsNullOrEmpty($Path)) { return '' }
		$Text = $Path
		if (-not $ShortenOnly -and $Text -match '^(?<root>(?:\\\\\?\\)?(?:[A-Za-z]:|\\\\[^\\]+\\[^\\]+))(?<rest>(?:\\.*)?)$')
		{
			$Root  = $Matches['root']
			$Parts = [System.Collections.Generic.List[string]]::new()
			foreach ($Seg in ($Matches['rest'] -split '\\'))
			{
				if ($Seg -eq '' -or $Seg -eq '.') { continue }
				if ($Seg -eq '..') { if ($Parts.Count -gt 0) { $Parts.RemoveAt($Parts.Count - 1) }; continue }
				$Parts.Add($Seg)
			}
			$Text = $Root + $(if ($Parts.Count -gt 0) { '\' + ($Parts -join '\') } else { '\' })
			if ($Path.EndsWith('\') -and $Parts.Count -gt 0) { $Text += '\' }
		}
		if ($Text.Length -gt $MaxLength)
		{
			$Keep = $MaxLength - 3
			$Head = [int][Math]::Ceiling($Keep / 2)
			$Text = $Text.Substring(0, $Head) + '...' + $Text.Substring($Text.Length - ($Keep - $Head))
		}
		return $Text
	}
	catch
	{
		Write-MyCatchAudit -Source 'Resolve-CDPromptPath: shaping a path for a confirmation box' -ErrorRecord $_
		return $Path
	}
}
