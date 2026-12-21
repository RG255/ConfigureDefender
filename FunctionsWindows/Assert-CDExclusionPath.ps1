#requires -Version 5.0
Function Assert-CDExclusionPath
{
	<#
		.SYNOPSIS
		Throws when an exclusion may not be ADDED; returns True when it is broad but allowed.

		.DESCRIPTION
		Internal helper: the one add-time rule behind Set-CDExclusionPath, Set-CDASRExclusion, Set-CDExclusionExtension and
		Set-CDExclusionProcess. Remove never calls it, so an entry that is already in the list can always be taken out.

		For -Kind Path it refuses an empty or whitespace path, a path with any of < > " | or a control character, and a path over
		the Windows extended-path maximum (32767 characters).

		For every kind it refuses a BROAD entry (Test-CDBroadExclusionPath) unless -AllowBroad is given. The refusal message
		starts with 'Not added:' and names the switch; callers do not record it as a fault. With -AllowBroad the function returns
		True so the caller can warn and mark the audit event.

		.PARAMETER Path
		The exclusion as sent (a path, an extension or a process name or path, depending on -Kind).

		.PARAMETER Kind
		Path (default), Extension or Process.

		.PARAMETER AllowBroad
		Accept a broad entry.

		.OUTPUTS
		System.Boolean
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[AllowNull()]
		[AllowEmptyString()]
		[string]$Path,

		[ValidateSet('Path', 'Extension', 'Process')]
		[string]$Kind = 'Path',

		[switch]$AllowBroad
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if ($Kind -eq 'Path')
		{
			if ([string]::IsNullOrWhiteSpace($Path)) { throw 'Path cannot be empty' }
			if ($Path -match '[<>"|\x00-\x1F]') { throw 'Invalid characters in path' }
			if ($Path.Length -gt 32767) { throw 'Path exceeds the Windows extended-path maximum length (32767 characters)' }
		}
		$Broad = Test-CDBroadExclusionPath -Path $Path -Kind $Kind
		if ($Broad -and -not $AllowBroad)
		{
			throw "Not added: '$Path' is a broad $($Kind.ToLowerInvariant()) exclusion (a whole drive or share, a core system folder, a wide wildcard, an executable or script file type, or a general interpreter) and would exempt a large part of the system from Defender scanning. Add -AllowBroad to add it anyway."
		}
		return $Broad
	}
	catch
	{
		# A refusal is the caller's mistake, not a fault: not audited here (the callers' own catch records it once, except 'Not added:').
		throw
	}
}
