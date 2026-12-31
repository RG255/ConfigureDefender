#requires -Version 5.0
Function Assert-CDExclusionPath
{
	<#
		.SYNOPSIS
		Throws when an exclusion may not be ADDED; returns True when it is broad but allowed and confirmed.

		.DESCRIPTION
		Internal helper: the one add-time rule behind Set-CDExclusionPath, Set-CDASRExclusion, Set-CDExclusionExtension,
		Set-CDExclusionProcess and Set-CDExclusionIpAddress. Remove never calls it, so an entry that is already in the list can
		always be taken out.

		For every kind it refuses an empty or whitespace-only value. For -Kind Path it also refuses a path with any of < > " | or a
		control character, and a path over the Windows extended-path maximum (32767 characters). For -Kind IpAddress it refuses a
		value that is not an IPv4 / IPv6 address or CIDR range.

		For every kind it refuses a BROAD entry (Test-CDBroadExclusionPath) unless -AllowBroad is given. The refusal message
		starts with 'Not added:' and names the switch; callers do not record it as a fault. With -AllowBroad the user is asked
		Yes / No in a dialog shown by THIS (elevated) process (Confirm-CDElevatedAction, default No, refused on No or timeout), so a
		process that takes over an open session cannot answer for the user. On Yes the function returns True so the caller can warn
		and mark the audit event.

		.PARAMETER Path
		The exclusion as sent (a path, an extension, a process name or path, or an IP address, depending on -Kind).

		.PARAMETER Kind
		Path (default), Extension, Process or IpAddress.

		.PARAMETER AllowBroad
		Accept a broad entry (after the confirmation).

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

		[ValidateSet('Path', 'Extension', 'Process', 'IpAddress')]
		[string]$Kind = 'Path',

		[switch]$AllowBroad
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if ([string]::IsNullOrWhiteSpace($Path)) { throw "Not added: the $($Kind.ToLowerInvariant()) cannot be empty or only spaces." }
		if ($Kind -eq 'Path')
		{
			if ($Path -match '[<>"|\x00-\x1F]') { throw 'Invalid characters in path' }
			if ($Path.Length -gt 32767) { throw 'Path exceeds the Windows extended-path maximum length (32767 characters)' }
		}
		if ($Kind -eq 'IpAddress')
		{
			$Ip = $Path.Trim(); $Prefix = $null; $Addr = $null
			if ($Ip -match '^(.+)/(\d{1,3})$') { $Ip = $Matches[1]; $Prefix = [int]$Matches[2] }
			$Valid = [System.Net.IPAddress]::TryParse($Ip, [ref]$Addr)
			if ($Valid -and $null -ne $Prefix) { $Valid = ($Prefix -le $(if ($Addr.AddressFamily -eq 'InterNetwork') { 32 } else { 128 })) }
			if (-not $Valid) { throw "Not added: '$Path' is not an IP address or CIDR range (for example 192.168.1.1 or 10.0.0.0/8)." }
		}
		$Shown = Resolve-CDPromptPath -Path $Path
		# Judged as sent AND as resolved ("C:\Tools\..\Windows" is the Windows folder), so a dotted path cannot dodge the check.
		$Broad = (Test-CDBroadExclusionPath -Path $Path -Kind $Kind) -or ($Shown -ne $Path -and $Kind -in 'Path', 'Process' -and (Test-CDBroadExclusionPath -Path $Shown -Kind $Kind))
		if ($Broad -and -not $AllowBroad)
		{
			throw "Not added: '$Path' is a broad $($Kind.ToLowerInvariant()) exclusion (a whole drive or share, a core system folder, a wide wildcard, an executable or script file type, a general interpreter or a very wide address range) and would exempt a large part of the system from Defender scanning. Add -AllowBroad to add it anyway."
		}
		$Resolved = Resolve-CDPromptPath -Path $Path -MaxLength 2000
		if ($Broad)
		{
			$AsSent = if ($Resolved -ne $Path) { "`r`n`r`n(as sent: " + (Resolve-CDPromptPath -Path $Path -MaxLength 2000 -ShortenOnly) + ')' } else { '' }
			$Asked = Confirm-CDElevatedAction -Title 'ConfigureDefender - broad exclusion' `
				-Message ("Add this BROAD {0} exclusion to Microsoft Defender?`r`n`r`n{1}{2}" -f $Kind.ToLowerInvariant(), $Resolved, $AsSent) `
				-Question 'It would exempt a large part of the system from scanning. Choose No unless you asked for this just now.'
			if (-not $Asked)
			{ throw "Not added: the broad $($Kind.ToLowerInvariant()) exclusion '$Path' was not confirmed in the elevated session (declined or timed out)." }
		}
		return $Broad
	}
	catch
	{
		# A refusal is the caller's mistake, not a fault: not audited here (the callers' own catch records it once, except 'Not added:').
		throw
	}
}
