#requires -Version 5.0
Function Set-CDExclusionIpAddress
{
	<#
		.SYNOPSIS
		Adds or removes an IP address exclusion from Defender scanning.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4002 (IP-address exclusion added or removed)) with the names or paths involved, never a secret.
		Supports IPv4 and IPv6 addresses.
		The value is checked when it is ADDED: it must be an IPv4 / IPv6 address or CIDR range. A very wide range (an IPv4 prefix shorter than /8, an IPv6 prefix shorter than /16, 0.0.0.0 or ::) is BROAD and is refused unless -AllowBroad is given, and then the elevated process asks Yes / No itself.

		.PARAMETER IpAddress
		The IP address to add or remove.

		.PARAMETER Add
		Add the IP address to the exclusion list.

		.PARAMETER Remove
		Remove the IP address from the exclusion list.

		.PARAMETER AllowBroad
		Add even when the range is BROAD (see Test-CDBroadExclusionPath). Add only.
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDExclusionIpAddress writes an IP-address exclusion - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Add')]
	param
	(
		[Parameter(Mandatory)]
		[ValidatePattern('^[^\x00-\x1F]{1,128}\z')]
		[string]$IpAddress,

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
				$Broad = Assert-CDExclusionPath -Path $IpAddress -Kind IpAddress -AllowBroad:$AllowBroad
				if ($Broad) { Write-Warning "Broad exclusion: '$IpAddress' is a very wide address range." }
				Add-MpPreference -ExclusionIpAddress $IpAddress
				Confirm-CDChange -Description "IP-address exclusion '$IpAddress' added" -Check { Test-CDPreferenceEntry -Property ExclusionIpAddress -Value $IpAddress -Present $true -Normalize None }
			}
			'Remove'
			{
				$Verb = 'removed'
				Remove-MpPreference -ExclusionIpAddress $IpAddress
				Confirm-CDChange -Description "IP-address exclusion '$IpAddress' removed" -Check { Test-CDPreferenceEntry -Property ExclusionIpAddress -Value $IpAddress -Present $false -Normalize None }
			}
		}
	}
	catch
	{
		[void](Write-CDUnconfirmedEvent -EventId 4002 -Subject ("IP-address exclusion {0}: {1}" -f $Verb, $IpAddress) -ErrorMessage $_.Exception.Message)
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDExclusionIpAddress: writing IP-address exclusion' -ErrorRecord $_ }
		throw
	}

	Write-CDAuditEvent -EventId 4002 -Message ("Defender IP-address exclusion {0}: {1}{2}" -f $Verb, $IpAddress, $(if ($Broad) { ' (BROAD)' } else { '' }))
}
