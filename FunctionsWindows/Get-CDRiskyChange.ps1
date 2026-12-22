#requires -Version 5.0
Function Get-CDRiskyChange
{
	<#
		.SYNOPSIS
		Returns a short description when setting this Defender preference to this value lowers protection; otherwise $null.

		.DESCRIPTION
		Internal helper: the one list of "turning protection off" changes that the elevated process confirms itself
		(Set-CDSetting, Set-CDControlledFolderAccess, Set-CDNetworkProtection). TO REVIEW OR CHANGE THE LIST edit $Risky below.
		Each row is the preference name, the value that lowers protection, and the words shown in the question.
		Real-time protection, behavior monitoring, IOAV (download and attachment scanning), script scanning, block at first seen,
		Tamper Protection, cloud protection (MAPS), PUA protection, Controlled Folder Access and Network Protection.

		.PARAMETER Name
		The MpPreference property name.

		.PARAMETER Value
		The value about to be set.

		.OUTPUTS
		System.String
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param
	(
		[Parameter(Mandatory)][string]$Name,
		[AllowNull()]$Value
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$Risky = @(
			@{ N = 'DisableRealtimeMonitoring';  V = $true; T = 'real-time protection' }
			@{ N = 'DisableBehaviorMonitoring';  V = $true; T = 'behavior monitoring' }
			@{ N = 'DisableIOAVProtection';      V = $true; T = 'scanning of downloads and attachments (IOAV)' }
			@{ N = 'DisableScriptScanning';      V = $true; T = 'script scanning' }
			@{ N = 'DisableBlockAtFirstSeen';    V = $true; T = 'block at first seen' }
			@{ N = 'DisableTamperProtection';    V = $true; T = 'Tamper Protection' }
			@{ N = 'MAPSReporting';              V = 0;     T = 'cloud-delivered protection (MAPS)' }
			@{ N = 'PUAProtection';              V = 0;     T = 'potentially unwanted application protection' }
			@{ N = 'EnableControlledFolderAccess'; V = 0;   T = 'Controlled Folder Access' }
			@{ N = 'EnableNetworkProtection';    V = 0;     T = 'Network Protection' }
		)
		foreach ($R in $Risky)
		{
			if ($R.N -ne $Name) { continue }
			if ($R.V -is [bool]) { if ($Value -is [bool] -and $Value -eq $R.V) { return $R.T } }
			elseif ($null -ne $Value -and $Value -isnot [bool] -and $Value -isnot [string]) { if ([int64]$Value -eq [int64]$R.V) { return $R.T } }
		}
		return $null
	}
	catch
	{
		Write-MyCatchAudit -Source 'Get-CDRiskyChange: judging whether a change lowers protection' -ErrorRecord $_
		# Fail closed: when the judgement fails, ask.
		return 'a protection setting'
	}
}
