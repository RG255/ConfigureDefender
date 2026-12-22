#requires -Version 5.0
Function Test-CDAsrRuleState
{
	<#
		.SYNOPSIS
		True when the ASR rules named are (or are not) configured with the given action; used by the read-back step.

		.DESCRIPTION
		Internal helper. Reads Get-MpPreference (the parallel arrays AttackSurfaceReductionRules_Ids and _Actions).
		With -ActionValue every rule in -Id must be present with that numeric action; without it every rule in -Id must be absent.

		.PARAMETER Id
		The rule GUIDs.

		.PARAMETER ActionValue
		The numeric action the rules must have; leave out to test that they are not configured.

		.OUTPUTS
		System.Boolean
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Id,
		[Nullable[int]]$ActionValue = $null
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$Pref    = Get-MpPreference -ErrorAction Stop
		$Ids     = @($Pref.AttackSurfaceReductionRules_Ids)
		$Actions = @($Pref.AttackSurfaceReductionRules_Actions)
		foreach ($One in $Id)
		{
			$Idx = -1
			for ($i = 0; $i -lt $Ids.Count; $i++) { if ([string]$Ids[$i] -eq $One) { $Idx = $i; break } }   # -eq on strings ignores case
			if ($null -eq $ActionValue) { if ($Idx -ge 0) { return $false } }
			else { if ($Idx -lt 0 -or [int]$Actions[$Idx] -ne [int]$ActionValue) { return $false } }
		}
		return $true
	}
	catch
	{
		Write-MyCatchAudit -Source 'Test-CDAsrRuleState: reading the ASR rules' -ErrorRecord $_
		throw
	}
}
