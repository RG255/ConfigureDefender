#requires -Version 5.0
Function Assert-CDSwitchTrue
{
	<#
		.SYNOPSIS
		Throws when a mode switch was given as $false (for example -Remove:$false).

		.DESCRIPTION
		Internal helper. PowerShell picks a parameter set from which parameters were SUPPLIED, not from their value, so
		-Remove:$false still runs the Remove set and -Disable:$false still disables. The Set-CD* functions call this first so a
		switch only counts when it is true.

		.PARAMETER Bound
		The caller's $PSBoundParameters.

		.PARAMETER Name
		The mode switches to check (for example Add, Remove).
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
		[Parameter(Mandatory)][string[]]$Name
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		foreach ($N in $Name)
		{
			# $PSBoundParameters has ContainsKey; IDictionary.Contains is an explicit interface member and is not callable on it.
			$Has = if ($Bound -is [System.Collections.Generic.IDictionary[string, object]]) { $Bound.ContainsKey($N) } else { $Bound.Contains($N) }
			if ($Has -and $Bound[$N] -is [System.Management.Automation.SwitchParameter] -and -not $Bound[$N].IsPresent)
			{ throw ("Not changed: -{0}:`$false is not accepted, because it would still select the {0} action. Leave the switch out, or use the opposite one." -f $N) }
		}
	}
	catch
	{
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Assert-CDSwitchTrue: checking the mode switches' -ErrorRecord $_ }
		throw
	}
}
