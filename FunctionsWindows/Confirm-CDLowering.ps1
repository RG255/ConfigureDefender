#requires -Version 5.0
Function Confirm-CDLowering
{
	<#
		.SYNOPSIS
		Asks ONCE, in the elevated process, about every change in one request that LOWERS protection; True when nothing needs asking or the answer is Yes.

		.DESCRIPTION
		Internal helper. The setters build one line per lowering change (setting or rule, old -> new, path or GUID) and pass them here, so
		a request that lowers several things shows one box that names all of them, default No. An empty list asks nothing (changes that
		keep or raise protection never ask). On No or timeout the caller must change nothing, which it does by calling this BEFORE
		its first write. Wording and window handling are in Confirm-CDElevatedAction.

		.PARAMETER Lines
		One text line per lowering change.

		.PARAMETER Title
		The dialog title.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Lines,
		[string]$Title = 'ConfigureDefender - lower protection'
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		$Lines = @($Lines | Where-Object { $_ })
		if ($Lines.Count -eq 0) { return $true }
		$Max   = 12
		$Shown = @($Lines | Select-Object -First $Max)
		$Text  = "This request LOWERS protection in Microsoft Defender:`r`n`r`n" + (($Shown | ForEach-Object { '- ' + $_ }) -join "`r`n")
		if ($Lines.Count -gt $Shown.Count) { $Text += "`r`n...and $($Lines.Count - $Shown.Count) more." }
		$Text += "`r`n`r`nApply ALL of it? If you choose No, nothing is changed. Choose No unless you asked for this just now."
		return [bool](Confirm-CDElevatedAction -Title $Title -Message $Text)
	}
	catch
	{
		Write-MyCatchAudit -Source 'Confirm-CDLowering: asking about lowering changes' -ErrorRecord $_
		return $false
	}
}
