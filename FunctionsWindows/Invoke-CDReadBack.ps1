#requires -Version 5.0
Function Invoke-CDReadBack
{
	<#
		.SYNOPSIS
		Re-reads Defender until the change is visible; throws a clear message when it is not.

		.DESCRIPTION
		Internal helper behind Confirm-CDChange. Set-MpPreference / Add-MpPreference / Remove-MpPreference can return with no
		error and change nothing (Tamper Protection, Group Policy), so a call that did not throw proves nothing. The check
		scriptblock reads the preference and returns True when the state is the wanted one; it is tried up to four times, 250 ms
		apart. If it never becomes True the function throws a message that names Tamper Protection (when it is on) or Group Policy
		as the likely cause. The message starts with 'Not confirmed:' so callers do not log it as a fault.

		.PARAMETER Description
		What was wanted, in words (for example "exclusion path 'C:\Tools' added").

		.PARAMETER Check
		Scriptblock returning True when Defender now shows the wanted state.

		.PARAMETER Attempts
		How many reads before giving up (default 4).

		.PARAMETER DelayMilliseconds
		Pause between reads (default 250).
	#>
	[CmdletBinding()]
	param
	(
		[Parameter(Mandatory)][string]$Description,
		[Parameter(Mandatory)][scriptblock]$Check,
		[ValidateRange(1, 20)][int]$Attempts = 4,
		[ValidateRange(0, 5000)][int]$DelayMilliseconds = 250
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	# A non-terminating error inside the check must stop it, not look like "not yet visible".
	$ErrorActionPreference = 'Stop'
	try
	{
		for ($i = 1; $i -le $Attempts; $i++)
		{
			$Global:LASTEXITCODE = 0
			$Matched = [bool](& $Check)
			if ($LASTEXITCODE -ne 0) { throw ("Not confirmed: the check for '{0}' ran a native command that failed (exit {1})." -f $Description, $LASTEXITCODE) }
			if ($Matched) { return }
			if ($i -lt $Attempts -and $DelayMilliseconds -gt 0) { Start-Sleep -Milliseconds $DelayMilliseconds }
		}
		$TamperOn = $false
		try { $TamperOn = [bool](Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected }
		catch { Write-MyCatchAudit -Source 'Invoke-CDReadBack: reading the Tamper Protection state' -ErrorRecord $_ }
		if ($TamperOn)
		{ throw ("Not confirmed: Tamper Protection is on and is blocking this change ({0}). Turn Tamper Protection off in Windows Security > Virus & threat protection > Virus & threat protection settings, then try again." -f $Description) }
		throw ("Not confirmed: Defender accepted the command but did not show the change ({0}). Tamper Protection or Group Policy is probably blocking it." -f $Description)
	}
	catch
	{
		# A 'Not confirmed:' message is a known, expected cause: not audited as a fault.
		if ($_.Exception.Message -notlike 'Not confirmed:*') { Write-MyCatchAudit -Source 'Invoke-CDReadBack: reading the change back' -ErrorRecord $_ }
		throw
	}
}
