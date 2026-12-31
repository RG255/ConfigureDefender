#requires -Version 5.0
Function Write-CDUnconfirmedEvent
{
	<#
		.SYNOPSIS
		Writes the audit event for a change that Defender accepted but whose read-back failed, then returns so the caller can rethrow.

		.DESCRIPTION
		Internal helper. Once Defender has accepted a command, ONE audit event must exist: the normal one when the change is confirmed,
		or this one (same event ID, text starting "NOT CONFIRMED:") when the read-back could not see it. Setters call it from their
		catch block when the error message starts "Not confirmed:". Returns True when it wrote an event (the message was a read-back
		failure), False otherwise. It never throws.

		.PARAMETER EventId
		The event ID the normal event of this setter uses.

		.PARAMETER Subject
		What was attempted, in words (for example "path exclusion added: C:\Tools").

		.PARAMETER ErrorMessage
		The text of the caught error. Only a message that starts "Not confirmed:" produces an event.

		.PARAMETER Detail
		Optional extra text, for example which threat levels were confirmed and which were not.
	#>
	[CmdletBinding()]
	[OutputType([bool])]
	param
	(
		[Parameter(Mandatory)][int]$EventId,
		[Parameter(Mandatory)][string]$Subject,
		[AllowEmptyString()][string]$ErrorMessage = '',
		[string]$Detail = ''
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if ($ErrorMessage -notlike 'Not confirmed:*') { return $false }
		$Why  = ($ErrorMessage -replace '^Not confirmed:\s*', '') -replace '\s+', ' '
		if ($Why.Length -gt 400) { $Why = $Why.Substring(0, 397) + '...' }
		$Text = 'NOT CONFIRMED: {0}. Defender accepted the command, but the change could not be seen afterwards, so the result is uncertain. {1}' -f $Subject, $Why
		if ($Detail) { $Text += ' ' + $Detail }
		Write-CDAuditEvent -EventId $EventId -Message $Text
		return $true
	}
	catch
	{
		Write-MyCatchAudit -Source 'Write-CDUnconfirmedEvent: writing the NOT CONFIRMED event' -ErrorRecord $_
		return $false
	}
}
