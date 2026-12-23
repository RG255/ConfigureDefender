#requires -Version 5.0
Function Set-CDASRRule
{
	<#
		.SYNOPSIS
		Adds, removes, or changes the action of an ASR rule.

		.DESCRIPTION
		Requires elevation - intended to run in the elevated NamedPipe server process.
		Each successful change is recorded in the Application event log (source ConfigureDefender, event 4003 (ASR rule changed or removed)) with the names or paths involved, never a secret.

		.PARAMETER GUID
		The GUID of the rule to add or change, or an array of GUIDs: they are changed in ONE request with ONE confirmation, and none is changed when it is declined.

		.PARAMETER Action
		The action to apply: Disabled, Audit, or Blocked.

		.PARAMETER AddAll
		Add all known ASR rules with the specified Action.

		.PARAMETER RemoveGUID
		The GUID of a specific rule to remove.

		.PARAMETER RemoveAll
		Remove all currently configured ASR rules.

		.EXAMPLE
		Set-CDASRRule -GUID 'be9ba2d9-...' -Action Blocked
		Set-CDASRRule -AddAll -Action Audit
		Set-CDASRRule -RemoveGUID 'be9ba2d9-...'
		Set-CDASRRule -RemoveAll
	#>
	[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
		Justification = 'Set-CDASRRule writes an ASR rule action - state change is the explicit purpose of this function.')]
	[CmdletBinding(DefaultParameterSetName = 'Change')]
	param
	(
		[Parameter(Mandatory, ParameterSetName = 'Change')]
		[Parameter(Mandatory, ParameterSetName = 'Add')]
		[ValidatePattern('^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
		[string[]]$GUID,

		[Parameter(Mandatory, ParameterSetName = 'Change')]
		[Parameter(Mandatory, ParameterSetName = 'Add')]
		[Parameter(Mandatory, ParameterSetName = 'AddAll')]
		[ValidateSet('Disabled', 'Audit', 'Blocked', 'Warn')]
		[string]$Action,

		[Parameter(ParameterSetName = 'Add')]
		[switch]$Add,

		[Parameter(Mandatory, ParameterSetName = 'AddAll')]
		[switch]$AddAll,

		[Parameter(Mandatory, ParameterSetName = 'Remove')]
		[ValidatePattern('^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
		[string]$RemoveGUID,

		[Parameter(Mandatory, ParameterSetName = 'RemoveAll')]
		[switch]$RemoveAll
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	$Audit = $null
	try
	{
		Assert-CDSwitchTrue -Bound $PSBoundParameters -Name 'Add', 'AddAll', 'RemoveAll'
		# Confirm every change that LOWERS protection (Blocked > Warn > Audit > Disabled/absent) once, before the first write.
		# Raising a rule, or leaving it as it is, asks nothing; a decline refuses the whole request.
		$Rank = @{ 1 = 3; 6 = 2; 2 = 1; 0 = 0 }
		$OldState = @{}
		try
		{
			$Pref = Get-MpPreference -ErrorAction Stop
			$OldIds = @($Pref.AttackSurfaceReductionRules_Ids | Where-Object { $_ })
			$OldActs = @($Pref.AttackSurfaceReductionRules_Actions)
			for ($i = 0; $i -lt $OldIds.Count; $i++) { $OldState[([string]$OldIds[$i]).ToLower()] = [int]$OldActs[$i] }
		}
		catch { Write-MyCatchAudit -Source 'Set-CDASRRule: reading the current ASR rules' -ErrorRecord $_ }
		$Lowering = New-Object System.Collections.Generic.List[string]
		$Targets = switch ($PSCmdlet.ParameterSetName)
		{
			{ $_ -in 'Add', 'Change' } { @($GUID) }
			'AddAll'                   { @($script:ASRRules.Keys) }
			'Remove'                   { @($RemoveGUID) }
			'RemoveAll'                { @($OldState.Keys) }
		}
		$NewValue = if ($PSCmdlet.ParameterSetName -in 'Remove', 'RemoveAll') { 0 } else { [int]$script:ASROptions[$Action] }
		$NewText  = if ($PSCmdlet.ParameterSetName -in 'Remove', 'RemoveAll') { 'removed' } else { $Action }
		foreach ($Id in $Targets)
		{
			$Key = ([string]$Id).ToLower()
			$OldValue = if ($OldState.ContainsKey($Key)) { $OldState[$Key] } else { 0 }
			if ($Rank[$NewValue] -ge $Rank[$OldValue]) { continue }
			$RuleName = if ($script:ASRRules.Contains($Key)) { $script:ASRRules[$Key] } else { 'unknown rule' }
			$Lowering.Add(('ASR rule {0} ({1}): {2} -> {3}' -f $Key, $RuleName, $script:ASROptions[$OldValue], $NewText))
		}
		if (-not (Confirm-CDLowering -Lines $Lowering.ToArray() -Title 'ConfigureDefender - lower protection'))
		{ throw 'Not changed: the attack surface reduction rule change was not applied because the confirmation in the elevated session was declined or timed out.' }

		switch ($PSCmdlet.ParameterSetName)
		{
			{ $_ -in 'Add', 'Change' }
			{
				# one or several rules: ONE call with parallel arrays, so one confirmation box covers the whole selection
				$Ids = @($GUID)
				Add-MpPreference -AttackSurfaceReductionRules_Ids $Ids `
					-AttackSurfaceReductionRules_Actions @($Ids | ForEach-Object { $script:ASROptions[$Action] })
				$Want = [int]$script:ASROptions[$Action]
				Confirm-CDChange -Description "ASR rule(s) $($Ids -join ', ') set to $Action" -Check { Test-CDAsrRuleState -Id $Ids -ActionValue $Want }
				$Audit = "Defender ASR rule(s) {0} set to {1}" -f ($Ids -join ', '), $Action
			}
			'AddAll'
			{
				# ONE call with parallel arrays (the documented form), not one call per rule
				$RuleIds     = @($script:ASRRules.Keys)
				$RuleActions = @($RuleIds | ForEach-Object { $script:ASROptions[$Action] })
				Add-MpPreference -AttackSurfaceReductionRules_Ids $RuleIds -AttackSurfaceReductionRules_Actions $RuleActions
				$Want = [int]$script:ASROptions[$Action]
				Confirm-CDChange -Description "all $($RuleIds.Count) known ASR rules set to $Action" -Check { Test-CDAsrRuleState -Id $RuleIds -ActionValue $Want }
				$Audit = "Defender ASR: all {0} known rules set to {1}" -f $RuleIds.Count, $Action
			}
			'Remove'
			{
				Remove-MpPreference -AttackSurfaceReductionRules_Ids $RemoveGUID
				Confirm-CDChange -Description "ASR rule $RemoveGUID removed" -Check { Test-CDAsrRuleState -Id $RemoveGUID }
				$Audit = "Defender ASR rule {0} removed" -f $RemoveGUID
			}
			'RemoveAll'
			{
				$CurrentIDs = @((Get-MpPreference).AttackSurfaceReductionRules_Ids | Where-Object { $_ })
				if ($CurrentIDs.Count -gt 0)
				{
					Remove-MpPreference -AttackSurfaceReductionRules_Ids $CurrentIDs
					Confirm-CDChange -Description "all $($CurrentIDs.Count) configured ASR rules removed" -Check { Test-CDAsrRuleState -Id $CurrentIDs }
				}
				$Audit = "Defender ASR: all configured rules removed ({0})" -f $CurrentIDs.Count
			}
		}
	}
	catch
	{
		if ($_.Exception.Message -notmatch '^Not (added|removed|changed|set|confirmed):') { Write-MyCatchAudit -Source 'Set-CDASRRule: writing ASR rule state' -ErrorRecord $_ }
		throw
	}

	if ($Audit) { Write-CDAuditEvent -EventId 4003 -Message $Audit }
}
