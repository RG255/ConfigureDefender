#
# NamedPipe request policy for ConfigureDefender (NamedPipe 0.20 and later).
# The elevated server reads this file itself when it starts, from the module folder. Plain data, no code.
#
# Mode = 'Enforce' refuses anything this policy does not allow and logs it (Application log, source NamedPipe, event 4515).
# 'Audit' only LOGS what the policy would refuse (event 4514); nothing is blocked. Switch to 'Audit' to find out what a new
# action needs before listing it (see "Request policy" in Docs\USERGUIDE.md). A policy edit takes effect for the next elevated session.
#
# Every elevated action is a call to one of these exported functions, sent as a function-call request (name + data parameters):
# no script text is sent, so AllowedCommands is empty and script-text requests are refused.
#
@{
	SchemaVersion          = 1
	Mode                   = 'Enforce'
	AllowedFunctions       = @(
		# reads (the GUI loads these through the elevated server)
		'Get-CDAllowedApplication'
		'Get-CDASRExclusion'
		'Get-CDExclusionPath'
		'Get-CDExclusionExtension'
		'Get-CDExclusionProcess'
		'Get-CDExclusionIpAddress'
		# changes
		'Set-CDAllowedApplication'
		'Set-CDASRExclusion'
		'Set-CDASRRule'
		'Set-CDCIVerbose'
		'Set-CDControlledFolder'
		'Set-CDExclusionPath'
		'Set-CDExclusionExtension'
		'Set-CDExclusionProcess'
		'Set-CDExclusionIpAddress'
		'Set-CDSetting'
		'Set-CDThreatAction'
	)
	AllowedCommands        = @()
	RequireFunctionCalls   = $true
	AllowComputedArguments = $false
}
