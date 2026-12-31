#requires -Version 5.0
#
# Bootstrap variables required by the Publish-Variable mechanism
# Must be processed first so subsequent calls can use $VSScript / $VOReadOnly etc.
#
$MyVars = [Ordered]@{
	N00ConstantVars = @{
		VOConstant = @{
			Value  = 'Constant'
			Scope  = 'Script'
			Option = 'ReadOnly'
		}
	}
}
Publish-Variable -Variables $MyVars

$MyVars = [Ordered]@{
	N01BootstrapVars = @{
		VInfoOn    = @{
			Value  = $False
			Scope  = 'Script'
			Option = 'ReadOnly'
		}
		FInfoOn    = @{
			Value  = $False
			Scope  = 'Script'
			Option = 'ReadOnly'
		}
		FWInfoOn   = @{
			Value  = $False
			Scope  = 'Script'
			Option = 'ReadOnly'
		}
		VSScript   = @{
			Value  = 'Script'
			Scope  = 'Script'
			Option = 'ReadOnly'
		}
		VOReadOnly = @{
			Value  = 'ReadOnly'
			Scope  = 'Script'
			Option = 'ReadOnly'
		}
		VONone     = @{
			Value  = 'None'
			Scope  = 'Script'
			Option = 'ReadOnly'
		}
	}
}
Publish-Variable -Variables $MyVars

#
# Function export table - controls which functions are exported from the module.
# Set $true to export (public), $false to keep internal (private).
#
$script:FunctionExportTable = @{
	# Read functions - can run non-elevated or via pipe
	'Get-CDASRRule'               = $true
	'Get-CDEvent'                 = $true
	'Get-CDControlledFolder'      = $true
	'Get-CDNetworkProtection'      = $true
	'Get-CDControlledFolderAccess' = $true
	'Get-CDASRExclusion'          = $true
	'Get-CDExclusionProcess'     = $true
	'Get-CDExclusionPath'         = $true
	'Get-CDExclusionExtension'    = $true
	'Get-CDExclusionIpAddress'   = $true
	'Get-CDAllowedApplication'    = $true
	'Get-CDSetting'               = $true
	'Get-CDThreatAction'          = $true
	'Get-CDThreatDetection'       = $true
	# Write functions - must run elevated via NamedPipe
	'Set-CDASRRule'                = $true
	'Set-CDASRExclusion'           = $true
	'Set-CDExclusionProcess'       = $true
	'Set-CDExclusionPath'          = $true
	'Set-CDExclusionExtension'     = $true
	'Set-CDExclusionIpAddress'     = $true
	'Set-CDSetting'                = $true
	'Set-CDThreatAction'           = $true
	'Set-CDControlledFolder'       = $true
	'Set-CDAllowedApplication'     = $true
	'Set-CDControlledFolderAccess' = $true
	'Set-CDNetworkProtection'      = $true
	'Set-CDCIVerbose'              = $true
	# Internal helper for Set-CDSetting's audit entry (2026-10-17) - not for users
	'Write-CDAuditEvent'           = $false
	# Shared 'is this stored path really missing' rule (2026-10-17) - internal, used by the Get/Set allowed-application
	# functions and the Allowed Applications tab
	'Test-CDEntryMissing'          = $false
	# Broad-exclusion-path rule behind the warning (used by Set-CDExclusionPath / Set-CDASRExclusion and the Exclusions tab) - internal
	'Test-CDBroadExclusionPath'    = $false
	# Add-time exclusion path rule shared by Set-CDExclusionPath and Set-CDASRExclusion - internal
	'Assert-CDExclusionPath'       = $false
	# Preflight for Open-CDPipeSession: is RequestPolicy.psd1 in the module folder - internal
	'Test-CDRequestPolicyPresent'  = $false
	# Read-back, confirmation and switch helpers shared by the Set-CD* functions - internal
	'Confirm-CDChange'             = $false
	'Invoke-CDReadBack'            = $false
	'Test-CDPreferenceEntry'       = $false
	'Test-CDAsrRuleState'          = $false
	'Confirm-CDElevatedAction'     = $false
	'Confirm-CDLowering'           = $false
	'Get-CDLongPath'               = $false
	'Import-CDDefenderModule'      = $false
	'Write-CDUnconfirmedEvent'     = $false
	'New-CDConfirmForm'            = $false
	'Resolve-CDPromptPath'         = $false
	'Get-CDRiskyChange'            = $false
	'Assert-CDSwitchTrue'          = $false
	'Get-CDThreatActionValue'    = $false
	# Allowed-application path rule (Set-CDAllowedApplication -Add and the Allowed Applications tab) - internal
	'Test-CDAllowedApplicationPath' = $false
	# Event-log reader behind Get-CDEvent (2026-10-18) - internal
	'Read-CDEventLog'              = $false
	# Pipe session management - GUI process only
	'Open-CDPipeSession'           = $true
	'Close-CDPipeSession'          = $true
	'Get-CDSendRequestParam'      = $true
	'Test-CDPipeSession'           = $true
	# GUI launcher; the function that starts its process is internal
	'Invoke-CDGuiProcess'          = $false
	'Start-ConfigureDefenderGUI'   = $true
	# Vendored catch-audit utilities (2026-09-07) - Write-MyCatchAudit
	# is called only from inside a Catch block, never by a user, so it must be explicit here: this
	# table's own default for an UNLISTED name is $true (exported) - the opposite of a flat
	# FunctionsToExport list, where omission means hidden. Enable/Disable-MyCatchAudit,
	# Get-MyCatchAuditLog, Show-MyCatchAuditSummary, Clear-MyCatchAuditLog, and
	# Invoke-MyCatchAuditTriage are genuinely meant to be typed at the console, so they are left OUT
	# of this table (their default of $true is exactly what is wanted) but are still listed explicitly
	# in the manifest's FunctionsToExport for discoverability. Get-MyCatchAuditPersistPath (pure
	# internal plumbing) and Show-MyCatchAuditPendingNotice (called automatically from this module's
	# own init, 2026-09-10) need the same explicit-false treatment as Write-MyCatchAudit above.
	'Write-MyCatchAudit'              = $false
	'Get-MyCatchAuditPersistPath'     = $false
	'Show-MyCatchAuditPendingNotice'  = $false
	# 2026-09-16: Invoke-FileManagement (plumbing behind Clear-MyCatchAuditArchive) stays internal, same
	# explicit-false treatment as Write-MyCatchAudit above; Clear-MyCatchAuditArchive itself is meant to
	# be typed at the console, so it is deliberately left OUT of this table (default $true).
	'Invoke-FileManagement'          = $false
	# 2026-10-17: Write-MyLog is called by Invoke-FileManagement when -LogLevel > 0; vendored so that dependency is
	# satisfied inside this module. Internal plumbing, same explicit-false treatment as the rest of this block.
	'Write-MyLog'                    = $false
	# 2026-09-16: function-trace facility, full-module rollout - internal-only members need the same
	# explicit-false treatment as Write-MyCatchAudit above; Enable-/Disable-/Clear-MyFunctionTraceLog/
	# Clear-MyFunctionTraceArchive are meant to be typed at the console, so they default to exported by
	# NOT being listed here.
	'Write-MyFunctionTrace'         = $false
	'Get-MyFunctionTracePath'       = $false
	'Format-MyFunctionTraceLine'    = $false
	# Spill-import offer plumbing and the elevation / admin-path helpers it needs: internal only.
	'Request-MyCatchAuditSpillImport' = $false
	'Test-MyCatchAuditInteractive'    = $false
	'Invoke-MyElevatedScript'         = $false
	'Format-EscapedLiteral'           = $false
	'Get-MyTrustedSid'                = $false
	'Expand-MyFileRight'              = $false
	'Get-MyAclPolicy'                 = $false
	'Get-MyAclFinding'                = $false
	'Get-MyPathAclFinding'            = $false
	'Test-MyAdminOnlyPath'            = $false
}

#
# ASR Rules - ordered hashtable of GUID -> Description
# Source: https://docs.microsoft.com/en-us/microsoft-365/security/defender-endpoint/attack-surface-reduction-rules-reference
#
$script:ASRRules = [ordered]@{
	'01443614-cd74-433a-b99e-2ecdc07bfc25' = 'Block executable files from running unless they meet a prevalence, age, or trusted list criterion'
	'26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Block Office communication application from creating child processes'
	'3b576869-a4ec-4529-8536-b80a7769e899' = 'Block Office applications from creating executable content'
	'56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of exploited vulnerable signed drivers'
	'5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
	'75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Block Office applications from injecting code into other processes'
	'7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Block Adobe Reader from creating child processes'
	'92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
	'9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from the Windows local security authority subsystem (lsass.exe)'
	'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted and unsigned processes that run from USB'
	'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email client and webmail'
	'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Use advanced protection against ransomware'
	'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Block process creations originating from PSExec and WMI commands'
	'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JavaScript or VBScript from launching downloaded executable content'
	'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block all Office applications from creating child processes'
	'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
	'33ddedf1-c6e0-47cb-833e-de6133960387' = 'Block rebooting machine in Safe Mode (Safe Mode stays available from the Windows recovery screen)'
	'a8f5898e-1dc8-49a9-9878-85004b8a61e6' = 'Block Webshell creation for Servers (Windows Server only - not applied on Windows 10/11)'
	# Preview rules - not yet in stable Windows 10 release
	'c0033c00-d16d-4114-a5a0-5c8d8c0b966c' = 'Block use of copied or impersonated system tools (Preview)'
}

#
# ASR action bidirectional lookup: int <-> string
# Also includes Warn (6) which is a newer action type
#
$script:ASROptions = @{
	0        = 'Disabled'
	1        = 'Blocked'
	2        = 'Audit'
	6        = 'Warn'
	Disabled = 0
	Blocked  = 1
	Audit    = 2
	Warn     = 6
}

#
# Network Protection action bidirectional lookup
#
$script:NPOptions = @{
	0        = 'Disabled'
	1        = 'Enabled'
	2        = 'Audit'
	Disabled = 0
	Enabled  = 1
	Audit    = 2
}

# Event IDs used by Defender in the event log
$script:ASREventID = '1121'
$script:CFEventID  = '1123'

# Pipe session state - stored at module scope for GUI lifetime persistence
$script:CDPipeInfo          = $null
$script:CDSendRequestParams = $null
