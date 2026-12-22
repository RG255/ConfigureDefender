#requires -Version 5.0
Function Open-CDPipeSession
{
	<#
		.SYNOPSIS
		Opens an elevated NamedPipe server for ConfigureDefender admin operations.

		.DESCRIPTION
		Called from the GUI on the first operation that requires elevation.
		If a session is already open and healthy it returns immediately.
		The session is stored in module-scope variables and remains open
		until Close-CDPipeSession is called (e.g. when the GUI exits).

		The elevated server imports the ConfigureDefender module so all
		Set-CD* and Get-CD* functions are available on the server side. The server also reads
			RequestPolicy.psd1 from the module folder (see the user guide). An optional administrator-only
			PipeOptions.psd1 under the common application data folder (ConfigureDefender subfolder) can set
			MaxMessageSize.
			The session is refused, before any UAC prompt, when RequestPolicy.psd1 is missing from the module folder (without it the elevated server would run unrestricted).

		.PARAMETER ModuleVersion
		Version of the ConfigureDefender module to load in the elevated server. Leave empty (the default) to
		use the version of the ConfigureDefender module actually running this function, derived at runtime so the
		server always loads the SAME code. A hardcoded version silently skews when the module is bumped (the
		0.2->0.3 migration hit exactly that); deriving it - like CommonScripts and VHDTools do - cannot skew.

		.EXAMPLE
		Open-CDPipeSession
		Open-CDPipeSession -ModuleVersion '0.2'
	#>
	[CmdletBinding()]
	param
	(
		[string]$ModuleVersion = ''
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	# Return immediately if a healthy session already exists
	# CDPipeInfo is the whole ServerClientParams; the PipeInfo Test-PipeSession wants is one level down.
	if ($script:CDPipeInfo)
	{
		if (Test-PipeSession -PipeInfo $script:CDPipeInfo.'PipeInfo') { return }
		# Stale or wedged session: stop it (force-stop if needed) BEFORE replacing it. Overwriting the stored session
		# without this orphaned the old elevated server with no way for Close-CDPipeSession to find it again.
		Close-CDPipeSession
	}

	# Identify the running ConfigureDefender module so the elevated server loads that exact version + path.
	# $ExecutionContext.SessionState.Module is the module that owns this function (ConfigureDefender).
	$Private:CDMod = $ExecutionContext.SessionState.Module

	if ($ModuleVersion)
	{
		# Explicit override: load the requested version BY NAME + VERSION. Do NOT pin Path to the running
		# module's psd1 - NamedPipe imports by Path when one is set, which would load the RUNNING version's
		# code under the requested label (the override would be silently ignored). Leaving Path null makes
		# NamedPipe fall back to Import-Module -Name ConfigureDefender -RequiredVersion <override>.
		$Private:CDVer  = $ModuleVersion
		$Private:CDPsd1 = $null
	}
	elseif ($Private:CDMod)
	{
		# Default: derive the exact running version + psd1 path so the server loads the SAME code.
		$Private:CDVer  = [String]$Private:CDMod.Version
		$Private:CDPsd1 = Join-Path -Path $Private:CDMod.ModuleBase -ChildPath ($Private:CDMod.Name + '.psd1')
	}
	else
	{
		# Neither an override nor a resolvable running module (e.g. dot-sourced outside module scope): fail
		# LOUD rather than spawning a server with an unresolved version, which NamedPipe cannot import.
		throw 'Open-CDPipeSession: cannot determine the ConfigureDefender version to load on the elevated server. Call it as a module function, or pass -ModuleVersion explicitly.'
	}

	# Preflight, before any UAC prompt: NamedPipe starts the elevated server with NO request restrictions when the module's own
	# RequestPolicy.psd1 is missing, so refuse to open the session at all. (A refusal is not a fault: not audited.)
	$Private:PolicyBase = if ($Private:CDPsd1) { Split-Path -Parent $Private:CDPsd1 } else { (Get-Module -ListAvailable -Name ConfigureDefender | Where-Object { [string]$_.Version -eq $Private:CDVer } | Select-Object -First 1).ModuleBase }
	if ($Private:PolicyBase -and -not (Test-CDRequestPolicyPresent -ModuleBase $Private:PolicyBase))
	{
		throw 'The elevated session was not started because RequestPolicy.psd1 is missing from the ConfigureDefender module folder; reinstall the module.'
	}

	try
	{
		$PipeOptions = @{
			AdminRequired        = $true
			WindowStyle          = 'Hidden'
			InfoDisplay          = 1
			NoExitOnError        = $false  # $false: a server-side error comes back in DataObject.Error for the caller to show; $true makes Send-Request also echo the whole error dump to the console
			ClientConnectTimeout = 30000   # ms; default 10000 is too short when UAC + module load are in the path
			RequestPolicy        = @{ RequirePolicyFile = $true }   # NamedPipe 0.22: no RequestPolicy.psd1 = every request refused (4516), not run unrestricted
			ModuleToLoad         = @{
				Name    = 'ConfigureDefender'
				Version = $Private:CDVer
				Path    = $Private:CDPsd1
			}
		}

		$OptionsPath = Join-Path -Path ([Environment]::GetFolderPath('CommonApplicationData')) -ChildPath 'ConfigureDefender\PipeOptions.psd1'
		# Optional machine-wide options file; only MaxMessageSize is read. NamedPipe checks that the file is admin-only and ignores
		# the value (with a warning) otherwise. No file = NamedPipe's default limit.
		if (Test-Path -LiteralPath $OptionsPath -PathType Leaf)
		{
			try
			{
				$Stored  = Import-PowerShellDataFile -LiteralPath $OptionsPath -ErrorAction Stop
				$MaxSize = Resolve-PipeMaxMessageSize -Value $Stored['MaxMessageSize'] -OptionsPath $OptionsPath
				if ($MaxSize) { $PipeOptions['MaxMessageSize'] = $MaxSize }
			}
			catch
			{
				Write-Warning ('ConfigureDefender: the pipe options file could not be read, so the default limits apply: ' + $_.Exception.Message)
				Write-MyCatchAudit -Source 'Open-CDPipeSession: reading the pipe options file' -ErrorRecord $_
			}
		}

		$Session = Start-PipeSession -MyParameters @{ Action = 'Invoke' } -Options $PipeOptions

		$script:CDPipeInfo          = $Session.'ServerClientParams'
		$script:CDSendRequestParams = $Session.'SendRequestParams'

		# Must stay $false (it is also in the options above): Send-Request is then silent on a server-side error and the caller shows DataObject.Error.
		# Callers must NOT add -NoExitOnError to Send-Request: the session parameters already carry the key (a second bind throws).
		$script:CDSendRequestParams.'NoExitOnError' = $false
	}
	catch
	{
		# A declined UAC prompt is an expected user choice: the caller still gets the exception (and its message), but it
		# is not audited. Any other failure is unexpected and is audited.
		if ($_.Exception.Message -notmatch 'operation was canceled by the user')
		{
			Write-MyCatchAudit -Source 'Open-CDPipeSession: starting elevated NamedPipe session' -ErrorRecord $_
		}
		throw
	}
}
