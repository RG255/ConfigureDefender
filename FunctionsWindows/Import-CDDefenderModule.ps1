#requires -Version 5.0
Function Import-CDDefenderModule
{
	<#
		.SYNOPSIS
		On PowerShell 7 loads Microsoft's Defender module directly instead of through the Windows compatibility layer.

		.DESCRIPTION
		Internal helper, called once when ConfigureDefender loads (the GUI session, its background runspaces and the elevated
		pipe server all import this module, so all of them run it before their first Defender command).

		PowerShell 7 otherwise auto-loads Defender through the compatibility layer (a proxy module in a temp folder and a hidden
		Windows PowerShell 5.1 process). The real module is imported by its full path under System32, never by name, so a
		module called Defender elsewhere on PSModulePath is never taken, with -SkipEditionCheck.

		Windows has two copies with the same commands: Defender (as shipped with Windows) and ConfigDefender (kept up to date with the
		Defender platform). The second is used when it is there; on Windows 10 the first has no -ExclusionIpAddress.

		- Windows PowerShell 5.1 (no -SkipEditionCheck): nothing happens.
		- Already loaded from that path: nothing happens.
		- Already loaded through the layer (a proxy module): removed and replaced by the direct module.
		- Any other module called Defender or ConfigDefender: left alone.
		- A failed direct load is logged once (catch audit) and the layer is used as before; the caller sees no error.

		.PARAMETER PSMajorVersion
		The PowerShell major version. Defaults to the running one; a parameter so tests can exercise both paths.

		.OUTPUTS
		System.String: NotNeeded, AlreadyDirect, Direct, Replaced, LeftAlone or Layer (the layer is still in use).
	#>
	[CmdletBinding()]
	[OutputType([string])]
	param
	(
		[int]$PSMajorVersion = $PSVersionTable.PSVersion.Major
	)

	If (1 -band ($env:MyFunctionTraceEnabled -as [Int])) { Write-MyFunctionTrace }

	try
	{
		if ($PSMajorVersion -lt 7) { return 'NotNeeded' }

		$Folder = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\Modules'
		$Path = @('ConfigDefender', 'Defender') | ForEach-Object { '{0}\{1}\{1}.psd1' -f $Folder, $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
		if (-not $Path) { return 'Layer' }

		$Replaced = $false
		$Loaded = @(Get-Module -Name 'ConfigDefender', 'Defender')
		if (@($Loaded | Where-Object { [string]$_.Path -ilike ((Split-Path -Path $Path -Parent) + '\*') }).Count -gt 0) { return 'AlreadyDirect' }
		# The older of the two copies may stay loaded: the one imported last is used.
		foreach ($Module in @($Loaded | Where-Object { [string]$_.Path -inotlike ($Folder + '\*') }))
		{
			if ([string]$Module.Path -notmatch 'remoteIpMoProxy_') { return 'LeftAlone' }
			Remove-Module -Name $Module.Name -Force -ErrorAction Stop
			$Replaced = $true
		}

		Import-Module -Name $Path -SkipEditionCheck -Global -ErrorAction Stop
		return $(if ($Replaced) { 'Replaced' } else { 'Direct' })
	}
	catch
	{
		Write-MyCatchAudit -Source 'Import-CDDefenderModule: direct load failed, using the compatibility layer' -ErrorRecord $_
		return 'Layer'
	}
}
