#
#        _| _ __|_           Script:  profile.ps1
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@pwsh.tv
#

# Created   2011-12-17 in Hjelmeland, Norway
# Modified  2022-12-01 with new prompt function
#           2024-02-01 version check around PredictionSource
#           2026-12-22 reorganized: portable teaching content and
#                      machine-specific tweaks are now in clearly labeled
#                      sections, and every optional feature is guarded
#                      independently so the profile loads without red
#                      errors on any machine (issue #17).


# ============================================================================
# PORTABLE PROFILE IDEAS
# These work on any machine and any platform: no hard-coded machine paths,
# no Windows-only APIs, and nothing that depends on a specific alias,
# module, or drive being present.
# ============================================================================

# Turn off command prediction (guarded: PSReadLine may not be loaded)
if (Get-Command Set-PSReadLineOption -ErrorAction SilentlyContinue) {
    if ((Get-PSReadLineOption).PredictionSource) {
        Set-PSReadLineOption -PredictionSource None
    }
}

# Set up function for EDIT dependant on host
function edit {
    switch -Wildcard ($host.Name) {
        "* ISE *"   { ise $args }
        Default     { code -r $args }
    }
}

# Set up function to go to parent item
function .. {
    Set-Location -Path ..
}

# Set up variables for Special Folders
if (!(Test-Path Variable:\Desktop)) {
    $Desktop = [Environment]::GetFolderPath("Desktop")
}
if (!(Test-Path Variable:\Documents)) {
    $Documents = [Environment]::GetFolderPath("MyDocuments")
}

# Declare colors and the console prompt
# but running in the ISE we need to do coloring differently
# Defaults are set here (portable) so the prompt works even when the
# machine-specific color tweaks in the next section are skipped.
if ($host.Name -like "*ISE*") {
    $hostBg = 'Black' # $psISE.Options.ConsolePaneBackgroundColor
    $hostFg = 'White' # $psISE.Options.ConsolePaneForegroundColor
    $PromptFirstChar = [char]0xE0B0
} else {
    $hostBg = $Host.UI.RawUI.BackgroundColor
    $hostFg = 'White' # 'DarkGray'
    $PromptFirstChar = [char]0xE0B0
}
# Change the prompt
function prompt {
    if (Test-Path Variable:/PSDebugContext) {
        Write-Host -f $hostFg -b $hostBg '[DBG] ' -NoNewline }
    $CurrentLocation = $executionContext.SessionState.Path.CurrentLocation.Path.Split('\')
    if (($CurrentLocation.Count -gt 3)){
        $PromptPath = $($CurrentLocation[0], [char]0x2026, $CurrentLocation[-2], $CurrentLocation[-1] -join ('\'))
    } else {
        $PromptPath = $($pwd.path)
    }
    Write-Host -f $hostBg -b $hostFg "$PromptFirstChar $PromptPath " -NoNewline
    Write-Host -f $hostFg -b $hostBg "$([string]($PromptFirstChar) * ($NestedPromptLevel + 1))" -NoNewline
    return " "
}

# Don't run subsequent commands if in a Visual Studio Host
if ($host.Name -like "*Visual Studio*") {
    break
}


# ============================================================================
# MACHINE-SPECIFIC TWEAKS
# Everything below this line is OPTIONAL and depends on things that may or
# may not exist on a given machine (a specific folder path, an alias, the
# PSReadLine module, Windows-only APIs). Each feature is guarded
# independently: when its prerequisite is absent, the feature is skipped
# gracefully instead of raising red errors.
# ============================================================================

# Set up function to check if running elevated
# (Windows-only API; guarded so it returns $false on other platforms)
function amiadmin {
    try {
        [Security.Principal.WindowsIdentity]::GetCurrent().Groups -contains 'S-1-5-32-544'
    } catch {
        # Non-Windows platform or unavailable API: report "not elevated".
        $false
    }
}

# Make a drive for running demos.
# Guarded: the root below is machine-specific, so only create the
# PS: drive when that folder actually exists on this machine.
$DemoRoot = "$Documents\..\Projects\Training\PowerShell"
if (Test-Path $DemoRoot) {
    $null = New-PSDrive -Name 'PS' -PSProvider FileSystem -Root $DemoRoot
}

# Switch to PS: drive for demos.
# Falls back gracefully (DriveNotFoundException) when PS: was not created.
try {
    Set-Location PS:\Demo -ErrorAction Stop
} catch [System.Management.Automation.DriveNotFoundException] {
    Write-Host "PS: drive not found. Current location is documents folder!" -f Red -b White
    Set-Location $Documents
}


# Have some fun with the 'kill' command to prevent misuse
# Guarded: the alias may not exist (e.g. PowerShell 7+ sessions), so only
# remove it when it is actually defined.
if (Get-Alias -Name kill -ErrorAction SilentlyContinue) {
    Remove-Item Alias:\kill
}
function kill {
    Write-Host "`n`tKILL, v. To create a vacancy without nominating a successor." -ForegroundColor Cyan
    Write-Host "`t - Ambrose Bierce in `"The Devil's Dictionary`", published 1906`n" -ForegroundColor DarkCyan
    ### Write-Warning "Try to be more professional and use Stop-Process." -WarningAction Stop
}

# Set up some colors
# TODO: These should be based on current background color
$VisibleFG = 'DarkYellow'
# Do this only if running in Console and a FullLanguage session.
# See about_Language_Modes for a detailed explanation.
if (($host.Name -eq 'ConsoleHost') -and ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage')) {
	# Make errors more legible (guarded: PrivateData may be read-only)
    try { $host.PrivateData.ErrorBackgroundColor = 'white' } catch { }
    # Better color for strings (guarded: PSReadLine may not be loaded)
    if (Get-Module PSReadLine) {
        switch ((Get-Module PSReadline).Version.Major) {
            1 { Set-PSReadlineOption -TokenKind String -ForegroundColor Cyan }
            2 { Set-PSReadLineOption -Colors @{String = "Cyan"; Parameter = "Gray"; Operator = "Magenta"}}
        }
    }
    $VisibleFG = 'Yellow'
}


# Set host application window title to indicate when running elevated
# The version part is portable; the elevation marker needs Windows APIs,
# so it is guarded independently.
$host.ui.rawui.WindowTitle = "PowerShell {0}.{1}" -f $PSVersionTable.PSVersion.ToString().Split('.')[0..1]
try {
    $CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = new-object System.Security.principal.windowsprincipal($CurrentUser)
    if ($principal.IsInRole("Administrators")) {
        $host.ui.rawui.WindowTitle += ' [ELEVATED]'
    }
} catch {
    # Non-Windows platform: skip the [ELEVATED] marker.
}

Clear-Host
$artFile = Join-Path -Path $PSScriptRoot -ChildPath 'ASCII.psd1'
if ($host.Name -eq 'ConsoleHost' -and (Test-Path -Path $artFile)) {
    $artwork = Get-Random -InputObject (Import-PowerShellDataFile -Path $artFile).Artworks
    Write-Host -ForegroundColor DarkGray "`n$($artwork.Art)`n`n"
}
Write-Host -BackgroundColor DarkGray -ForegroundColor White ("    session launched at $(Get-Date -Format t)").PadRight((Get-Host).UI.RawUI.WindowSize.Width)
