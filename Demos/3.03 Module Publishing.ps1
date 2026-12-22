#           _          _       
#        __| |____ ___| |__    
#       / _  |__  / __| '_ \           Script: '3.03 Module Publishing.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G 


# Demo code for final stages of module creation.

# To be used in advanced courses like the MOC 55039 or custom classes.
# Makes sense only in combination with my ServiceTools module.
# NOTE: This demo now runs in an isolated per-user lab under %TEMP% (replaces the
# old T:\ SMB share): no admin rights, no fixed drive letter, no hostname required.
break # STOP RUNNING

# Prerequisite check: the ServiceTools module must be available for this demo.
if (-not (Get-Module ServiceTools -ListAvailable)) {
    Write-Warning 'ServiceTools module not found. Install it first (Install-Module ServiceTools -Scope CurrentUser) or skip this demo.'
    break
}

# Isolated per-user lab directory (replaces the old T:\ SMB repository).
$labRoot = Join-Path $env:TEMP 'ModulePublishingLab'
New-Item -Path $labRoot -ItemType Directory -Force | Out-Null



# CREATING EXTERNAL HELP

# How does Get-ChildItem hold its help content?
Set-Location (Get-Command Get-ChildItem).Module.ModuleBase
Get-Command Get-ChildItem | Select-Object -ExpandProperty HelpFile
Invoke-Item (Get-Command Get-ChildItem | select -ExpandProperty HelpFile)

# Prerequisite (CurrentUser scope: no admin rights needed)
Install-Module Platyps -Scope CurrentUser

Set-Location (Get-Module ServiceTools -ListAvailable).ModuleBase
New-Item -Path . -ItemType Directory -Name 'HelpSource'
New-MarkdownHelp -Module ServiceTools -OutputFolder .\HelpSource -WithModulePage

# Open the generated help in VS Code (skip gracefully if the 'code' CLI is not installed)
if (Get-Command code -ErrorAction SilentlyContinue) {
    code .\HelpSource\Get-ServiceStartInfo.md
    code .\HelpSource\ServiceTools.md
} else {
    Write-Warning "'code' CLI not found - open the .md files in .\HelpSource manually."
}

(Get-Culture).Name
New-ExternalHelp -Path .\HelpSource -OutputPath ((Get-Culture).Name)



# ANALYZING YOUR SCRIPT
# This is a requirement for publishing into places like the PowerShell Gallery

# Prerequisite (CurrentUser scope: no admin rights needed)
Install-Module PSScriptAnalyzer -Scope CurrentUser

Get-ScriptAnalyzerRule
Write-Host -f White -b DarkCyan "There are $((Get-ScriptAnalyzerRule).Count) rules analyzed"

Set-Location (Get-Module ServiceTools -ListAvailable).ModuleBase
Invoke-ScriptAnalyzer .\ServiceTools.psm1 -ReportSummary



# PUBLISHING TO YOUR OWN PACKAGE PROVIDER

# Create module manifest
Set-Location (Get-Module ServiceTools -ListAvailable).ModuleBase
New-ModuleManifest -Path .\ServiceTools.psd1 `
                   -Guid (New-Guid) `
                   -Author 'Paul Dash' `
                   -Description 'Tools for working with Windows system services.' `
                   -RootModule 'ServiceTools.psm1' `
                   -FunctionsToExport Get-ServiceStartInfo

Test-ModuleManifest .\ServiceTools.psd1

# Create repository and publish (isolated per-user lab: local path, no SMB share,
# no T:\ drive, no admin rights, no hardcoded hostname)
$lr = 'LocalRepository'
$repoPath = Join-Path $labRoot $lr

New-Item -Path $repoPath -ItemType Directory -Force | Out-Null
Register-PSRepository -Name $lr -SourceLocation $repoPath -InstallationPolicy Trusted

# REMEMBER to remove the HelpSource directory before publishing!
Publish-Module -Path . -Repository $lr



# DONE!

### Repository Cleanup (rollback: remove everything the demo created)
Unregister-PSRepository -Name $lr
Remove-Item $labRoot -Recurse -Force
