#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: 'Remove-DuplicateModule.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G


# Removes older versions of modules installed using PowerShellGet,
# preserving the latest available version of each module.
# Versions present in multiple locations are skipped because Uninstall-Module
# cannot target a single location. Prerelease modules are also skipped.

# Run as a cleanup task after using Update-Module!

# Enable -WhatIf and request confirmation before each uninstall.
[cmdletbinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    # Generates output object with Name and Version of removed module
    [switch]$OutputRemovedModule
)

Write-Progress -Activity 'Removing duplicate modules' `
               -CurrentOperation 'Getting list of installed modules' `
               -PercentComplete 0 `
               -Id 0

Write-Verbose 'Getting list of installed modules...'

# Find names with more than one distinct available version, not just multiple copies.
$Modules = @(Get-Module -ListAvailable -Verbose:$false -ErrorAction Stop)
$DuplicateModules = @($Modules | Group-Object Name | Where-Object {
    @($_.Group.Version | Sort-Object -Unique).Count -gt 1
})

Write-Verbose 'Starting module removal...'

$i = 1 # counter for progress bar

try {
    foreach ($m in $DuplicateModules) {
        Write-Progress -Activity 'Removing duplicate modules' `
                       -CurrentOperation "removal of $($m.Name)" `
                       -PercentComplete ($i++/$DuplicateModules.Count*100) `
                       -Id 0

        try {
            # Compare available modules with PowerShellGet's installation records.
            $parameters = @{
                Name = $m.Name
                AllVersions = $true
                ErrorAction = 'Stop'
            }
            # Include prereleases where supported so they can be excluded safely.
            if ((Get-Command Get-InstalledModule -ErrorAction Stop).Parameters.ContainsKey('AllowPrerelease')) {
                $parameters.AllowPrerelease = $true
            }
            $installed = @(Get-InstalledModule @parameters)
        } catch {
            Write-Warning "Could not inspect installed versions of $($m.Name): $($_.Exception.Message)"
            continue
        }

        # Numeric version sorting does not account for prerelease ordering.
        if (@($m.Group | Where-Object { $_.PrivateData.PSData.Prerelease }).Count -gt 0 -or
            @($installed | Where-Object {
                $_.AdditionalMetadata.IsPrerelease -eq 'true' -or [string]$_.Version -match '-'
            }).Count -gt 0) {
            Write-Warning "Skipping $($m.Name): prerelease versions require manual review."
            continue
        }

        # Sort versions numerically and leave the final, newest version untouched.
        $versions = @($m.Group | Group-Object Version | Sort-Object { [version]$_.Name })
        for ($j = 0; $j -lt $versions.Count - 1; $j++) {
            $version = [version]$versions[$j].Name
            $locations = @($versions[$j].Group.ModuleBase | Sort-Object -Unique)
            $installedVersion = @($installed | Where-Object { [version]$_.Version -eq $version })

            # Uninstall-Module targets name and version, so require one matching location.
            if ($locations.Count -ne 1 -or $installedVersion.Count -ne 1 -or
                -not $locations[0] -or -not $installedVersion[0].InstalledLocation -or
                $locations[0].TrimEnd('\', '/') -ne $installedVersion[0].InstalledLocation.TrimEnd('\', '/')) {
                Write-Warning "Skipping $($m.Name) version ${version}: its installation location is ambiguous or not managed by PowerShellGet."
                continue
            }

            # Confirm once here; suppress the nested uninstall's confirmation prompt.
            if ($PSCmdlet.ShouldProcess("$($m.Name) version $version at $($locations[0])", 'Uninstall module')) {
                try {
                    Uninstall-Module -Name $m.Name -RequiredVersion $version.ToString() -Force -Confirm:$false -ErrorAction Stop | Out-Null
                    # Report only removals that completed without an error.
                    if ($OutputRemovedModule) {
                        [PSCustomObject]@{ Name = $m.Name; Version = $version }
                    }
                    Write-Verbose "Removed $($m.Name) version $version."
                } catch {
                    Write-Warning "Could not remove $($m.Name) version ${version}: $($_.Exception.Message)"
                }
            }
        }
        Write-Verbose "Newest available version of $($m.Name) is $($versions[-1].Name)."
    }
} finally {
    # Clear progress even if processing stops with an error.
    Write-Progress -Activity 'Removing duplicate modules' -Id 0 -Completed
}
Write-Verbose "DONE."
