BeforeAll {
    # Load commands before mocking and build lightweight module metadata fixtures.
    Import-Module PowerShellGet -ErrorAction Stop
    $script:target = Join-Path $PSScriptRoot 'Remove-DuplicateModule.ps1'

    function New-AvailableModule($name, $version, $path, $prerelease = '') {
        [PSCustomObject]@{
            Name = $name
            Version = [version]$version
            ModuleBase = $path
            PrivateData = @{ PSData = @{ Prerelease = $prerelease } }
        }
    }

    function New-InstalledModule($name, $version, $path) {
        [PSCustomObject]@{
            Name = $name
            Version = [version]$version
            InstalledLocation = $path
            AdditionalMetadata = @{ IsPrerelease = 'false' }
        }
    }
}

Describe 'Remove-DuplicateModule' {
    BeforeEach {
        # Each test starts with one older and one newer version in matching locations.
        $global:RemoveDuplicateModuleTestAvailable = @(
            New-AvailableModule 'Example' '1.0' 'C:\Modules\Example\1.0'
            New-AvailableModule 'Example' '2.0' 'C:\Modules\Example\2.0'
        )
        $global:RemoveDuplicateModuleTestInstalled = @(
            New-InstalledModule 'Example' '1.0' 'C:\Modules\Example\1.0'
            New-InstalledModule 'Example' '2.0' 'C:\Modules\Example\2.0'
        )
        # Mocks isolate the script from real installed modules and prevent uninstallation.
        # Global fixtures remain visible when the script runs in its own scope.
        Mock Get-Module { $global:RemoveDuplicateModuleTestAvailable }
        Mock Get-InstalledModule { $global:RemoveDuplicateModuleTestInstalled }
        Mock Uninstall-Module {}
        Mock Write-Progress {}
    }

    AfterEach {
        # Remove shared fixtures so tests do not leak state into the session.
        Remove-Variable RemoveDuplicateModuleTestAvailable, RemoveDuplicateModuleTestInstalled -Scope Global
    }

    It 'uninstalls only older versions and returns successful removals' {
        # Bypass the confirmation prompt and inspect both output and uninstall arguments.
        $result = @(& $script:target -Confirm:$false -OutputRemovedModule)

        $result.Count | Should -Be 1
        $result[0].Name | Should -Be 'Example'
        $result[0].Version | Should -Be ([version]'1.0')
        Should -Invoke Uninstall-Module -Exactly 1 -ParameterFilter {
            $Name -eq 'Example' -and $RequiredVersion -eq '1.0'
        }
    }

    It 'does not uninstall or report removal with WhatIf' {
        $result = @(& $script:target -WhatIf -OutputRemovedModule)

        $result.Count | Should -Be 0
        Should -Invoke Uninstall-Module -Exactly 0
    }

    It 'preserves all copies of the newest version' {
        $global:RemoveDuplicateModuleTestAvailable += New-AvailableModule 'Example' '2.0' 'D:\Modules\Example\2.0'

        & $script:target -Confirm:$false

        Should -Invoke Uninstall-Module -Exactly 1 -ParameterFilter { $RequiredVersion -eq '1.0' }
    }

    It 'skips an older version present in multiple locations' {
        $global:RemoveDuplicateModuleTestAvailable += New-AvailableModule 'Example' '1.0' 'D:\Modules\Example\1.0'
        # Redirect the warning stream so the test can assert its message.
        $warnings = @(& $script:target -Confirm:$false 3>&1)

        $warnings | Should -Match 'ambiguous'
        Should -Invoke Uninstall-Module -Exactly 0
    }

    It 'skips an older version when the installed path does not match' {
        $global:RemoveDuplicateModuleTestInstalled[0].InstalledLocation = 'D:\Modules\Example\1.0'
        $warnings = @(& $script:target -Confirm:$false 3>&1)

        $warnings | Should -Match 'not managed'
        Should -Invoke Uninstall-Module -Exactly 0
    }

    It 'skips an older version when PowerShellGet reports multiple installations' {
        $global:RemoveDuplicateModuleTestInstalled += New-InstalledModule 'Example' '1.0' 'D:\Modules\Example\1.0'
        $warnings = @(& $script:target -Confirm:$false 3>&1)

        $warnings | Should -Match 'ambiguous'
        Should -Invoke Uninstall-Module -Exactly 0
    }

    It 'skips prerelease groups rather than sorting them as stable versions' {
        $global:RemoveDuplicateModuleTestAvailable[1].PrivateData.PSData.Prerelease = 'preview1'
        $warnings = @(& $script:target -Confirm:$false 3>&1)

        $warnings | Should -Match 'prerelease'
        Should -Invoke Uninstall-Module -Exactly 0
    }

    It 'skips prereleases visible only to PowerShellGet' {
        $global:RemoveDuplicateModuleTestInstalled[1].AdditionalMetadata.IsPrerelease = 'true'
        $warnings = @(& $script:target -Confirm:$false 3>&1)

        $warnings | Should -Match 'prerelease'
        Should -Invoke Uninstall-Module -Exactly 0
    }

    It 'reports uninstall failures without returning a successful removal' {
        # Simulate a terminating failure and verify it becomes a warning, not a result object.
        Mock Uninstall-Module { throw 'uninstall failed' }
        $result = @(& $script:target -Confirm:$false -OutputRemovedModule 3>&1)

        $result.Count | Should -Be 1
        $result[0].ToString() | Should -Match 'uninstall failed'
        $result[0] | Should -BeOfType 'System.Management.Automation.WarningRecord'
    }

    It 'reports discovery failures without uninstalling' {
        Mock Get-InstalledModule { throw 'discovery failed' }
        $warnings = @(& $script:target -Confirm:$false 3>&1)

        $warnings | Should -Match 'discovery failed'
        Should -Invoke Uninstall-Module -Exactly 0
    }
}
