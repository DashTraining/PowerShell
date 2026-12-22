BeforeAll {
    # Import the module from source so tests always exercise the current code.
    # None of these tests require a Hyper-V host: the risky byte-patching logic is
    # exercised on synthetic files, and Repair-VMConfigurationFile is tested through
    # its guard paths and -WhatIf preview with mocked host dependencies.
    $script:modulePath = Join-Path $PSScriptRoot 'HyperVTools.psm1'
    Import-Module $script:modulePath -Force -ErrorAction Stop

    # Shared identity fixtures for the patching tests.
    $script:oldGuid = [guid]::NewGuid()
    $script:newGuid = [guid]::NewGuid()
    $script:oldName = 'LabVM0'   # same length as newName: the patcher pads/truncates to the old length
    $script:newName = 'FixVM1'
}

Describe 'Replace-ByteSequence' {

    It 'replaces a matching byte sequence' {
        $bytes  = [byte[]](0x41, 0x42, 0x43, 0x44)
        $find   = [byte[]](0x42, 0x43)
        $replace = [byte[]](0x58, 0x59)

        $result = Replace-ByteSequence -Bytes $bytes -Find $find -Replace $replace
        $result | Should -Be @(0x41, 0x58, 0x59, 0x44)
    }

    It 'replaces every occurrence' {
        $bytes   = [byte[]](0x41, 0x42, 0x41, 0x42)
        $find    = [byte[]](0x41, 0x42)
        $replace = [byte[]](0x58, 0x59)

        $result = Replace-ByteSequence -Bytes $bytes -Find $find -Replace $replace
        $result | Should -Be @(0x58, 0x59, 0x58, 0x59)
    }

    It 'leaves bytes untouched when there is no match' {
        $bytes   = [byte[]](0x01, 0x02, 0x03)
        $find    = [byte[]](0xAA, 0xBB)
        $replace = [byte[]](0xCC, 0xDD)

        $result = Replace-ByteSequence -Bytes $bytes -Find $find -Replace $replace
        $result | Should -Be @(0x01, 0x02, 0x03)
    }

    It 'throws when find and replace sequences differ in length' {
        # Unequal lengths would shift the file layout - refuse up front.
        { Replace-ByteSequence -Bytes ([byte[]](1, 2, 3)) -Find ([byte[]](1)) -Replace ([byte[]](2, 3)) } |
            Should -Throw '*same length*'
    }
}

Describe 'Update-VMBinaryIdentity' {

    It 'patches the text representations of the GUID and name (UTF-8 file)' {
        $file = Join-Path $env:TEMP ("hypervtools-utf8-{0}.vmcx" -f [guid]::NewGuid())
        $text = "VMName=$script:oldName`r`nVMId=$($script:oldGuid.Guid.ToUpperInvariant())`r`nid=$($script:oldGuid.Guid)"
        [System.IO.File]::WriteAllText($file, $text, [System.Text.Encoding]::UTF8)

        Update-VMBinaryIdentity -Path $file -OldGuid $script:oldGuid -NewGuid $script:newGuid -OldName $script:oldName -NewName $script:newName

        $content = [System.IO.File]::ReadAllText($file)
        $content | Should -Not -Match $script:oldName
        $content | Should -Not -Match $script:oldGuid.Guid
        $content | Should -Match $script:newName
        $content | Should -Match $script:newGuid.Guid

        Remove-Item $file -Force
    }

    It 'patches the text representations of the GUID and name (UTF-16 file)' {
        $file = Join-Path $env:TEMP ("hypervtools-unicode-{0}.vmcx" -f [guid]::NewGuid())
        $text = "VMName=$script:oldName`r`nVMId=$($script:oldGuid.Guid.ToUpperInvariant())`r`nid=$($script:oldGuid.Guid)"
        [System.IO.File]::WriteAllText($file, $text, [System.Text.Encoding]::Unicode)

        Update-VMBinaryIdentity -Path $file -OldGuid $script:oldGuid -NewGuid $script:newGuid -OldName $script:oldName -NewName $script:newName

        $content = [System.IO.File]::ReadAllText($file)
        $content | Should -Not -Match $script:oldName
        $content | Should -Not -Match $script:oldGuid.Guid
        $content | Should -Match $script:newName
        $content | Should -Match $script:newGuid.Guid

        Remove-Item $file -Force
    }

    It 'patches the binary (little-endian) representation of the GUID' {
        $file = Join-Path $env:TEMP ("hypervtools-binary-{0}.vmcx" -f [guid]::NewGuid())
        [System.IO.File]::WriteAllBytes($file, $script:oldGuid.ToByteArray())

        Update-VMBinaryIdentity -Path $file -OldGuid $script:oldGuid -NewGuid $script:newGuid -OldName $script:oldName -NewName $script:newName

        $bytes = [System.IO.File]::ReadAllBytes($file)
        $bytes | Should -Be $script:newGuid.ToByteArray()

        Remove-Item $file -Force
    }
}

Describe 'Rename-VMRecoveryArtifacts' {

    It 'renames files and directories that contain the old GUID' {
        $root = Join-Path $env:TEMP ("hypervtools-rename-{0}" -f [guid]::NewGuid())
        $oldDir = Join-Path $root $script:oldGuid.Guid.ToUpperInvariant()
        New-Item -ItemType Directory -Path $oldDir -Force | Out-Null
        New-Item -ItemType File -Path (Join-Path $oldDir ($script:oldGuid.Guid.ToUpperInvariant() + '.vmcx')) -Force | Out-Null
        New-Item -ItemType File -Path (Join-Path $oldDir 'other.txt') -Force | Out-Null

        Rename-VMRecoveryArtifacts -RootPath $root -OldGuid $script:oldGuid -NewGuid $script:newGuid -OldName $script:oldName -NewName $script:newName

        # The old GUID-named directory and file are gone; the new ones exist
        # (the file was inside the directory, so it moves with it).
        Test-Path (Join-Path $root $script:oldGuid.Guid.ToUpperInvariant()) | Should -BeFalse
        $newDir = Join-Path $root $script:newGuid.Guid.ToUpperInvariant()
        Test-Path $newDir | Should -BeTrue
        Test-Path (Join-Path $newDir ($script:newGuid.Guid.ToUpperInvariant() + '.vmcx')) | Should -BeTrue
        Test-Path (Join-Path $newDir 'other.txt') | Should -BeTrue

        Remove-Item $root -Recurse -Force
    }
}

Describe 'Get-VHDParentChain' {

    It 'throws when the disk path does not exist' {
        # Fail fast before any repair logic runs.
        { Get-VHDParentChain -Path 'Z:\no-such-disk.vhdx' } | Should -Throw '*does not exist*'
    }
}

Describe 'Repair-VMConfigurationFile' {

    BeforeAll {
        # Synthetic broken-VM record and host paths; nothing here touches a real host.
        $script:testVmId = [guid]::NewGuid()
        $script:labRoot  = Join-Path $env:TEMP ("hypervtools-lab-{0}" -f [guid]::NewGuid())
        New-Item -ItemType Directory -Path $script:labRoot -Force | Out-Null
    }

    AfterAll {
        Remove-Item $script:labRoot -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'throws when no broken VMs match the filter' {
        # The guard path: an empty candidate list must throw before anything is created.
        Mock Get-VMConfigurationFile -ModuleName HyperVTools { $null }

        { Repair-VMConfigurationFile -VMName 'NoSuchVM' -VhdPath 'X:\lab\leaf.avhdx' } |
            Should -Throw '*No broken VMs matched*'

        # Nothing was created anywhere.
        Get-ChildItem $script:labRoot -Recurse | Should -BeNullOrEmpty
    }

    It 'previews with -WhatIf and changes nothing' {
        # One synthetic broken VM; all host dependencies are mocked. -WhatIf must
        # return the summary object (Registered = $false) without creating the
        # recovery workspace.
        $configPath = Join-Path $script:labRoot 'Virtual Machines'
        Mock Get-VMConfigurationFile -ModuleName HyperVTools {
            [pscustomobject]@{
                ElementName             = 'LabVM'
                VMId                    = $script:testVmId.Guid.ToUpperInvariant()
                Status                  = 'OK'
                StatusDescriptions      = ''
                ConfigurationPath       = (Join-Path $configPath ($script:testVmId.Guid.ToUpperInvariant() + '.vmcx'))
                ConfigurationFileExists = $false
            }
        }
        Mock Get-VMHost -ModuleName HyperVTools {
            [pscustomobject]@{ VirtualMachinePath = $script:labRoot }
        }
        Mock Get-VHDParentChain -ModuleName HyperVTools {
            [pscustomobject]@{
                LeafPath    = 'X:\lab\leaf.avhdx'
                ParentChain = @('X:\lab\leaf.avhdx')
                VhdInfo     = $null
            }
        }
        Mock getVMGenerationFromDisk -ModuleName HyperVTools { 2 }
        Mock Select-VMRecoverySwitch -ModuleName HyperVTools { $null }

        $result = Repair-VMConfigurationFile -VMName 'LabVM' -VhdPath 'X:\lab\leaf.avhdx' -WhatIf

        $result.Count | Should -Be 1
        $result[0].VMName | Should -Be 'LabVM'
        $result[0].Registered | Should -BeFalse

        # The -WhatIf preview must not create the recovery workspace or any files.
        Get-ChildItem $script:labRoot -Recurse | Should -BeNullOrEmpty
    }
}