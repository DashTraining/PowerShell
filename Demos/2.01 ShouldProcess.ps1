#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '2.01 ShouldProcess.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G


# Demonstrates ShouldProcess functionality with WhatIf and Confirm common parameters

#region Set up the sample resources
# Run in an elevated Windows PowerShell session: this demo writes one file on T: and one key under HKLM.
$SampleFilePath = 'T:\File.dat'
$SampleRegistryPath = 'HKLM:\SOFTWARE\Key'

'Sample file and registry key created:'
Get-Item -LiteralPath $SampleFilePath, $SampleRegistryPath
#endregion


# The function supports WhatIf and Confirm through ShouldProcess.
function TestWhatIf {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter(Mandatory)]
        [string]$RegistryPath
    )

    # Separate calls give each confirmation an accurate target and action.
    if ($PSCmdlet.ShouldProcess($FilePath, 'Remove sample file')) {
        Remove-Item -LiteralPath $FilePath -Force -ErrorAction Stop
    }
    if ($PSCmdlet.ShouldProcess($RegistryPath, 'Remove sample registry key')) {
        Remove-Item -LiteralPath $RegistryPath -Recurse -Force -ErrorAction Stop
    }
}


# Preview: WhatIf messages should name both exact targets; neither resource should be removed.
TestWhatIf -FilePath $SampleFilePath -RegistryPath $SampleRegistryPath -WhatIf
'Both samples should still exist after WhatIf:'
[pscustomobject]@{
    FileExists     = Test-Path -LiteralPath $SampleFilePath
    RegistryExists = Test-Path -LiteralPath $SampleRegistryPath
}


# Confirm: answer Yes or No separately for the file and registry key.
TestWhatIf -FilePath $SampleFilePath -RegistryPath $SampleRegistryPath -Confirm
'Check the same targets after confirmation; declined targets remain:'
[pscustomobject]@{
    FileExists     = Test-Path -LiteralPath $SampleFilePath
    RegistryExists = Test-Path -LiteralPath $SampleRegistryPath
}

# If you want to rerun setup, remove only the remaining sample targets after verifying their paths.
