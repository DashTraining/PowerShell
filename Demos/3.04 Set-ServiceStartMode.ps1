<#
.SYNOPSIS
    Sets the start mode of a service using CIM.

.DESCRIPTION
    Lesson: change a service's start mode with Invoke-CimMethod,
    gated by ShouldProcess so you can preview changes safely.

    Prerequisites:
    - Windows with the CIM cmdlets (built in to PowerShell 3.0 and later).
    - Administrator rights on the target computer (changing a service's
      start mode is a privileged operation).
    - The service must exist; the function reports an error otherwise.

.PARAMETER Name
    Specifies the name of the service.

.PARAMETER StartMode
    Sets the mode to Automatic or Manual. Defaults to Automatic.

.EXAMPLE
    . '.\3.04 Set-ServiceStartMode.ps1'
    Set-ServiceStartMode -Name spooler -StartMode Manual -WhatIf

    Safe preview: -WhatIf shows what would change without touching
    the service. Remove -WhatIf to actually apply the change
    (run from an elevated session).

    Expected output with -WhatIf (message text varies):

        What output: service spooler will be changed to Manual start mode.

    To undo the change, set the mode back:

        Set-ServiceStartMode -Name spooler -StartMode Automatic

.Cleanup
    Restore the service's original start mode after experimenting
    (see the second example above).
#>

function Set-ServiceStartMode {
    [CmdletBinding(SupportsShouldProcess=$True,ConfirmImpact="Medium")]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Name,

        [Parameter(Mandatory=$false)]
        [ValidateSet("Automatic", "Manual")]
        [string]$StartMode = 'Automatic'
    )

    $Service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    if (-not $Service) {
        Write-Error "Problem getting service $Name."
        break
    }
    if ($PSCmdlet.ShouldProcess("service $Name")) {
        $Service | Invoke-CimMethod -MethodName ChangeStartMode -Arguments @{ StartMode = $StartMode }
    }
} # end of function