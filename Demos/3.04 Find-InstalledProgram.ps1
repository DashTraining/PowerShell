<#
.SYNOPSIS
    Finds the programs installed on a computer.

.DESCRIPTION
    Lesson: query installed programs with Get-CimInstance over an
    explicit CIM session, and clean the session up in an END block.

    Finds programs as listed by Windows Installer for a specified computer.

    Prerequisites:
    - Windows with the CIM cmdlets (built in to PowerShell 3.0 and later).
    - For the local computer (default), no special permissions are needed.
    - For a remote computer: -ComputerName must be reachable
      (the parameter is validated with Test-Connection before use), and
      -Credential may be needed if the target requires authentication.

.PARAMETER Name
    Chooses which program to find. '*' lists all. Accepts pipeline input.

.PARAMETER ComputerName
    Specifies which computer to query. Default is localhost.

.PARAMETER Credential
    Optional PSCredential for authenticating to a remote computer.

.EXAMPLE
    . '.\3.04 Find-InstalledProgram.ps1'
    Find-InstalledProgram -Name PowerShell

    Lists installed programs with 'PowerShell' in the name.
    Read-only, so it is safe to run anywhere.

    Expected output (shape; values vary per machine):

        Name                        Version
        ----                        -------
        PowerShell 7 Preview        7.0.0
        Microsoft  Visual Studio... 16.0.0

.Cleanup
    The function creates a CIM session in BEGIN and removes it in END
    (Remove-CimSession), so no session leaks after the pipeline finishes.
#>

function Find-InstalledProgram {
    param(
        [Parameter(Mandatory=$True,
                   HelpMessage='Provide an application name.',
                   ValueFromPipeline=$true)]
        [string[]]$Name,

        [parameter(Mandatory=$false)]
        [ValidateScript({ Test-Connection $_ -Quiet -Count 1 })]
        [Alias('cn')]
        [string]$ComputerName = 'localhost',

        [ValidateNotNull()]
        [System.Management.Automation.PSCredential]
        [System.Management.Automation.Credential()]
        $Credential = [System.Management.Automation.PSCredential]::Empty

    )
    BEGIN {
        $RepositoryConnection = New-CimSession -ComputerName $ComputerName -Credential $Credential
    }
    PROCESS {
        foreach ($OneName in $Name) {
            Write-Verbose "Getting installed programs matching '$OneName' from computer $ComputerName."

            Get-CimInstance -ClassName Win32_InstalledWin32Program -CimSession $RepositoryConnection |
            Where-Object Name -Like "*$OneName*" |
            Select-Object -Property Name,Version
        } # end of foreach
    } # end of PROCESS

    END {
        if ($RepositoryConnection) {
            Remove-CimSession -CimSession $RepositoryConnection
        }
    } # end of END
} # end of function