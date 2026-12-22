function Get-VolumeInfo {
     # TODO: Split this grab bag into focused lesson files; each should include prerequisites, a safe invocation, expected output, and cleanup where applicable.
     <#
    .SYNOPSIS
    Retrieves volumes from the specified computer.
    .PARAMETER DriveType
    Sets the type of volume to retrieve, either Fixed or Removable.
    .PARAMETER ComputerName
    Specifies which computer to access.
    .EXAMPLE
    .\ShowMeTheVolumes.ps1 -ComputerName localhost
    Gets hard drive volumes from the local computer.
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true,HelpMessage='Provide the type of disk, either Fixed or Removable.')]
        [ValidateSet('Fixed','Removable')]
        [string]$DriveType,

        [Parameter(Mandatory=$false)]
        [ValidateNotNullOrEmpty()]
        [Alias('CN')]
        [string]$ComputerName = 'localhost'
    )

    # TODO: Correct and explain the Win32_Volume DriveType mapping; Fixed and Removable are currently mapped to the opposite numeric values.
    switch ($DriveType) {
        'Fixed'      { $DriveTypeCode = 2 }
        'Removable'  { $DriveTypeCode = 3 }
    }

    Get-WmiObject -Class Win32_Volume -ComputerName $ComputerName |
    Where-Object DriveType -EQ $DriveTypeCode |
    Select-Object DriveLetter,FileSystem,DriveType,FreeSpace
}


function Set-ServiceStartMode {
    <#
    .SYNOPSIS
    Sets the start mode of a service.
    .PARAMETER Name
    Specifies the name of the service.
    .PARAMETER StartMode
    Sets the mode to Automatic or Manual.
    .EXAMPLE
    SetStart.ps1 -Name spooler -StartMode Manual
    Changes the start mode for the Print Spooler service to Manual.
    #>

    [CmdletBinding(SupportsShouldProcess=$True,ConfirmImpact="Medium")]
    param(
        [Parameter(Mandatory=$true)]
        [string]$Name,

        [Parameter(Mandatory=$false)]
        [ValidateSet("Automatic", "Manual")]
        [string]$StartMode = 'Automatic'
    )

    $Service = Get-WmiObject -Class Win32_Service -Filter "Name='$Name'"
    if (-not $Service) {
        Write-Error "Problem getting service $Name."
        break
    }
    if ($PSCmdlet.ShouldProcess("service $Name")) {
        $Service | Invoke-WmiMethod -Name ChangeStartMode -ArgumentList $StartMode
    }
}


function Find-InstalledProgram {
    <#
    .SYNOPSIS
    Finds the programs installed on a computer.
    .DESCRIPTION
    Finds programs as listed by Windows Installer for a specified computer.
    .PARAMETER Name
    Chooses which program to find. '*' lists all.
    .PARAMETER ComputerName
    Specifies which computer to query. Default is localhost.
    .EXAMPLE
    Find-InstalledProgram -Name PowerShell
    Lists installed programs with 'PowerShell' in the name.
    #>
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
            Write-Verbose "Getting installed programs matching '$Name' from computer $ComputerName."

            Get-CimInstance -ClassName Win32_InstalledWin32Program -CimSession $RepositoryConnection |
            Where-Object Name -Like "*$OneName*" |
            Select-Object -Property Name,Version
        } # end of foreach
    } # end of PROCESS
} # end of function


function Watch-Service {
    # Waits until the service stops (or the timeout expires), then restarts it on the same computer it monitors.
    # TODO: Add ShouldProcess support and cancellation.
    [CmdletBinding()]
    param(
        # Name of the service to monitor
        [Parameter(Mandatory=$true)]
        [string]$Name,
        [string]$ComputerName = 'localhost',
        # Maximum seconds to wait for the service to stop before giving up.
        [ValidateRange(1, 3600)]
        [int]$TimeoutSeconds = 60
    )

    # Loop until the service stops or the timeout expires
    $Deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        # Wait
        Start-Sleep -Seconds 2

        # Read the status of the service
        $Status = Get-Service -Name $Name -ComputerName $ComputerName |
                  Select-Object -ExpandProperty Status

        Write-Verbose "The $Name service is running"
    } while ($Status -eq 'Running' -and (Get-Date) -lt $Deadline)

    if ($Status -eq 'Running') {
        # Timeout expired before the service stopped; do not restart it.
        Write-Error "Service '$Name' on '$ComputerName' was still running after $TimeoutSeconds seconds."
        return
    }

    # Start the service on the same computer we monitored
    Start-Service -Name $Name -ComputerName $ComputerName

    Write-Verbose "The $Name service has been restarted"
    # Log and quit

} # END OF function


function Wait-DhcpAddress {

    # TODO: Add TimeoutSeconds and PollIntervalMilliseconds parameters, return the discovered address, and fail clearly when the timeout expires.

    while ((Get-NetIPAddress | ? AddressFamily -eq IPv4).SuffixOrigin -notcontains "Dhcp") {
        sleep -Milliseconds 20 # enough for other threads to be scheduled
    }
    Write-Verbose 'Found DHCP-assigned IPv4 address!'
} # END of function


function New-Password {
    # TODO: Present this as a random-token example or use a cryptographic RNG; fix the exclusive character bounds and guarantee the requested character classes.
    <#
    .SYNOPSIS
    Generates a random password.
    .DESCRIPTION
    Generates a password using random characters (capital letters) of a specified length.
    .PARAMETER PasswordLength
    Sets the length of the generated password.
    .EXAMPLE
    New-Password -Length 5 -IncludeDigits
    Generates a password that is eight characters long.
    #>

    [cmdletbinding()]
    param (
        [parameter(Mandatory=$true)]
        [ValidateRange(1,64)]
        [int]$Length,

        [switch]$IncludeUppercase = $true,

        [switch]$IncludeLowercase,

        [switch]$IncludeDigits
    )

    New-Variable -Name Password

    Write-Verbose "Generating a password of length $Length..."

    for ($i = 1; $i -le $Length; $i++) {
        # Initialize blank array
        [char[]]$CharsToChooseFrom = @()

        if ($IncludeUppercase) {
            $CharsToChooseFrom += Get-Random -Minimum 65 -Maximum 90
        }
        if ($IncludeLowercase) {
            $CharsToChooseFrom += Get-Random -Minimum 97 -Maximum 122
        }
        if ($IncludeDigits) {
             $CharsToChooseFrom += Get-Random -Minimum 48 -Maximum 57
        }
        $Password += $CharsToChooseFrom | Get-Random
    }

    Write-Output $Password
}

function Get-PowerEvent {
    <#
    .SYNOPSIS
    Retrieves sleep and shutdown events from the Windows System event log.
    .DESCRIPTION
    Queries System events 42 (sleep) and 109 (shutdown) using Get-WinEvent's server-side filter.
    Requires Windows and permission to read the System event log on the target computer.
    .PARAMETER ComputerName
    Specifies the computer whose System event log to query. Use localhost for this computer.
    .OUTPUTS
    PSCustomObject with TimeCreated, EventType, and Id properties.
    .EXAMPLE
    Get-PowerEvent -ComputerName localhost
    Gets sleep and shutdown events from the local computer's System log.
    #>

    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$ComputerName
    )

    Write-Debug "Querying System sleep and shutdown events on '$ComputerName'."

    try {
        # -ErrorAction Stop promotes query errors so this catch can add target context.
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 42, 109 } `
                     -ComputerName $ComputerName `
                     -ErrorAction Stop |
            Select-Object TimeCreated,
                @{ Name = 'EventType'; Expression = {
                    switch ($_.Id) {
                        42  { 'Sleep' }
                        109 { 'Shutdown' }
                    }
                } },
                Id
    } catch {
        throw "Failed to query the System event log on '$ComputerName'. $($_.Exception.Message)"
    }
}
