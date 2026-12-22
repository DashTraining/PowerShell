<#
.SYNOPSIS
    Waits until a service stops (or a timeout expires), then restarts it.

.DESCRIPTION
    Lesson: monitor a service with a bounded loop and act on the same
    computer you monitored.

    Prerequisites:
    - Windows with the Service cmdlets (Get-Service/Start-Service).
    - Restarting a stopped service normally requires Administrator rights
      on the target computer.
    - The service must exist on the target computer.

.PARAMETER Name
    Name of the service to monitor.

.PARAMETER ComputerName
    Computer to monitor and restart. Defaults to localhost.

.PARAMETER TimeoutSeconds
    Maximum seconds to wait for the service to stop before giving up.
    Valid range is 1 to 3600; default is 60.

.EXAMPLE
    . '.\3.04 Watch-Service.ps1'
    Watch-Service -Name Spooler -ComputerName localhost -TimeoutSeconds 5

    Safe demonstration: while Spooler is running, the function waits up
    to 5 seconds and then reports that the timeout expired - it does not
    restart anything. To see the full path, stop the service yourself
    (elevated) and run the command again; the function then restarts it
    on the computer it monitored.

    Expected output on timeout:

        Service 'Spooler' on 'localhost' was still running after 5 seconds.

    Expected verbose output on the restart path:

        The Spooler service has been restarted

.Cleanup
    None required. Note: if you stopped a service manually to test the
    restart path, the function starts it again for you.
#>

function Watch-Service {
    # Waits until the service stops (or the timeout expires), then restarts it
    # on the same computer it monitors.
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

} # end of function