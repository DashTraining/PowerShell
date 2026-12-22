<#
.SYNOPSIS
    Waits for a DHCP-assigned IPv4 address to appear.

.DESCRIPTION
    Lesson: poll Get-NetIPAddress until an IPv4 address with a DHCP
    SuffixOrigin shows up, with a timeout so the wait can never hang
    forever.

    Prerequisites:
    - Windows 8/10/Server 2012 or later (Get-NetIPAddress is part of
      the NetAdapter/DeliveryOptimization-era NetIPv4 cmdlets; it ships
      with Windows 8+).
    - At least one IPv4 interface that obtains its address from DHCP
      (typical for client machines on a home/office network).
    - No special permissions; the query is read-only.

.EXAMPLE
    . '.\3.04 Wait-DhcpAddress.ps1'
    Wait-DhcpAddress

    Safe, read-only: on a machine with a DHCP-assigned IPv4 address it
    returns immediately. On a machine with only static addressing it
    gives up after the timeout instead of hanging.

    Expected output on success (verbose):

        Found DHCP-assigned IPv4 address!

    Expected output on timeout:

        No DHCP-assigned IPv4 address was found within 30 seconds.

.Cleanup
    None required - the function only reads network configuration.
#>

function Wait-DhcpAddress {

    [int]$TimeoutSeconds = 30

    # Compute the deadline once, up front, so the timeout check can never
    # compare "now" against a moving target.
    $Deadline = (Get-Date).AddSeconds($TimeoutSeconds)

    while ((Get-NetIPAddress | Where-Object AddressFamily -eq IPv4).SuffixOrigin -notcontains "Dhcp") {
        if ((Get-Date) -ge $Deadline) {
            Write-Error "No DHCP-assigned IPv4 address was found within $TimeoutSeconds seconds."
            return
        }
        Start-Sleep -Milliseconds 20 # enough for other threads to be scheduled
    }
    Write-Verbose 'Found DHCP-assigned IPv4 address!'
} # end of function