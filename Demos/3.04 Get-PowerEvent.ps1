<#
.SYNOPSIS
    Retrieves sleep and shutdown events from the Windows System event log.

.DESCRIPTION
    Lesson: query the event log efficiently with Get-WinEvent's
    server-side -FilterHashtable instead of filtering client-side.

    Queries System events 42 (sleep) and 109 (shutdown) using Get-WinEvent's server-side filter.

    Prerequisites:
    - Windows with the Get-WinEvent cmdlet (PowerShell 3.0 and later).
    - Permission to read the System event log on the target computer
      (ordinary users can read the System log on their own machine).

.PARAMETER ComputerName
    Specifies the computer whose System event log to query. Use localhost for this computer.

.OUTPUTS
    PSCustomObject with TimeCreated, EventType, and Id properties.

.EXAMPLE
    . '.\3.04 Get-PowerEvent.ps1'
    Get-PowerEvent -ComputerName localhost

    Gets sleep and shutdown events from the local computer's System log.
    Read-only, so it is safe to run anywhere.

    Expected output (shape; values vary per machine):

        TimeCreated          EventType Id
        -----------          --------- --
        2021-05-01 08:15:33  Sleep     42
        2021-05-01 20:02:10  Shutdown  109

.Cleanup
    None required - the function only reads the event log.
#>

function Get-PowerEvent {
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
} # end of function