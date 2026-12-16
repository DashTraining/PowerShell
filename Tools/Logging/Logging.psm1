function Get-ClassicEventLog {
    param(
        [string]$LogName,
        [string]$Source
    )

    $registeredLog = [System.Diagnostics.EventLog]::LogNameFromSourceName($Source, '.')
    if ([string]::IsNullOrEmpty($registeredLog)) {
        throw "Event source '$Source' is not registered."
    }
    if ($registeredLog -ne $LogName) {
        throw "Event source '$Source' is registered to '$registeredLog', not '$LogName'."
    }

    [System.Diagnostics.EventLog]::new($LogName, '.', $Source)
}

function Write-WorldsUltimateLog {
    <#
    .SYNOPSIS
        Writes a timestamped message to one or more logging destinations.
    .DESCRIPTION
        Writes plain text to the console, a file, Windows Event Log, or an HTTP
        endpoint. Destination failures are reported as PowerShell errors.
        No sensitive-data redaction is performed.
    .PARAMETER Message
        The message to log. Accepts strings from the pipeline.
    .PARAMETER Level
        Severity of the message.
    .PARAMETER Destination
        One or more destinations. Defaults to Console.
    .PARAMETER Path
        File path required by the File destination. Its parent must exist.
    .PARAMETER LogName
        Existing Windows Event Log name. Defaults to Application.
    .PARAMETER Source
        Existing event source registered to LogName; required for EventLog.
    .PARAMETER EventId
        Windows event ID, from 0 to 65535.
    .PARAMETER Uri
        HTTP or HTTPS endpoint required by the Http destination.
    .PARAMETER Headers
        Optional HTTP request headers.
    .PARAMETER TimeoutSec
        HTTP request timeout in seconds.
    .EXAMPLE
        Write-WorldsUltimateLog 'Started' -Destination Console, File -Path .\app.log
    .EXAMPLE
        'First', 'Second' | Write-WorldsUltimateLog -Level Warning
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Message,

        [ValidateSet('Debug', 'Information', 'Warning', 'Error', 'Critical')]
        [string]$Level = 'Information',

        [ValidateNotNullOrEmpty()]
        [ValidateSet('Console', 'File', 'EventLog', 'Http')]
        [string[]]$Destination = @('Console'),

        [string]$Path,
        [ValidateNotNullOrEmpty()]
        [string]$LogName = 'Application',
        [string]$Source,
        [ValidateRange(0, 65535)]
        [int]$EventId = 0,
        [uri]$Uri,
        [hashtable]$Headers,
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 30
    )

    begin {
        if ($Destination -contains 'File' -and [string]::IsNullOrWhiteSpace($Path)) {
            throw 'Path is required for the File destination.'
        }
        if ($Destination -contains 'EventLog') {
            if ([string]::IsNullOrWhiteSpace($Source)) {
                throw 'Source is required for the EventLog destination.'
            }
            if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
                throw 'The EventLog destination is available only on Windows.'
            }
        }
        if ($Destination -contains 'Http' -and (
            $null -eq $Uri -or -not $Uri.IsAbsoluteUri -or $Uri.Scheme -notin 'http', 'https'
        )) {
            throw 'An absolute HTTP or HTTPS Uri is required for the Http destination.'
        }
    }

    process {
        $entry = '{0} [{1}] {2}' -f [DateTimeOffset]::Now.ToString('o'), $Level.ToUpperInvariant(), $Message

        foreach ($sink in @('Console', 'File', 'EventLog', 'Http')) {
            if ($Destination -notcontains $sink) { continue }
            try {
                switch ($sink) {
                    'Console' { Write-Host $entry }
                    'File' {
                        Add-Content -LiteralPath $Path -Value $entry -Encoding UTF8 -ErrorAction Stop
                    }
                    'EventLog' {
                        $entryType = switch ($Level) {
                            'Warning'  { 'Warning' }
                            'Error'    { 'Error' }
                            'Critical' { 'Error' }
                            default    { 'Information' }
                        }
                        $eventLog = Get-ClassicEventLog -LogName $LogName -Source $Source
                        try {
                            $eventLog.WriteEntry($entry, [System.Diagnostics.EventLogEntryType]$entryType, $EventId)
                        } finally {
                            $eventLog.Dispose()
                        }
                    }
                    'Http' {
                        $request = @{
                            Uri         = $Uri
                            Method      = 'Post'
                            ContentType = 'text/plain; charset=utf-8'
                            Body        = [Text.Encoding]::UTF8.GetBytes($entry)
                            TimeoutSec  = $TimeoutSec
                            ErrorAction = 'Stop'
                        }
                        if ($null -ne $Headers) { $request.Headers = $Headers }
                        $null = Invoke-RestMethod @request
                    }
                }
            } catch {
                $exception = [InvalidOperationException]::new("Logging to $sink failed.", $_.Exception)
                $record = [System.Management.Automation.ErrorRecord]::new(
                    $exception, "Logging.$sink", [System.Management.Automation.ErrorCategory]::WriteError, $sink
                )
                $PSCmdlet.WriteError($record)
            }
        }
    }
}

Export-ModuleMember -Function Write-WorldsUltimateLog
