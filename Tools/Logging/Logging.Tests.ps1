BeforeAll {
    Import-Module "$PSScriptRoot\Logging.psm1" -Force
}

Describe 'Write-WorldsUltimateLog' {
    Context 'interface and entries' {
        It 'exports only the public logging function' {
            @(Get-Command -Module Logging).Name | Should -Be @('Write-WorldsUltimateLog')
        }

        It 'writes the default information entry to the host without success output' {
            Mock Write-Host {} -ModuleName Logging
            $output = @(Write-WorldsUltimateLog 'started')
            $output.Count | Should -Be 0
            Should -Invoke Write-Host -ModuleName Logging -Times 1 -Exactly -ParameterFilter {
                $Object -match '^\d{4}-\d\d-\d\dT.* \[INFORMATION\] started$'
            }
        }

        It 'appends pipeline messages to a literal file with a round-trip timestamp' {
            $path = Join-Path $TestDrive 'log[1].txt'
            'first', 'second' | Write-WorldsUltimateLog -Level warning -Destination File -Path $path

            $lines = @(Get-Content -LiteralPath $path)
            $lines.Count | Should -Be 2
            ($lines[0] -match '^(\S+) \[WARNING\] first$') | Should -BeTrue
            $timestamp = [DateTimeOffset]::MinValue
            [DateTimeOffset]::TryParseExact(
                $Matches[1], 'o', [Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None, [ref]$timestamp
            ) | Should -BeTrue
            $lines[1] | Should -Match ' \[WARNING\] second$'
        }

        It 'preserves whitespace and newlines in messages' {
            $path = Join-Path $TestDrive 'multiline.txt'
            Write-WorldsUltimateLog "  first`nsecond  " -Destination File -Path $path
            (Get-Content -LiteralPath $path -Raw).TrimEnd("`r", "`n") |
                Should -Match ' \[INFORMATION\]   first\nsecond  $'
        }

        It 'writes duplicated destinations only once' {
            Mock Write-Host {} -ModuleName Logging
            Write-WorldsUltimateLog 'once' -Destination Console, console
            Should -Invoke Write-Host -ModuleName Logging -Times 1 -Exactly
        }
    }

    Context 'validation' {
        It 'rejects invalid <name>' -TestCases @(
            @{ name = 'empty message'; parameters = @{ Message = '' } }
            @{ name = 'null message'; parameters = @{ Message = $null } }
            @{ name = 'level'; parameters = @{ Message = 'test'; Level = 'Unknown' } }
            @{ name = 'destination'; parameters = @{ Message = 'test'; Destination = 'Unknown' } }
            @{ name = 'empty destinations'; parameters = @{ Message = 'test'; Destination = @() } }
            @{ name = 'empty log name'; parameters = @{ Message = 'test'; LogName = '' } }
            @{ name = 'negative event ID'; parameters = @{ Message = 'test'; EventId = -1 } }
            @{ name = 'oversized event ID'; parameters = @{ Message = 'test'; EventId = 65536 } }
            @{ name = 'zero timeout'; parameters = @{ Message = 'test'; TimeoutSec = 0 } }
            @{ name = 'negative timeout'; parameters = @{ Message = 'test'; TimeoutSec = -1 } }
            @{ name = 'timeout above maximum'; parameters = @{ Message = 'test'; TimeoutSec = 301 } }
            @{ name = 'oversized timeout'; parameters = @{ Message = 'test'; TimeoutSec = 2147483648 } }
        ) {
            param($name, $parameters)
            { Write-WorldsUltimateLog @parameters -ErrorAction Stop } | Should -Throw
        }

        It 'validates <name> before writing any selected destination' -TestCases @(
            @{ name = 'missing path'; parameters = @{ Destination = @('Console', 'File') } }
            @{ name = 'whitespace path'; parameters = @{ Destination = @('Console', 'File'); Path = '  ' } }
            @{ name = 'missing source'; parameters = @{ Destination = @('Console', 'EventLog') } }
            @{ name = 'whitespace source'; parameters = @{ Destination = @('Console', 'EventLog'); Source = '  ' } }
            @{ name = 'missing URI'; parameters = @{ Destination = @('Console', 'Http') } }
            @{ name = 'relative URI'; parameters = @{ Destination = @('Console', 'Http'); Uri = '/logs' } }
            @{ name = 'unsupported URI scheme'; parameters = @{ Destination = @('Console', 'Http'); Uri = 'ftp://example.com' } }
        ) {
            param($name, $parameters)
            Mock Write-Host {} -ModuleName Logging
            { Write-WorldsUltimateLog 'test' @parameters -ErrorAction Stop } | Should -Throw
            Should -Invoke Write-Host -ModuleName Logging -Times 0 -Exactly
        }

        It 'rejects EventLog on non-Windows systems' -Skip:([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
            { Write-WorldsUltimateLog 'test' -Destination EventLog -Source 'source' } |
                Should -Throw '*only on Windows*'
        }
    }

    Context 'file destination' {
        It 'preserves existing content when appending' {
            $path = Join-Path $TestDrive 'existing.txt'
            Set-Content -LiteralPath $path -Value 'existing' -Encoding UTF8
            $message = 'caf' + [char]0xE9
            Write-WorldsUltimateLog $message -Destination File -Path $path
            $lines = @(Get-Content -LiteralPath $path)
            $lines.Count | Should -Be 2
            $lines[0] | Should -Be 'existing'
            $lines[1].EndsWith(" [INFORMATION] $message") | Should -BeTrue
        }

        It 'reports a missing parent directory as a file error' {
            $path = Join-Path $TestDrive 'does-not-exist\log.txt'
            { Write-WorldsUltimateLog 'test' -Destination File -Path $path -ErrorAction Stop } |
                Should -Throw '*Logging to File failed*'
            Test-Path -LiteralPath $path | Should -BeFalse
        }
    }

    Context 'Windows Event Log destination' -Skip:([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        BeforeEach {
            $fakeLog = [pscustomobject]@{
                Entries = [Collections.Generic.List[object]]::new()
                Disposed = $false
            }
            $fakeLog | Add-Member -MemberType ScriptMethod -Name WriteEntry -Value {
                param($message, $entryType, $eventId)
                $this.Entries.Add([pscustomobject]@{ Message = $message; EntryType = $entryType; EventId = $eventId })
            }
            $fakeLog | Add-Member -MemberType ScriptMethod -Name Dispose -Value { $this.Disposed = $true }
            Mock Get-ClassicEventLog { $fakeLog } -ModuleName Logging
        }

        It 'maps <level> to <eventType>' -TestCases @(
            @{ level = 'Debug'; eventType = 'Information' }
            @{ level = 'Information'; eventType = 'Information' }
            @{ level = 'Warning'; eventType = 'Warning' }
            @{ level = 'Error'; eventType = 'Error' }
            @{ level = 'Critical'; eventType = 'Error' }
        ) {
            param($level, $eventType)
            Write-WorldsUltimateLog 'event' -Level $level -Destination EventLog -Source 'ExistingSource'
            Should -Invoke Get-ClassicEventLog -ModuleName Logging -Times 1 -Exactly -ParameterFilter {
                $LogName -eq 'Application' -and $Source -eq 'ExistingSource'
            }
            $fakeLog.Entries.Count | Should -Be 1
            $fakeLog.Entries[0].EventId | Should -Be 0
            $fakeLog.Entries[0].EntryType | Should -Be ([System.Diagnostics.EventLogEntryType]$eventType)
            $fakeLog.Entries[0].Message.EndsWith(" [$($level.ToUpperInvariant())] event") | Should -BeTrue
            $fakeLog.Disposed | Should -BeTrue
        }

        It 'forwards custom log names and event ID boundary <id>' -TestCases @(
            @{ id = 0 }
            @{ id = 65535 }
        ) {
            param($id)
            Write-WorldsUltimateLog 'event' -Destination EventLog -LogName 'Custom' -Source 'ExistingSource' -EventId $id
            Should -Invoke Get-ClassicEventLog -ModuleName Logging -Times 1 -Exactly -ParameterFilter {
                $LogName -eq 'Custom' -and $Source -eq 'ExistingSource'
            }
            $fakeLog.Entries[0].EventId | Should -Be $id
        }

        It 'disposes the EventLog instance if writing fails' {
            $fakeLog | Add-Member -MemberType ScriptMethod -Name WriteEntry -Force -Value { throw 'write failure' }
            { Write-WorldsUltimateLog 'event' -Destination EventLog -Source 'ExistingSource' -ErrorAction Stop } |
                Should -Throw '*Logging to EventLog failed*'
            $fakeLog.Disposed | Should -BeTrue
        }
    }

    Context 'Event Log source verification' -Skip:([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        It 'has the required .NET WriteEntry overload' {
            $overload = [System.Diagnostics.EventLog].GetMethod('WriteEntry', [type[]]@(
                [string], [System.Diagnostics.EventLogEntryType], [int]
            ))
            $overload | Should -Not -BeNullOrEmpty
        }

        It 'opens an existing correctly registered source without writing' {
            if (-not [System.Diagnostics.EventLog]::SourceExists('PowerShell')) {
                Set-ItResult -Skipped -Because 'The PowerShell event source is not registered.'
                return
            }
            $logName = [System.Diagnostics.EventLog]::LogNameFromSourceName('PowerShell', '.')
            $eventLog = & (Get-Module Logging) {
                param($name)
                Get-ClassicEventLog -LogName $name -Source 'PowerShell'
            } $logName.ToUpperInvariant()
            try {
                $eventLog.Log | Should -Be $logName
                $eventLog.Source | Should -Be 'PowerShell'
            } finally {
                $eventLog.Dispose()
            }
        }

        It 'rejects a source registered to a different log before writing' {
            if (-not [System.Diagnostics.EventLog]::SourceExists('PowerShell')) {
                Set-ItResult -Skipped -Because 'The PowerShell event source is not registered.'
                return
            }
            $result = @(Write-WorldsUltimateLog 'event' -Destination EventLog -Source 'PowerShell' `
                -LogName 'NotTheRegisteredLog' -ErrorAction Continue 2>&1)
            $result.Count | Should -Be 1
            $result[0].FullyQualifiedErrorId | Should -Match '^Logging\.EventLog,'
            $result[0].Exception.InnerException.Message | Should -Match 'registered to'
        }

        It 'reports an unregistered source instead of writing' {
            $source = 'LoggingTest-' + [guid]::NewGuid().ToString()
            $result = @(Write-WorldsUltimateLog 'event' -Destination EventLog -Source $source `
                -ErrorAction Continue 2>&1)
            $result.Count | Should -Be 1
            $result[0].FullyQualifiedErrorId | Should -Match '^Logging\.EventLog,'
            $result[0].Exception.InnerException | Should -Not -BeNullOrEmpty
        }
    }

    Context 'HTTP destination' {
        It 'posts UTF-8 bytes with headers and discards the response' {
            Mock Invoke-RestMethod { 'response' } -ModuleName Logging
            $message = 'caf' + [char]0xE9
            $output = @(Write-WorldsUltimateLog $message -Destination Http -Uri 'https://example.com/logs' `
                -Headers @{ 'X-Test' = 'value' } -TimeoutSec 7)
            $output.Count | Should -Be 0
            Should -Invoke Invoke-RestMethod -ModuleName Logging -Times 1 -Exactly -ParameterFilter {
                $Method -eq 'Post' -and $Uri.AbsoluteUri -eq 'https://example.com/logs' -and
                $ContentType -eq 'text/plain; charset=utf-8' -and $TimeoutSec -eq 7 -and
                $Headers['X-Test'] -eq 'value' -and
                [Text.Encoding]::UTF8.GetString($Body).EndsWith(" [INFORMATION] $message")
            }
        }

        It 'uses the default timeout and accepts HTTP without headers' {
            Mock Invoke-RestMethod {} -ModuleName Logging
            Write-WorldsUltimateLog 'test' -Destination Http -Uri 'http://localhost/logs'
            Should -Invoke Invoke-RestMethod -ModuleName Logging -Times 1 -Exactly -ParameterFilter {
                $TimeoutSec -eq 30 -and $null -eq $Headers
            }
        }

        It 'accepts timeout boundary <seconds>' -TestCases @(
            @{ seconds = 1 }
            @{ seconds = 300 }
        ) {
            param($seconds)
            Mock Invoke-RestMethod {} -ModuleName Logging
            Write-WorldsUltimateLog 'test' -Destination Http -Uri 'https://example.com/logs' -TimeoutSec $seconds
            Should -Invoke Invoke-RestMethod -ModuleName Logging -Times 1 -Exactly -ParameterFilter {
                $TimeoutSec -eq $seconds
            }
        }

        It 'handles a real loopback HTTP <status> response' -TestCases @(
            @{ status = 200 }
            @{ status = 503 }
        ) {
            param($status)
            $job = Start-Job -ScriptBlock {
                param($status)
                $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
                try {
                    $listener.Start()
                    $listener.LocalEndpoint.Port
                    $client = $listener.AcceptTcpClient()
                    try {
                        $stream = $client.GetStream()
                        $stream.ReadTimeout = 10000
                        $header = ''
                        while (-not $header.EndsWith("`r`n`r`n")) {
                            $byte = $stream.ReadByte()
                            if ($byte -lt 0) { throw 'Unexpected end of HTTP headers.' }
                            $header += [char]$byte
                        }
                        if ($header -notmatch '(?im)^Content-Length:\s*(\d+)') { throw 'Missing Content-Length.' }
                        $body = [byte[]]::new([int]$Matches[1])
                        if ($header -match '(?im)^Expect:\s*100-continue') {
                            $continue = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 100 Continue`r`n`r`n")
                            $stream.Write($continue, 0, $continue.Length)
                        }
                        $offset = 0
                        while ($offset -lt $body.Length) {
                            $read = $stream.Read($body, $offset, $body.Length - $offset)
                            if ($read -eq 0) { throw 'Unexpected end of HTTP body.' }
                            $offset += $read
                        }
                        $statusLine = if ($status -eq 200) { '200 OK' } else { '503 Service Unavailable' }
                        $response = [Text.Encoding]::ASCII.GetBytes(
                            "HTTP/1.1 $statusLine`r`nContent-Length: 2`r`nConnection: close`r`n`r`nOK"
                        )
                        $stream.Write($response, 0, $response.Length)
                        [pscustomobject]@{ Header = $header; Body = [Text.Encoding]::UTF8.GetString($body) }
                    } finally {
                        $client.Close()
                    }
                } finally {
                    $listener.Stop()
                }
            } -ArgumentList $status

            try {
                $port = $null
                for ($i = 0; $i -lt 100 -and $null -eq $port; $i++) {
                    Start-Sleep -Milliseconds 100
                    $port = Receive-Job $job -Keep | Select-Object -First 1
                    if ($job.State -eq 'Failed') { throw 'Loopback listener failed to start.' }
                }
                if ($null -eq $port) { throw 'Loopback listener did not start.' }
                $message = 'caf' + [char]0xE9
                $result = @(Write-WorldsUltimateLog $message -Destination Http -Uri "http://127.0.0.1:$port/logs" `
                    -Headers @{ 'X-Test' = 'integration' } -TimeoutSec 10 -ErrorAction Continue 2>&1)
                if ($status -eq 200) {
                    $result.Count | Should -Be 0
                } else {
                    $result.Count | Should -Be 1
                    $result[0].FullyQualifiedErrorId | Should -Match '^Logging\.Http,'
                }
                if ($null -eq (Wait-Job $job -Timeout 15)) { throw 'Loopback listener did not finish.' }
                $request = @(Receive-Job $job -ErrorAction Stop)[-1]
                $request.Header | Should -Match '(?im)^POST /logs HTTP/'
                $request.Header | Should -Match '(?im)^Content-Type: text/plain; charset=utf-8\r?$'
                $request.Header | Should -Match '(?im)^X-Test: integration\r?$'
                $request.Body.EndsWith(" [INFORMATION] $message") | Should -BeTrue
            } finally {
                if ($job.State -eq 'Running') { Stop-Job $job }
                Remove-Job $job -Force
            }
        }
    }

    Context 'dispatch and failure behavior' {
        It 'sends the same entry in fixed destination order' {
            $entries = [Collections.Generic.List[string]]::new()
            Mock Write-Host { $entries.Add("Console:$Object") } -ModuleName Logging
            Mock Add-Content { $entries.Add("File:$Value") } -ModuleName Logging
            Mock Invoke-RestMethod {
                $entries.Add("Http:$([Text.Encoding]::UTF8.GetString($Body))")
            } -ModuleName Logging
            Write-WorldsUltimateLog 'test' -Destination Http, File, Console -Path 'unused' `
                -Uri 'https://example.com/logs' -ErrorAction Stop
            $entries.Count | Should -Be 3
            $entries[0].StartsWith('Console:') | Should -BeTrue
            $entries[1] | Should -Be ('File:' + $entries[0].Substring(8))
            $entries[2] | Should -Be ('Http:' + $entries[0].Substring(8))
        }

        It 'reports a file failure and continues with later sinks and messages' {
            Mock Add-Content { throw 'file failure' } -ModuleName Logging
            Mock Invoke-RestMethod {} -ModuleName Logging
            $result = @('first', 'second' | Write-WorldsUltimateLog -Destination File, Http -Path 'unused' `
                -Uri 'https://example.com/logs' -ErrorAction Continue 2>&1)
            $result.Count | Should -Be 2
            foreach ($errorRecord in $result) {
                $errorRecord.Exception.Message | Should -Be 'Logging to File failed.'
                $errorRecord.Exception.InnerException.Message | Should -Be 'file failure'
                $errorRecord.FullyQualifiedErrorId | Should -Match '^Logging\.File,'
                $errorRecord.CategoryInfo.Category | Should -Be 'WriteError'
            }
            Should -Invoke Invoke-RestMethod -ModuleName Logging -Times 2 -Exactly
        }

        It 'reports an HTTP failure without exposing a success response' {
            Mock Invoke-RestMethod { throw 'HTTP failure' } -ModuleName Logging
            $result = @(Write-WorldsUltimateLog 'test' -Destination Http -Uri 'https://example.com/logs' `
                -ErrorAction Continue 2>&1)
            $result.Count | Should -Be 1
            $result[0].FullyQualifiedErrorId | Should -Match '^Logging\.Http,'
            $result[0].Exception.InnerException.Message | Should -Be 'HTTP failure'
        }

        It 'stops on the first failure when requested' {
            Mock Add-Content { throw 'file failure' } -ModuleName Logging
            Mock Invoke-RestMethod {} -ModuleName Logging
            { Write-WorldsUltimateLog 'test' -Destination File, Http -Path 'unused' `
                    -Uri 'https://example.com/logs' -ErrorAction Stop } | Should -Throw '*Logging to File failed*'
            Should -Invoke Invoke-RestMethod -ModuleName Logging -Times 0 -Exactly
        }

        It 'continues silently after a failure when requested' {
            Mock Add-Content { throw 'file failure' } -ModuleName Logging
            Mock Invoke-RestMethod {} -ModuleName Logging
            $result = @(Write-WorldsUltimateLog 'test' -Destination File, Http -Path 'unused' `
                -Uri 'https://example.com/logs' -ErrorAction SilentlyContinue 2>&1)
            $result.Count | Should -Be 0
            Should -Invoke Invoke-RestMethod -ModuleName Logging -Times 1 -Exactly
        }

        It 'does not roll back an earlier file write when HTTP fails' {
            Mock Invoke-RestMethod { throw 'HTTP failure' } -ModuleName Logging
            $path = Join-Path $TestDrive 'before-http-error.txt'
            { Write-WorldsUltimateLog 'preserved' -Destination File, Http -Path $path `
                    -Uri 'https://example.com/logs' -ErrorAction Stop } | Should -Throw '*Logging to Http failed*'
            @(Get-Content -LiteralPath $path)[0] | Should -Match ' \[INFORMATION\] preserved$'
        }

        It 'reports a console failure and continues to the file' {
            Mock Write-Host { throw 'console failure' } -ModuleName Logging
            Mock Add-Content {} -ModuleName Logging
            $result = @(Write-WorldsUltimateLog 'test' -Destination Console, File -Path 'unused' `
                -ErrorAction Continue 2>&1)
            $result.Count | Should -Be 1
            $result[0].FullyQualifiedErrorId | Should -Match '^Logging\.Console,'
            Should -Invoke Add-Content -ModuleName Logging -Times 1 -Exactly
        }

        It 'reports an Event Log failure and continues to HTTP' -Skip:([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
            Mock Get-ClassicEventLog { throw 'event failure' } -ModuleName Logging
            Mock Invoke-RestMethod {} -ModuleName Logging
            $result = @(Write-WorldsUltimateLog 'test' -Destination EventLog, Http -Source 'ExistingSource' `
                -Uri 'https://example.com/logs' -ErrorAction Continue 2>&1)
            $result.Count | Should -Be 1
            $result[0].FullyQualifiedErrorId | Should -Match '^Logging\.EventLog,'
            Should -Invoke Invoke-RestMethod -ModuleName Logging -Times 1 -Exactly
        }
    }
}
