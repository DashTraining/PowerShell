#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: 'MemoryTools.psm1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

# Module 'MemoryTools'


<#
.SYNOPSIS
    Measures peak memory usage of a script block or script file, similar to Measure-Command.

.DESCRIPTION
    Executes the provided code while continuously monitoring several memory counters.
    The workload runs inside a single background job for isolation; the job announces
    its own process ID so the measured peak values come from the process that actually
    runs the workload. Returns the maximum (peak) values observed during execution,
    together with the workload's preserved output and errors.

.PARAMETER ScriptBlock
    The script block to execute and measure.

.PARAMETER FilePath
    Path to a .ps1 script file to execute and measure.

.PARAMETER PollingInterval
    How frequently (in milliseconds) to sample memory counters. Lower values are more accurate but use more CPU.
    Default is 250ms. Must be between 1 and 3600000; invalid values throw.

.OUTPUTS
    PSCustomObject with:
    - MaxWorkingSetBytes
    - MaxPrivateBytes
    - MaxPagedBytes
    - MaxVirtualBytes
    - WorkloadOutput   (the workload's output, preserved instead of discarded)
    - WorkloadErrors   (the workload's errors, preserved separately from output)

.NOTES
    Output Properties:
    - MaxWorkingSetBytes   : Peak physical memory used by the process (most relevant for RAM usage)
    - MaxPrivateBytes      : Peak private memory committed by the process (exclusive to this process)
    - MaxPagedBytes        : Peak paged memory (can be swapped to disk)
    - MaxVirtualBytes      : Peak virtual address space reserved/used
    - MaxNonPagedBytes     : Peak non-pageable kernel memory (system-critical)
    - MaxWorkingSetMB, MaxPrivateMB, ... : Same values converted to megabytes for readability
    - DurationMs           : Total execution time in milliseconds
    - WorkloadOutput       : Everything the workload wrote to the output stream
    - WorkloadErrors       : Everything the workload wrote to the error stream

    All "Max*" values represent maximums observed during polling. For more accurate results, consider lowering the PollingInterval, but be aware of increased CPU usage.
    If the workload finishes (or fails) before the monitoring loop can attach to its
    process, the Max* values are reported as 0 and the output/errors are still preserved.

.EXAMPLE
$mem = Measure-MemoryUsage {
    1..500000 | ForEach-Object { [byte[]]::new(1024) }  # Simulate memory allocation
}
$mem | Format-List Max*MB, DurationMs

.EXAMPLE
Measure-MemoryUsage -FilePath "C:\Scripts\HeavyScript.ps1" -PollingInterval 100
#>
function Measure-MemoryUsage {
    [CmdletBinding(DefaultParameterSetName = 'ScriptBlock')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'ScriptBlock')]
        [ScriptBlock]$ScriptBlock,

        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [ValidateScript({ Test-Path $_ -PathType Leaf })]
        [string]$FilePath,

        [Parameter()]
        [ValidateRange(1, 3600000)]   # Reject 0/negative up front with a clear error
        [int]$PollingInterval = 250   # Default sampling rate - balance between accuracy and overhead
    )

    # Determine the code to execute based on parameter set
    if ($PSCmdlet.ParameterSetName -eq 'File') {
        # Dot-source the script file so it runs in the job's scope
        $code = [ScriptBlock]::Create(". '$FilePath'")
    } else {
        $code = $ScriptBlock
    }

    # The workload runs inside a single background job for isolation. The job
    # announces its own process ID via a temp file so this function can sample
    # the process that actually runs the workload. (The previous nested-job
    # design sampled the idle monitoring process instead - issue #45.)
    $pidFile = Join-Path $env:TEMP ("MemoryTools-workload-{0}.pid" -f [guid]::NewGuid().ToString('N'))

    $job = Start-Job -ScriptBlock {
        param($CodeText, $PidFile)

        # Announce our own PID as the first action, then run the workload.
        # The code travels as text and is reconstructed here: passing a
        # ScriptBlock through -ArgumentList does not survive job
        # serialization reliably (it can arrive as a plain string).
        Set-Content -Path $PidFile -Value $PID
        & ([ScriptBlock]::Create($CodeText))

        # Snapshot our own peak counters before exiting: Peak* values are
        # lifetime maxima for this process, so a single read after the
        # workload captures the true peaks even when the caller could not
        # attach in time (very short workloads).
        $self = Get-Process -Id $PID
        [PSCustomObject]@{
            WorkingSet64  = $self.PeakWorkingSet64
            PrivateBytes  = $self.PrivateMemorySize64
            PagedBytes    = $self.PeakPagedMemorySize64
            VirtualBytes  = $self.PeakVirtualMemorySize64
            NonPagedBytes = $self.PeakNonpagedSystemMemorySize64
        } | ConvertTo-Json | Set-Content -Path "$PidFile.stats"
    } -ArgumentList $code.ToString(), $pidFile

    try {
        # Wait (bounded) for the workload process to announce itself.
        $deadline = (Get-Date).AddSeconds(10)
        while (-not (Test-Path $pidFile) -and ((Get-Date) -lt $deadline) -and ($job.State -ne 'Failed')) {
            Start-Sleep -Milliseconds 25
        }

        $workloadProcess = $null
        if (Test-Path $pidFile) {
            $workloadProcess = Get-Process -Id (Get-Content $pidFile) -ErrorAction SilentlyContinue
        }

        # Initialize tracking with current peak values (zero when the workload
        # finished or failed before we could attach to its process).
        $maxStats = @{
            WorkingSet64  = if ($workloadProcess) { $workloadProcess.PeakWorkingSet64 } else { 0 }
            PrivateBytes  = if ($workloadProcess) { $workloadProcess.PrivateMemorySize64 } else { 0 }
            PagedBytes    = if ($workloadProcess) { $workloadProcess.PeakPagedMemorySize64 } else { 0 }
            VirtualBytes  = if ($workloadProcess) { $workloadProcess.PeakVirtualMemorySize64 } else { 0 }
            NonPagedBytes = if ($workloadProcess) { $workloadProcess.PeakNonpagedSystemMemorySize64 } else { 0 }
        }

        $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

        # Polling loop - continuously sample the workload process while it runs
        while ($job.State -eq 'Running') {
            if ($workloadProcess) {
                $workloadProcess.Refresh()  # Update process counters

                # Update each maximum if a new high is observed
                if ($workloadProcess.PeakWorkingSet64 -gt $maxStats.WorkingSet64) {
                    $maxStats.WorkingSet64 = $workloadProcess.PeakWorkingSet64
                }
                if ($workloadProcess.PrivateMemorySize64 -gt $maxStats.PrivateBytes) {
                    $maxStats.PrivateBytes = $workloadProcess.PrivateMemorySize64
                }
                if ($workloadProcess.PeakPagedMemorySize64 -gt $maxStats.PagedBytes) {
                    $maxStats.PagedBytes = $workloadProcess.PeakPagedMemorySize64
                }
                if ($workloadProcess.PeakVirtualMemorySize64 -gt $maxStats.VirtualBytes) {
                    $maxStats.VirtualBytes = $workloadProcess.PeakVirtualMemorySize64
                }
                if ($workloadProcess.PeakNonpagedSystemMemorySize64 -gt $maxStats.NonPagedBytes) {
                    $maxStats.NonPagedBytes = $workloadProcess.PeakNonpagedSystemMemorySize64
                }
            }

            Start-Sleep -Milliseconds $PollingInterval
        }

        $stopwatch.Stop()

        # Preserve the workload's output and errors instead of discarding them
        # (issue #46): errors are collected separately from output.
        $workloadErr = $null
        $workloadOutput = Receive-Job -Job $job -Wait -AutoRemoveJob -ErrorVariable workloadErr -ErrorAction SilentlyContinue
        $workloadErrors = @($workloadErr)

        # Fall back to the job's own final snapshot when live sampling missed
        # the workload process (very short workloads): keep the better of the
        # sampled and reported values.
        if (Test-Path "$pidFile.stats") {
            $snapshot = Get-Content -Path "$pidFile.stats" -Raw | ConvertFrom-Json
            if ($snapshot.WorkingSet64 -gt $maxStats.WorkingSet64) { $maxStats.WorkingSet64 = $snapshot.WorkingSet64 }
            if ($snapshot.PrivateBytes -gt $maxStats.PrivateBytes) { $maxStats.PrivateBytes = $snapshot.PrivateBytes }
            if ($snapshot.PagedBytes -gt $maxStats.PagedBytes) { $maxStats.PagedBytes = $snapshot.PagedBytes }
            if ($snapshot.VirtualBytes -gt $maxStats.VirtualBytes) { $maxStats.VirtualBytes = $snapshot.VirtualBytes }
            if ($snapshot.NonPagedBytes -gt $maxStats.NonPagedBytes) { $maxStats.NonPagedBytes = $snapshot.NonPagedBytes }
            Remove-Item "$pidFile.stats" -ErrorAction SilentlyContinue
        }
    }
    finally {
        # Best-effort cleanup of the PID file, its stats file, and the job.
        Remove-Item $pidFile -ErrorAction SilentlyContinue
        Remove-Item "$pidFile.stats" -ErrorAction SilentlyContinue
        Remove-Job $job -Force -ErrorAction SilentlyContinue
    }

    # Return rich object with both raw bytes and MB values, plus the preserved
    # workload output/errors.
    [PSCustomObject]@{
        MaxWorkingSetBytes = $maxStats.WorkingSet64
        MaxPrivateBytes    = $maxStats.PrivateBytes
        MaxPagedBytes      = $maxStats.PagedBytes
        MaxVirtualBytes    = $maxStats.VirtualBytes
        MaxNonPagedBytes   = $maxStats.NonPagedBytes

        MaxWorkingSetMB    = [Math]::Round($maxStats.WorkingSet64 / 1MB, 2)
        MaxPrivateMB       = [Math]::Round($maxStats.PrivateBytes / 1MB, 2)
        MaxPagedMB         = [Math]::Round($maxStats.PagedBytes / 1MB, 2)
        MaxVirtualMB       = [Math]::Round($maxStats.VirtualBytes / 1MB, 2)
        MaxNonPagedMB      = [Math]::Round($maxStats.NonPagedBytes / 1MB, 2)

        DurationMs         = $stopwatch.Elapsed.TotalMilliseconds

        WorkloadOutput     = $workloadOutput
        WorkloadErrors     = $workloadErrors
    }
}