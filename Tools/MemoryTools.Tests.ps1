BeforeAll {
    # Import the module from source so tests always exercise the current code.
    $script:modulePath = Join-Path $PSScriptRoot 'MemoryTools.psm1'
    Import-Module $script:modulePath -Force -ErrorAction Stop
}

Describe 'Measure-MemoryUsage' {

    It 'measures a short-lived workload and preserves its output' {
        # A quick workload must still produce plausible maxima and keep its output.
        $result = Measure-MemoryUsage { 'short-lived-done' } -PollingInterval 50

        $result.MaxWorkingSetMB | Should -BeGreaterThan 0
        $result.DurationMs | Should -BeGreaterThan 0
        ($result.WorkloadOutput | Out-String) | Should -Match 'short-lived-done'
    }

    It 'preserves workload errors without failing the measurement' {
        # The measurement itself completes; the workload's error is kept separately
        # from its output (issue #46).
        $result = Measure-MemoryUsage { throw 'intentional-boom' } -PollingInterval 50

        $result.WorkloadErrors.Count | Should -BeGreaterThan 0
        ($result.WorkloadErrors | Out-String) | Should -Match 'intentional-boom'
        $result.WorkloadOutput | Should -BeNullOrEmpty
    }

    It 'rejects non-positive polling intervals' {
        # 0/negative used to break the sampling loop; ValidateRange now throws
        # with a clear message before anything runs.
        { Measure-MemoryUsage { 'x' } -PollingInterval 0 } | Should -Throw
        { Measure-MemoryUsage { 'x' } -PollingInterval -1 } | Should -Throw
    }

    It 'measures the workload process, not the monitoring job' {
        # A workload that retains ~100 MB must show a working set far above
        # what an idle monitoring process would report (issue #45).
        $result = Measure-MemoryUsage {
            $blocks = [System.Collections.Generic.List[byte[]]]::new()
            1..100000 | ForEach-Object { $blocks.Add([byte[]]::new(1KB)) }
            'alloc-done'
        } -PollingInterval 100

        $result.MaxWorkingSetMB | Should -BeGreaterThan 50
        ($result.WorkloadOutput | Out-String) | Should -Match 'alloc-done'
    }

    It 'completes cleanly when the measurement is cancelled' {
        # Run a long measurement inside a job, cancel it, and verify the caller
        # does not hang waiting for a result that will never arrive.
        $task = Start-Job {
            param($modulePath)
            Import-Module $modulePath -Force
            Measure-MemoryUsage { Start-Sleep -Seconds 30 } -PollingInterval 100
        } -ArgumentList $script:modulePath

        Start-Sleep -Seconds 3
        Stop-Job $task -ErrorAction SilentlyContinue

        # Receiving from the stopped job must return promptly (no deadlock).
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        $null = $task | Receive-Job -Wait -ErrorAction SilentlyContinue
        $watch.Stop()
        $watch.Elapsed.TotalSeconds | Should -BeLessThan 15

        Remove-Job $task -Force -ErrorAction SilentlyContinue
    }
}