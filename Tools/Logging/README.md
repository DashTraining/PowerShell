# Logging

Import the module in Windows PowerShell 5.1 or PowerShell 7+:

```powershell
Import-Module .\Tools\Logging\Logging.psm1
Write-WorldsUltimateLog 'Service started'
Write-WorldsUltimateLog 'Retrying' -Level Warning -Destination Console, File -Path .\app.log
'First', 'Second' | Write-WorldsUltimateLog -Destination File -Path .\app.log
```

Each entry contains a local timestamp with UTC offset, a severity, and the message.
The file's parent directory must already exist. File writes use PowerShell's UTF-8
encoding; the byte-order mark differs between PowerShell editions. Concurrent
writers are not coordinated.

On Windows, write to an **existing** event source registered to the selected log:

```powershell
Write-WorldsUltimateLog 'Service failed' -Level Error -Destination EventLog `
    -LogName Application -Source MyExistingSource -EventId 100
```

The classic Event Log destination uses .NET directly, without the Windows
PowerShell compatibility session. Debug and Information entries map to Event Log
Information; Critical maps to Error. The module checks that the source is
registered to the requested log; looking up sources may require additional
permissions. Provision sources separately, and do not remove or reconfigure a
source while it is in use: the underlying .NET API can create a missing source.

Send a UTF-8 `text/plain` POST to an endpoint:

```powershell
Write-WorldsUltimateLog 'Service started' -Destination Http `
    -Uri 'https://example.com/logs' -Headers @{ Authorization = 'Bearer <token>' }
```

Use HTTPS to protect messages and credentials in transit. Requests are synchronous;
`-TimeoutSec` defaults to 30. A destination failure emits a PowerShell error; with
the default error action other destinations are still attempted. Use
`-ErrorAction Stop` to stop immediately.

Messages are not redacted. Do not log secrets or other sensitive data. Syslog,
JSON/XML output, rotation, retention, and redaction are reserved for later work.

Run the saved tests with Pester 5:

```powershell
Invoke-Pester -Path .\Tools\Logging\Logging.Tests.ps1
```

See [SSD.md](.\SSD.md) for the interface contract, limitations, and design review.
