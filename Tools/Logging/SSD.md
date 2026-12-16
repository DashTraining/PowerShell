# Software Specification Document: Write-WorldsUltimateLog

## 1. Purpose and scope

`Write-WorldsUltimateLog` writes plain-text diagnostic messages to one or more
destinations. It targets Windows PowerShell 5.1 and PowerShell 7 or later. Console,
file, and HTTP destinations are cross-platform; Windows Event Log requires Windows.
It is a synchronous, best-effort logger, not an audit or guaranteed-delivery system.

Syslog, JSON and XML serialization, file rotation and retention, redaction,
batching, retries, and concurrent-writer coordination are outside this version.

## 2. Interface

Import `Logging.psm1`; the module exports only `Write-WorldsUltimateLog`.

| Parameter | Contract |
| --- | --- |
| `Message` | Required nonempty string, position 0; accepts pipeline input. Whitespace and embedded newlines are preserved. |
| `Level` | `Debug`, `Information`, `Warning`, `Error`, or `Critical`; default `Information`. Values are case-insensitive. |
| `Destination` | Nonempty list of `Console`, `File`, `EventLog`, or `Http`; default `Console`. Values are case-insensitive. Duplicates are written once. |
| `Path` | Required and non-whitespace when `File` is selected; literal path passed to `Add-Content`. Its parent must exist. |
| `LogName` | Nonempty Windows event log name; default `Application`. |
| `Source` | Required and non-whitespace when `EventLog` is selected. Must already be registered to the selected log. |
| `EventId` | Integer from 0 through 65535; default 0. |
| `Uri` | Absolute `http` or `https` URI, required when `Http` is selected. |
| `Headers` | Optional HTTP request headers as a hashtable. |
| `TimeoutSec` | HTTP timeout in seconds, from 1 through 300; default 30. Network and DNS behavior may affect elapsed time. |

PowerShell parameter binding validates values even when a parameter's associated
destination is not selected. Missing or invalid destination-specific configuration
is rejected before any destination is written.

## 3. Message and dispatch

For each input message, create one entry in this form:

```text
<local DateTimeOffset in round-trip format> [<UPPERCASE LEVEL>] <message>
```

The timestamp includes the local UTC offset. The message is not escaped, truncated,
or redacted; embedded newlines can therefore produce multiline entries. The same
entry is sent to every selected destination. The function emits no success-stream
objects, including HTTP response objects.

Selected destinations are attempted once per message in this fixed order,
regardless of argument order: Console, File, EventLog, Http.

## 4. Destination behavior

* **Console:** send the entry to `Write-Host`, not the success stream.
* **File:** append the entry and a newline with `Add-Content -LiteralPath -Encoding
  UTF8`. PowerShell editions differ in their UTF-8 byte-order-mark behavior.
  Existing content is preserved; no parent directory is created.
* **EventLog:** use `System.Diagnostics.EventLog` for classic Windows event logs.
  Look up the existing source and verify that it is registered to the selected
  log before writing the entry and event ID. Debug and Information map to
  Information; Warning to Warning; Error and Critical to Error. Dispose the
  EventLog instance after use. Source lookup may require registry access that the
  calling identity lacks. Source registration is a separate provisioning task;
  concurrent removal or reconfiguration is unsupported because the underlying
  .NET write API can create a missing source.
* **Http:** POST the UTF-8 bytes of the entry with `Content-Type:
  text/plain; charset=utf-8`, optional headers, and the specified timeout.
  Discard the response. HTTP status and transport errors are destination
  failures; requests are not retried.

## 5. Errors and security

Each destination failure emits a `WriteError` PowerShell error with ID
`Logging.<destination>`, a destination-specific outer exception, and the original
exception as its inner exception. With the default `Continue` error action, later
destinations and pipeline messages are attempted. `-ErrorAction Stop` stops the
invocation at the failure; other common error actions follow PowerShell behavior.
No rollback is attempted for entries already written.

The caller is responsible for preventing sensitive information from entering
messages, headers, URIs, and error output. No automatic redaction is performed.
Prefer HTTPS for remote endpoints; HTTP transmits content without transport
encryption. Endpoint availability, permissions, source registration, file
permissions, and applicable OS protections are the caller's responsibility.

## 6. Review and verification

The main function was reviewed against sections 2–5. Its parameter and destination
validation, entry formatting, dispatch order, sink mappings, and error handling
implement the contract. A private helper verifies the existing Event Log source
and constructs the .NET writer; the main function disposes it after each write.

`Logging.Tests.ps1` exercises parameter validation and boundaries, default and
pipeline behavior, entry formatting, each sink and event severity mapping,
duplicate and multiple destinations, failure propagation and continuation, and
HTTP request encoding. File tests use Pester's isolated test drive; HTTP has an
isolated loopback integration test. Event Log writes are mocked to avoid modifying
the machine's event logs, so a real event source and its permissions are not
validated by the suite. Run the tests on both supported PowerShell editions and,
for cross-platform verification, PowerShell 7 on a non-Windows host.
