<#
    Sample Functions - lesson index

    This file used to be a grab bag of unrelated sample functions.
    It has been split into one focused lesson per function (issue #63).
    Each lesson file includes a comment-based help header with
    prerequisites, a safe example invocation, expected output, and
    cleanup notes where applicable.

    Lessons (dot-source a file to load its function, then call it):

    | File                              | Function              | Topic                                   |
    |-----------------------------------|-----------------------|-----------------------------------------|
    | 3.04 Get-VolumeInfo.ps1           | Get-VolumeInfo        | CIM query of Win32_Volume, DriveType map|
    | 3.04 Set-ServiceStartMode.ps1     | Set-ServiceStartMode  | Change a service start mode via CIM     |
    | 3.04 Find-InstalledProgram.ps1    | Find-InstalledProgram | CIM session + cleanup (END block)       |
    | 3.04 Watch-Service.ps1            | Watch-Service         | Bounded service watch and restart       |
    | 3.04 Wait-DhcpAddress.ps1         | Wait-DhcpAddress      | Polling with a timeout                  |
    | 3.04 New-Password.ps1             | New-Password          | Random tokens with Get-Random           |
    | 3.04 Get-PowerEvent.ps1           | Get-PowerEvent        | Server-side event log filtering         |

    Example:

        . '.\3.04 Get-VolumeInfo.ps1'
        Get-VolumeInfo -DriveType Fixed

    Numbering note: these lessons continue the chapter 3 (advanced
    topics) series - 3.01 already covers WMI - and share the 3.04
    number because they form one lesson group, following the repo's
    convention of several files per number (e.g. 1.03, 2.02).
#>