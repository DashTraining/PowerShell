<#
.SYNOPSIS
    Retrieves volumes from the specified computer using Get-CimInstance.

.DESCRIPTION
    Lesson: query the Win32_Volume class and filter by drive type.

    Prerequisites:
    - Windows with the CIM cmdlets (built in to PowerShell 3.0 and later).
    - No special permissions are needed to query volumes on the local computer.
    - For a remote computer: network reachability plus the usual
      remote-management permissions (firewall/WinRM) for the target.

    Note on Win32_Volume.DriveType mapping (per the class documentation):
    2 = Removable, 3 = Fixed. The switch below maps the friendly names
    to those numeric codes.

.PARAMETER DriveType
    Sets the type of volume to retrieve, either Fixed or Removable.

.PARAMETER ComputerName
    Specifies which computer to access. Defaults to localhost.

.EXAMPLE
    . '.\3.04 Get-VolumeInfo.ps1'
    Get-VolumeInfo -DriveType Fixed -ComputerName localhost

    Gets the fixed (hard drive) volumes from the local computer.
    This is a read-only query, so it is safe to run anywhere.

    Expected output (shape; values vary per machine):

        DriveLetter FileSystem DriveType FreeSpace
        ----------- ---------- --------- ----------
        C           NTFS       3         123456789012
        D           NTFS       3         234567890123

.Cleanup
    None required - the function only reads information.
#>

function Get-VolumeInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true,HelpMessage='Provide the type of disk, either Fixed or Removable.')]
        [ValidateSet('Fixed','Removable')]
        [string]$DriveType,

        [Parameter(Mandatory=$false)]
        [ValidateNotNullOrEmpty()]
        [Alias('CN')]
        [string]$ComputerName = 'localhost'
    )

    # Win32_Volume DriveType mapping: 2 = Removable, 3 = Fixed
    # (see the Win32_Volume class documentation).
    switch ($DriveType) {
        'Fixed'      { $DriveTypeCode = 3 }
        'Removable'  { $DriveTypeCode = 2 }
    }

    Get-CimInstance -ClassName Win32_Volume -ComputerName $ComputerName |
    Where-Object DriveType -EQ $DriveTypeCode |
    Select-Object DriveLetter,FileSystem,DriveType,FreeSpace
} # end of function