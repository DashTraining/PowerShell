#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '3.01 File IO.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

# File and folder input/output examples, including dialogs, metadata inspection, and streaming I/O

$DemoFolder = Read-Host 'Folder for demo files (press Enter for current location)'
if ([string]::IsNullOrWhiteSpace($DemoFolder)) {
    $DemoFolder = '.'
    Write-Host "No folder entered. Using current location: $((Get-Location).Path)"
}

try {
    $DemoFolder = Get-Item -LiteralPath $DemoFolder -ErrorAction Stop
    if ($DemoFolder -isnot [System.IO.DirectoryInfo]) {
        throw 'Select an existing filesystem folder.'
    }
    $DemoFolder = $DemoFolder.FullName
} catch {
    Write-Error "Invalid demo folder: $_"
    return
}

$DemoFile = Join-Path $DemoFolder 'demo-file-io.txt'


## Basics

# File write
Set-Content -Path $DemoFile -Value 'Hello world' -Encoding UTF8
Add-Content -Path $DemoFile -Value 'Second line'
'Third line' | Out-File -FilePath $DemoFile -Encoding UTF8

# File read
Get-Content -Path $DemoFile

## Efficient

# File read as a single string
$rawText = Get-Content -Path $DemoFile -Raw -Encoding UTF8
Write-Host "Raw text length: $($rawText.Length)"

# Batch processing read with ReadCount
Get-Content -Path $DemoFile -ReadCount 2 | ForEach-Object {
    Write-Host 'Batch:'
    $_
}

## File write as stream with .NET
$streamFile = Join-Path $DemoFolder 'demo-stream.txt'
$writer = [System.IO.StreamWriter]::new($streamFile, $false, [System.Text.Encoding]::UTF8)
$writer.WriteLine('Stream line 1')
$writer.WriteLine('Stream line 2')
$writer.Flush()
$writer.Close()

# File read as stream with .NET
$reader = [System.IO.StreamReader]::new($streamFile, [System.Text.Encoding]::UTF8)
while (-not $reader.EndOfStream) {
    $reader.ReadLine()
}
$reader.Close()

## Referencing paths

# Simple, but error-prone
function Open-Something {
    param( [string]$Path )
}

# Better, as it will check/convert paths automatically
# and will also work with calls like "Get-ChildItem | Open-Something"
function Open-Something {
    param( [System.IO.FileInfo]$Path )
}

# Problematic locking your own file :(
$LockFile = Join-Path $DemoFolder 'test.txt'
'This is a test.' | Out-File $LockFile -NoClobber
Get-Content $LockFile | Set-Content $LockFile -Encoding utf8

## System Dialogs

# Launch directory selection dialog
# Documentation on MSDN for Shell.BrowseForFolder method
# http://msdn.microsoft.com/en-us/library/windows/desktop/bb774065(v=vs.85).aspx
try {
    $Folder = (New-Object -ComObject Shell.application).browseforFolder(0,"Select Target",0x00000201).Self.Path
}
catch {
    Write-Warning "Folder selection cancelled or failed."
    $Folder = $null
} finally {
    $Folder
}

# Launch file selection dialog
try {
    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.Filter = 'Text files (*.txt)|*.txt|All files (*.*)|*.*'
    if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        $File = $dialog.FileName
    } else {
        $File = $null
    }
} catch {
    Write-Warning "File selection cancelled or failed."
    $File = $null
} finally {
    $File
}
