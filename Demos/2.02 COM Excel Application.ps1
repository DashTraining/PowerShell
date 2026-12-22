#
#        _| _ __|_           Script:  '2.02 COM Excel Application.ps1'
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2021-02-09
#


# Demonstration of using complex COM interaction.
# Runs the Excel application (must be installed) and enters some data into spreadsheet.

# Documentation:
# https://docs.microsoft.com/en-us/office/vba/api/overview/excel/object-model

#region Setup
#Requires -Modules Pscx
# Requires the Out-Clipboard cmdlet from the PowerShell Community Extensions
# https://github.com/Pscx/Pscx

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
#endregion

# Quit Excel and release the COM references so no orphaned EXCEL.EXE is left
# behind (important on lab machines where demos are run repeatedly).
function Stop-ExcelDemo {
    param($App, $Workbook, $Sheet)
    try { $App.Quit() } catch { }
    foreach ($obj in @($Sheet, $Workbook, $App)) {
        if ($null -ne $obj) {
            [System.Runtime.InteropServices.Marshal]::ReleaseComObject($obj) | Out-Null
        }
    }
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}

# Create the Excel object. This launches the application in the background.
try {
    $XLApp = New-Object -ComObject Excel.Application -ErrorAction Stop
} catch {
    Write-Warning "Excel could not be started - is Microsoft Office installed? $_"
    exit
}
# Add a new document.
$XLWorkbook = $XLApp.Workbooks.Add()
# Choose the first worksheet (tab along the bottom).
$XLSheet = $XLWorkbook.Worksheets.Item(1)
# Enter a value into row X, column Y.
$XLSheet.Cells.Item(1,1) = "Hello, Norway!"
# Show the Excel application's window.
$XLApp.Visible = $true

#

##

### WE'RE NOT DONE YET! ###

# Graphing values

# Clear the value entered above
$XLSheet.Cells.Item(1,1).ClearContents() | Out-Null

# Grab some data about running processes
$MemoryConsumers = Get-Process |
                   Select-Object -Property ProcessName,WS |
                   Sort-Object WS -Descending |
                   Select-Object -First 5
#Copy to clipboard
if (Get-Module -ListAvailable pscx) {
    $MemoryConsumers | ConvertTo-CSV -NoTypeInformation -Delimiter "`t" | Out-Clipboard
} else {
    'Oops. You need the PSCX module to copy to the clipboard here.'
    Stop-ExcelDemo $XLApp $XLWorkbook $XLSheet   # don't leave an orphaned EXCEL.EXE
    exit
}
# Paste into Excel
$XLSheet.Range("A1").Select() | Out-Null
$XLSheet.Paste()

# Define chart
$Chart = $XLSheet.Shapes.AddChart().Chart
$ChartData = $XLSheet.Range("A1:A6,B1:B6")
$Chart.SetSourceData($ChartData)

# Make chart look pretty
$Chart.ChartTitle.Text = "Top Memory Consumers"
$Chart.HasLegend = $false
$Chart.ChartType = [Microsoft.Office.Interop.Excel.XLChartType]-4100

# Save the chart as a file
$Chart.Export((Join-Path $DemoFolder 'MemChart.jpg'))

# Clean up: quit Excel and release COM objects so no EXCEL.EXE is orphaned.
Stop-ExcelDemo $XLApp $XLWorkbook $XLSheet
