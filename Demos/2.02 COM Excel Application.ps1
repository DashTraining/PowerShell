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


# Create the Excel object. This launches the application in the background.
$XLApp = New-Object -ComObject Excel.Application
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
# COM coerces the plain integer, so no [Microsoft.Office.Interop.Excel.XLChartType]
# cast is needed - that type lives in the Office Primary Interop assemblies, which
# are often missing on modern (click-to-run) Office installs and would throw
# 'Unable to find type'. -4100 is xlColumnClustered.
$Chart.ChartType = -4100 # xlColumnClustered

# Save the chart as a file
$Chart.Export((Join-Path $DemoFolder 'MemChart.jpg'))
