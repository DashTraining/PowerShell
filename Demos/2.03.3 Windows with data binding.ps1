#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '2.03.3 WPF with data binding.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

# Demonstration of creating a GUI with Windows Presentation Framework.

# Lesson 3: bind a WPF DataGrid to live service objects and display their name and status.
# Requires Windows with an interactive desktop, WPF, and PowerShell running in STA mode.
# Run this script as a file so $PSScriptRoot locates the companion XAML file.

# Import the WPF assemblies
Add-Type -AssemblyName PresentationFramework

# Find the XAML file.
$XAMLFile = Join-Path -Path $PSScriptRoot -ChildPath '2.03.3 Windows with data binding.xaml' -Resolve -ErrorAction Stop

# Parse and load the XAML using a .NET Class.
$GridWindow = [Windows.Markup.XamlReader]::Load(
      [System.Xml.XmlNodeReader]::new(
         [xml](Get-Content -LiteralPath $XAMLFile -Raw -ErrorAction Stop)
      )
   )

# Retrieve dataset for the grid.
$services = Get-Service | Select-Object Name, Status

# The DataGrid's {Binding} expression reads its item source from the window DataContext.
# Get-Service is intentionally live: available services and statuses vary by Windows host.
$GridWindow.DataContext = $services

# Display the window.
[void]$GridWindow.ShowDialog()
