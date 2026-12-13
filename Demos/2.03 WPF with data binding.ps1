#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '2.03 WPF with data binding.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

# Demonstration of creating a GUI with Windows Presentation Framework.

# Window contains a grid populated with a list of services, displaying name and status.
# Requires Windows with an interactive desktop, WPF, and PowerShell running in STA mode.
# Run this script as a file so $PSScriptRoot locates the companion XAML file.

# Import the WPF assemblies
Add-Type -Assembly PresentationFramework

# Find the XAML file.
$XAMLFile = Join-Path -Path $PSScriptRoot -ChildPath '2.03 WPF with data binding.xaml' -Resolve -ErrorAction Stop

# Parse and load the XAML using a .NET Class.
$GridWindow = [Windows.Markup.XamlReader]::Load(
      [System.Xml.XmlNodeReader]::new(
         [xml](Get-Content -LiteralPath $XAMLFile -Raw -ErrorAction Stop)
      )
   )

# Retrieve dataset for the grid.
$services = Get-Service | Select-Object Name, Status

# The XAML binds ItemsSource to the dynamic resource named 'Services'.
# Assigning the service data to that same resource name supplies the grid's rows.
$GridWindow.Resources["Services"] = $services

# Display the window.
$GridWindow.ShowDialog()
