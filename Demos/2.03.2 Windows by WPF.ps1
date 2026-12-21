#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '2.03.2 Windows by WPF.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

# Demonstration of creating a GUI with Windows Presentation Framework.

# Lesson 2: reproduce the WinForms greeting interaction using XAML and named controls.
# Windows-only; run in an interactive desktop session with PowerShell in STA mode.

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
   throw 'WPF requires Windows.'
}
if ([Threading.Thread]::CurrentThread.ApartmentState -ne [Threading.ApartmentState]::STA) {
   throw 'Run this example in an STA PowerShell session.'
}

# Import the WPF assemblies
Add-Type -AssemblyName PresentationFramework

# Resolve the paired XAML beside this script so the working directory does not matter.
$XAMLFile = Join-Path -Path $PSScriptRoot -ChildPath '2.03.2 Windows by WPF.xaml'
if (-not (Test-Path -LiteralPath $XAMLFile -PathType Leaf)) {
   throw "Companion XAML file not found: $XAMLFile"
}

# XamlReader turns the declarative layout into a WPF Window object.
try {
   $Window = [Windows.Markup.XamlReader]::Load(
      [System.Xml.XmlNodeReader]::new([xml](Get-Content -LiteralPath $XAMLFile -Raw -ErrorAction Stop))
   )
} catch {
   throw "Could not load XAML '$XAMLFile': $($_.Exception.Message)"
}

# Find the named XAML controls so PowerShell can connect the click event to the UI.
$NameInput = $Window.FindName('nameInput')
$GreetButton = $Window.FindName('greetButton')
$MessageLabel = $Window.FindName('messageLabel')
if (-not $NameInput -or -not $GreetButton -or -not $MessageLabel) {
   $Window.Close()
   throw "XAML must define nameInput, greetButton, and messageLabel: $XAMLFile"
}

# Match the WinForms example: read text from the field and show a result in the label.
$GreetButton.Add_Click({
   $Name = $NameInput.Text.Trim()
   if ([string]::IsNullOrWhiteSpace($Name)) {
      $MessageLabel.Text = 'Please enter a name.'
   } else {
      $MessageLabel.Text = "Hello, $Name!"
   }
})

# WPF separates presentation (XAML) from behavior (this event handler).
try {
   [void]$Window.ShowDialog()
} finally {
   if ($Window.IsVisible) {
      $Window.Close()
   }
}
