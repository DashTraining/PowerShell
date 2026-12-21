#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '2.03.1 Windows by Windows.Forms.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

# Demonstration of creating a GUI with Windows.Forms.

# Lesson 1: a small Windows Forms window with a text box, button, and result label.
# Windows-only; run in an interactive desktop session. Windows PowerShell 5.1 and PowerShell 7 are supported.

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
	throw 'Windows Forms requires Windows.'
}
if ([Threading.Thread]::CurrentThread.ApartmentState -ne [Threading.ApartmentState]::STA) {
	throw 'Run this example in an STA PowerShell session (for example, powershell.exe -STA).'
}

Add-Type -AssemblyName System.Drawing
Add-Type -AssemblyName System.Windows.Forms

# WinForms creates and positions controls directly in PowerShell, which suits small Windows utilities.
$Window = [System.Windows.Forms.Form]::new()
$Window.Text = 'WinForms Greeting'
$Window.ClientSize = [System.Drawing.Size]::new(360, 140)
$Window.StartPosition = 'CenterScreen'

$NameInput = [System.Windows.Forms.TextBox]::new()
$NameInput.Location = [System.Drawing.Point]::new(12, 12)
$NameInput.Size = [System.Drawing.Size]::new(250, 24)
$NameInput.Text = 'PowerShell'

$GreetButton = [System.Windows.Forms.Button]::new()
$GreetButton.Location = [System.Drawing.Point]::new(270, 11)
$GreetButton.Size = [System.Drawing.Size]::new(78, 26)
$GreetButton.Text = 'Greet'

$MessageLabel = [System.Windows.Forms.Label]::new()
$MessageLabel.Location = [System.Drawing.Point]::new(12, 52)
$MessageLabel.Size = [System.Drawing.Size]::new(336, 40)
$MessageLabel.Text = 'Type a name and click Greet.'

# The click handler reads the text field and updates the label, making the event's effect visible.
$GreetButton.Add_Click({
	$Name = $NameInput.Text.Trim()
	if ([string]::IsNullOrWhiteSpace($Name)) {
		$MessageLabel.Text = 'Please enter a name.'
	} else {
		$MessageLabel.Text = "Hello, $Name!"
	}
})

$Window.Controls.AddRange([System.Windows.Forms.Control[]]@($NameInput, $GreetButton, $MessageLabel))

# ShowDialog blocks here until the user closes the window; dispose the form and child controls afterward.
try {
	[void]$Window.ShowDialog()
} finally {
	$Window.Dispose()
}
