#Requires -Version 5.1

#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '2.03.4 Windows by Advanced WPF.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

# Demonstration of creating a fancy GUI with Windows Presentation Framework.

<#
.SYNOPSIS
Lesson 4: a WPF clock showing timer-driven updates and window events.
#>

param(
    [string]$XAMLFile = (Join-Path -Path $PSScriptRoot -ChildPath '2.03.4 Windows by Advanced WPF.xaml')
)

# Windows-only; run in an interactive desktop session with PowerShell in STA mode.
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'The clock demo requires Windows and WPF.'
}
if ([Threading.Thread]::CurrentThread.ApartmentState -ne [Threading.ApartmentState]::STA) {
    throw 'Run this example in an STA PowerShell session.'
}

Add-Type -AssemblyName PresentationFramework

# Check the paired XAML before creating WPF objects; relative paths use this script's folder.
if (-not (Test-Path -LiteralPath $XAMLFile -PathType Leaf)) {
    throw "Clock XAML file not found: $XAMLFile"
}
$XAMLFile = (Resolve-Path -LiteralPath $XAMLFile -ErrorAction Stop).Path

try {
    $clock = [Windows.Markup.XamlReader]::Load(
        [System.Xml.XmlNodeReader]::new([xml](Get-Content -LiteralPath $XAMLFile -Raw -ErrorAction Stop))
    )
} catch {
    throw "Could not load clock XAML '$XAMLFile': $($_.Exception.Message)"
}

# Keep the timer in script scope so both WPF event handlers can stop the same instance.
$script:clockTimer = $null

# This block updates the dynamic resource that the XAML Label displays.
$updateBlock = {
    $clock.Resources['Time'] = [DateTime]::Now.ToString('HH:mm:ss')
}

# Start the UI timer only after WPF has created the window source.
$clock.Add_SourceInitialized({
    $script:clockTimer = [System.Windows.Threading.DispatcherTimer]::new()
    $script:clockTimer.Interval = [TimeSpan]::FromMilliseconds(500)
    $script:clockTimer.Add_Tick($updateBlock)
    $script:clockTimer.Start()
})

# Retain the frameless clock interaction: left-drag moves it; right-click closes it.
$clock.Add_MouseLeftButtonDown({
    $_.Handled = $true
    $clock.DragMove()
})

$clock.Add_MouseRightButtonDown({
    $_.Handled = $true
    $clock.Close()
})

# Stop and detach the timer when the window closes, including the right-click close path.
$clock.Add_Closed({
    if ($script:clockTimer) {
        $script:clockTimer.Stop()
        $script:clockTimer.Remove_Tick($updateBlock)
        $script:clockTimer = $null
    }
})

# Set an initial time before the first timer tick, then show the modal clock window.
& $updateBlock
try {
    [void]$clock.ShowDialog()
} finally {
    # Also clean up if showing the window throws or the host interrupts execution.
    if ($script:clockTimer) {
        $script:clockTimer.Stop()
        $script:clockTimer.Remove_Tick($updateBlock)
        $script:clockTimer = $null
    }
}
