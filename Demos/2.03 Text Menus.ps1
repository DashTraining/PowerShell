#
#        _| _ __|_           Script:  '2.03 Text Menus.ps1'
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2021-11-08
#



# Simple text-based menu
#################################################
# Doesn't work in ISE because of lack of implementation of ReadKey method
# so please run this in the Console Host or Terminal
if ($Host.Name.Contains('ISE')) { return }

# Fancy function to draw the menu
function DrawMenu {
    param([string]$Title, [string[]]$Items, [int]$Width = ($Host.UI.RawUI.BufferSize.Width))

    $F = 'Cyan'
    $Horizontal = '-' * $Width
    $Sides      = '|' + (' ' * ($Width-2)) + '|'

    Clear-Host
    Write-Host $Horizontal -F $F
    Write-Host $Sides -F $F
      Write-Host '| ' -NoNewline -F $F
      Write-Host $Title.ToUpper().PadRight($Width-3) -NoNewline
      Write-Host '|' -F $F
    Write-Host $Horizontal -F $F
    Write-Host $Sides -F $F
    foreach ($Item in ($Items -Split '\r?\n')) {
        Write-Host '| ' -NoNewline -F $F
        Write-Host $Item.PadRight($Width-3) -NoNewline
        Write-Host '|' -F $F
    }
    Write-Host $Sides -F $F
    Write-Host $Horizontal -F $F
}

# Items to include in the menu; one per line.
$MenuItems = @'
1. Service info
2. Process info
3. Volume info
Q. Quit
'@

# Main loop to keep displaying the menu
# The loop has two mechanisms for quitting. The value of $Choice can be...
#  [a] ...checked here in the While statement.
while ($Choice -ne 'Q') {

    DrawMenu -Title 'Diagnostic tools' -Items $MenuItems -Width 40
    switch ($Choice) {
        '1' { Read-Host -Prompt 'Type service name' | Get-Service  }
        '2' { Get-Process 'explorer' }
        '3' { Get-Volume | Where-Object {$_.DriveLetter} | Format-Table DriveLetter,Size,SizeRemaining }
        'Q' { Clear-Host; Exit }        #  [b] ...or here within the Switch
        default {}
    }
    # Read the user input and react immediately without displaying character on the screen
    $Choice = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown').Character
}



# A better menu system that works across different host applications
#################################################
Clear-Host
# Why this is "better" than a raw ReadKey menu:
# - PromptForChoice works in every host, no manual screen drawing or key parsing
# - Arrow-key navigation, mnemonic keys (& letters), and a default selection come for free
# - Pressing ? shows the HelpMessage of each item automatically

# Build the menu.
# Each entry is a ChoiceDescription: the first argument is the visible label
# (& marks the mnemonic key), HelpMessage is the text shown when the user presses ?
$a = [System.Management.Automation.Host.ChoiceDescription]::new("&Service info")
$a.HelpMessage = "Get running services"

$b = [System.Management.Automation.Host.ChoiceDescription]::new("&Process info")
$b.HelpMessage = "Get running processes"

$c = [System.Management.Automation.Host.ChoiceDescription]::new("&Volume info")
$c.HelpMessage = "Get disk volumes"

$q = [System.Management.Automation.Host.ChoiceDescription]::new("&Quit")
$q.HelpMessage = "Exit the menu"

$Title       = 'Diagnostic Tools'
$Instruction = 'Select a task from the list below. Press ? for help.'
$MenuItems   = $a,$b,$c,$q
$DefaultItem = 3   # Quit is the default, so an accidental Enter is safe

# Calling the universal PromptForChoice method.
# It returns a zero-based integer: the index of the selected item in $MenuItems.
$Choice = $Host.UI.PromptForChoice($Title, $Instruction, $MenuItems, $DefaultItem)

# Write-Host (not Write-Information): $InformationPreference defaults to SilentlyContinue,
# so Write-Information output would be invisible to students running this demo.
Write-Host "You chose option number $Choice"

# Dispatch the selection
switch ($Choice) {
    0 { Get-Service | Select-Object -First 5 }
    1 { Get-Process | Select-Object -First 5 }
    2 { Get-Volume }
    3 { 'Goodbye!' }
}