#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: 'Demo - Debugging target.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G



# Harmless executable statement for the driver's top-level line-breakpoint example.

Write-Host 'First line that runs' -ForegroundColor White -BackgroundColor DarkGreen

# TOP-LEVEL LINE BREAKPOINT TARGET
Write-Host 'Another line' -ForegroundColor White -BackgroundColor DarkRed

# Emits debug messages and contains a marked line for line-breakpoint demos.
function Invoke-DebugMessageDemo {
    [CmdletBinding()]
    param()

    Write-Debug 'About to build a greeting.'
    $greeting = 'Hello'
    Write-Debug "Greeting is currently '$greeting'."
    # LINE BREAKPOINT TARGET
    Write-Host "$greeting, debugger" -ForegroundColor White -BackgroundColor DarkBlue
}

# Returns a greeting word so Step Into has somewhere useful to go.
function Get-GreetingWord {
    [CmdletBinding()]
    param()

    Write-Host 'Hello' -ForegroundColor White -BackgroundColor DarkBlue
}

# Builds a greeting by calling a helper so stepping has visible structure.
function Invoke-SteppingDemo {
    [CmdletBinding()]
    param(
        [string]$Name = 'Debugger'
    )

    # STEPPING BREAKPOINT TARGET
    $greeting = Get-GreetingWord
    Write-Host "$greeting, $Name" -ForegroundColor White -BackgroundColor DarkBlue
}

# Runs a tiny function so Set-PSDebug tracing has something readable to trace.
function Invoke-TracingDemo {
    [CmdletBinding()]
    param()

    $value = 10
    $value += 5
    $value / 3
}

# Calls a built-in command from a normal helper function.
function Invoke-NormalCultureLookup {
    [CmdletBinding()]
    param()

    Get-Culture | Out-Null
}

# Calls the same built-in command from a helper hidden from the debugger.
function Invoke-HiddenCultureLookup {
    [System.Diagnostics.DebuggerHidden()]
    [CmdletBinding()]
    param()

    Get-Culture | Out-Null
}

# Deliberately introduces the wrong shipping cost for the bug-hunt.
function Set-ExpressShipping {
    [CmdletBinding()]
    param()

    $script:ShippingCost = 50 # Bug: this should be 5, not 50
}

# Calculates an invoice total and optionally triggers the shipping bug.
function Get-InvoiceTotal {
    [CmdletBinding()]
    param(
        [int]$Quantity,
        [decimal]$UnitPrice,
        [switch]$Express
    )

    $script:ShippingCost = 5
    $subtotal = $Quantity * $UnitPrice

    if ($Express) {
        Set-ExpressShipping
    }

    [Math]::Round($subtotal + $script:ShippingCost, 2)
}
