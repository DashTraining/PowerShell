#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: '1.08 Debugging.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G

<# Demonstration of debugging:
- line breakpoints
- command breakpoints
- variable breakpoints
- DebuggerHidden
- breakpoint actions
#>

# SETUP: Run this block first in the interactive console. It is safe to rerun.
#region Setup

# It works when the current location is this folder or the repository root.
$targetScript = '.\1.08 Debugging target.ps1'

# Only manage breakpoints from demo lesson file.
function Get-DemoBreakpoint {
    @(
        Get-PSBreakpoint -Script $targetScript
    ) | Sort-Object -Property Id -Unique
}

function Clear-DemoBreakpoint {
    Get-DemoBreakpoint | Remove-PSBreakpoint
}

# The marker must appear exactly once; the breakpoint is placed on the following executable line.
function Get-DemoLineNumber {
    param(
        [Parameter(Mandatory)] [string]$ScriptPath,
        [Parameter(Mandatory)] [string]$Marker
    )

    $matches = @(Select-String -LiteralPath $ScriptPath -SimpleMatch $Marker)
    if ($matches.Count -ne 1) {
        throw "Expected one occurrence of marker '$Marker' in '$ScriptPath'; found $($matches.Count)."
    }
    $matches[0].LineNumber + 1
}

# Remove stale lesson breakpoints before loading the companion. This does not touch other files.
Clear-DemoBreakpoint
Get-DemoBreakpoint # Expect no output.

#endregion


# 1. TOP-LEVEL LINE BREAKPOINT AND TARGET SETUP
# Set the breakpoint before dot-sourcing, then inspect the script file.
Set-PSBreakpoint -Script $targetScript -Line (Get-DemoLineNumber -ScriptPath $targetScript -Marker '# TOP-LEVEL LINE BREAKPOINT TARGET') | Out-Null
Get-DemoBreakpoint

# Notice which output gets printed.
. $targetScript

Clear-DemoBreakpoint # The target functions remain loaded for the following selected sections.


# PRELUDE: Write-Debug and $DebugPreference
Invoke-DebugMessageDemo # Default preference normally hides this message.

$DebugPreference = 'Continue'
Invoke-DebugMessageDemo # Observe the debug messages, then restore the preference.


# 2. LINE BREAKPOINT INSIDE A FUNCTION
# Set the stop on the helper call, then run Invoke-SteppingDemo as a separate selection.
Set-PSBreakpoint -Script $targetScript -Line (Get-DemoLineNumber -ScriptPath $targetScript -Marker '# STEPPING BREAKPOINT TARGET') | Out-Null
Get-DemoBreakpoint
Invoke-SteppingDemo
Clear-DemoBreakpoint
# At the stop: step into Get-GreetingWord, step over the call, step out, inspect variables/call stack.


# 3. COMMAND BREAKPOINT IN A NORMAL FUNCTION
# Run this section first. It stops before the built-in Get-Culture command executes.
Set-PSBreakpoint -Script $targetScript -Command Get-Culture | Out-Null
Get-DemoBreakpoint
Invoke-NormalCultureLookup
# Continue from the stop. Leave this breakpoint active for the hidden-function comparison below.


# 4. COMPARISON WITH [DebuggerHidden()]
# Run after section 3: the same command breakpoint is active, but the helper's internals are hidden.
Invoke-HiddenCultureLookup
Clear-DemoBreakpoint


# 5. VARIABLE BREAKPOINT BUG-HUNT
# ShippingCost starts at 5; Set-ExpressShipping deliberately overwrites it with 50.
Set-PSBreakpoint -Script $targetScript -Variable ShippingCost -Mode Write | Out-Null
Get-DemoBreakpoint
Get-InvoiceTotal -Quantity 2 -UnitPrice 15 -Express
Clear-DemoBreakpoint
# At each write, inspect the value and call stack; identify the unexpected write inside Set-ExpressShipping.


# 6. BREAKPOINT ACTIONS
# Action blocks log and continue; they do not pause for interactive debugger commands.
Set-PSBreakpoint -Script $targetScript -Command Set-ExpressShipping -Action {
    Write-Host 'Action breakpoint: Set-ExpressShipping was called.' -ForegroundColor Yellow
} | Out-Null

Set-PSBreakpoint -Script $targetScript -Variable ShippingCost -Mode Write -Action {
    $callers = Get-PSCallStack | Select-Object -First 3 | ForEach-Object Command
    Write-Host ("Action breakpoint: ShippingCost is now {0}; call stack: {1}" -f $script:ShippingCost, ($callers -join ' <- ')) -ForegroundColor Yellow
} | Out-Null

Get-DemoBreakpoint
Get-InvoiceTotal -Quantity 2 -UnitPrice 15 -Express
Clear-DemoBreakpoint


# 7. Set-PSDebug TRACING
# Select this whole block only when tracing is off. Set-PSDebug has no query for a prior trace level.
try {
    Set-PSDebug -Trace 1
    Invoke-TracingDemo
} finally {
    Set-PSDebug -Off # Also run this line manually if you interrupt the block.
}


# 8. CLEANUP AND EDITOR MAPPING
# Run this cleanup block if a section was interrupted before its own Clear-DemoBreakpoint line.
Clear-DemoBreakpoint
# Built-in c/s/v/o/l/k map roughly to Continue/Step Into/Step Over/Step Out/List/Call Stack.
# In an editor, also inspect Variables and Watch. Breakpoint commands work in Windows PowerShell 5.1 and PowerShell 7.
