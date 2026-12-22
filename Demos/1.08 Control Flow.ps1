#
#        _| _ __|_           Script:  '1.08 Control Flow.ps1'
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2019-09-20
#                            Mod on:  2020-03-03 : commented code
#


# CONTROL FLOW EXAMPLES

## LOOPS

### FOREACH
# In cmdlet form, this typically takes input from the pipeline.
# The special placeholder variable ($_ or $PSItem) is used to represent each individual passed object.
Get-Service X* | ForEach-Object { Write-Host -f White -b DarkCyan $_.DisplayName }

# In statement form, a new variable and a collection to iterate are enclosed parenthesis,
# and the new variable is used in the code block to represent each individual passed object.
# If passed through a variable, traditionally the collection is named as a plural and
# the new variable representing each object is named as singular.
$ManyServices = Get-Service X*
foreach ($OneService in $ManyServices) {
    Write-Host -f White -b DarkCyan $OneService.DisplayName
}


### FOR
# Like in many other languages, PowerShell has a 'For loop'.
# The parenthesis hold the: initial counter value,
#                           condition for running the loop,
#                           operation to be performed on the counter each time the loop runs.
# Traditionally, counters are named i, j, k.
# This example counts from 1 to 10:
for ($i = 1; $i -lt 11; $i++) {
    Write-Host -f White -b DarkCyan $i
}


## WHILE AND UNTIL
# Constructs that are similar to each other and loop, checking a condition to quit.
# Difference is in WHEN the condition is checked and whether we expect a value of TRUE or FALSE.

# Checks condition at the beginning. Condition has to be FALSE to quit.
Clear-Host
while ((Read-Host -Prompt 'Type "Q" to quit') -ne 'Q') {
    Write-Host -f White -b DarkCyan 'Running code in ScriptBlock'
}

# Checks condition after first execution of script block. Condition has to be FALSE to quit.
Clear-Host
do {
    Write-Host -f White -b DarkCyan 'Running code in ScriptBlock'
} while ((Read-Host -Prompt 'Type "Q" to quit') -ne 'Q')

# Checks condition after first execution of script block. Condition has to be TRUE to quit.
Clear-Host
do {
    Write-Host -f White -b DarkCyan 'Running code in ScriptBlock'
} until ((Read-Host -Prompt 'Type "Q" to quit') -eq 'Q')


## CONDITIONAL STATEMENTS

### IF
# Like in other languages, processes a script block if the condition is true
cls
$ComputerName = Read-Host -Prompt 'Type a computer name'

if ($ComputerName -eq 'LON-DC1') {
    'The DC in London'
}

# Combined with ELSE, to run a script block when the condition is false
cls
$ComputerName = Read-Host -Prompt 'Type a computer name'

if ($ComputerName -eq 'LON-DC1') {
    'The DC in London'
} else {
    'Unknown computer'
}


# Can combine multiple (even different) conditions with 'elseif'.
# Make sure the most specific case is checked first. Only single match is made.
cls
$ComputerName = Read-Host -Prompt 'Type a computer name'

if ($ComputerName -eq 'LON-DC1') {
    'The DC in London'
} elseif ((Get-Date).Hour -lt 7) { # unrelated comparison, but possible to do within the IF
    'This is too early for me'
} elseif ($ComputerName -like "*DC?") {
    'Some other DC, but not  the London ONE'
} elseif ($ComputerName -like "*CL?" -or $ComputerName -like "*CL??") {
    'A client'
} else {
    'Unknown computer'
}


# You can do multiple comparisons in one IF clause...
Clear-Host
$ComputerName = Read-Host -Prompt 'Type a computer name'
if ($ComputerName -eq 'LON-DC1' -or $ComputerName -eq 'LON-DC2' -or $ComputerName -eq 'LON-DC3') {
    'This is a known DC in London'
} else {
    'Unknown computer'
}

# ...but think of ways to shorten the comparisons
Clear-Host
$ComputerName = Read-Host -Prompt 'Type a computer name'
if ($ComputerName -in 'LON-DC1','LON-DC2','LON-DC3') {
    'This is a known DC in London'
} else {
    'Unknown computer'
}


# just LEFT side of -AND being checked in the IF
Set-StrictMode -Version Latest
Clear-Host
if ($false -and ($ComputerName.RandomAccessMemorySize -gt 16GB)) {
    'Will not be reached'
} else {
    'Will be reached without running right side'
}

Clear-Host
if ($true -or ($ComputerName.StorageDiskCapacity -gt 100GB)) {
    'Will be reached without running right side'
}


# in PowerShell 7 you can also do:
((Read-Host -Prompt "Type a computer name") -LIKE "*DC?") ? 'This is a DC in London' : 'Unknown Computer'


# SWITCH (also called CASE) STATEMENT
# Compares input from parenthesis against values on subsequent lines.
# Multiple matches are allowed, so a 'break' statement can be used to exit the switch.
# Does exact comparisons by default, but can also use wildcards or Regular Expressions.
cls
switch -Wildcard (Read-Host -Prompt 'Type a computer name') {
    '*DC*'  { 'The DOMAIN CONTROLLER'}
    '*CL*'  { 'The CLIENT'}
    '*LON*' { 'in London'; BREAK }
    '*OSL*' { 'in Oslo'   }
    '*WDC*' { 'in Washington, District of Columbia' }
    default { 'UNKNOWN' }
}


# Break vs Continue
# Thanks Jiri for asking this ;)
# Both examples loop over the same fixed list of numbers (1 through 10),
# so the demo behaves identically on every machine. The difference:
#   continue skips the rest of the CURRENT iteration and moves to the next one.
#   break    exits the loop entirely at the first match.

# 'continue': even numbers are skipped, only the odd ones are shown: 1 3 5 7 9
cls
foreach ($n in 1..10) {
    if ($n % 2 -eq 0) { continue }
    $n
}

# 'break': the loop stops as soon as it reaches 5, so only 1 2 3 4 are shown
cls
foreach ($n in 1..10) {
    if ($n -eq 5) { break }
    $n
}
