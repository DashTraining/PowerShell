#
#        _| _ __|_           Script:  '3.00 LanguageParser.ps1'
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2022-06-12
#


# LANGUAGE PARSER
# * recognizing individual tokens
# * syntax tree grouping into commands
# * use a parse error to find a typo

# NOTE: ParseInput reads the source text without running any of the sample commands.


# Tokens are pieces of source text with a category, such as a parameter name,
# string literal, or pipe. This enum lists the categories the parser can report.
[enum]::GetValues([System.Management.Automation.Language.TokenKind])

# There are this many categories in this version of PowerShell:
[enum]::GetValues([System.Management.Automation.Language.TokenKind]) | Measure-Object



# Analyze a simple command
##########################
# Before parsing, predict which parts are the command, parameter, and argument.
$simpleSource = "Get-ChildItem -Path '.'"
Clear-Host
$simpleSource

# ParseInput returns an abstract syntax tree (AST). The two [ref] arguments
# let it put the tokens and errors into our variables. Here we only need those.
$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput(
    $simpleSource, [ref]$tokens, [ref]$parseErrors
)

# Text shows the original spelling,
# Kind gives the token category
# TokenFlags can add context
$tokens | Format-Table Text, Kind, TokenFlags -AutoSize
# Expect zero parse errors.
"Parse errors: $($parseErrors.Count)"


# Analyze a pipeline with assignment, an array, and a script block
##########################
$pipelineSource = @'
$APIPA = '169.*'
Get-NetIPAddress -AddressFamily IPv4 -AddressState Deprecated,'Duplicate',"Invalid" |
    Where-Object { $_.IPAddress -notlike $APIPA } |
    Select-Object -First 1
'@
Clear-Host
$pipelineSource

$tokens = $null
$parseErrors = $null
$pipelineAst = [System.Management.Automation.Language.Parser]::ParseInput(
    $pipelineSource, [ref]$tokens, [ref]$parseErrors
)

# Compare the three -AddressState values:
#  Deprecated is a bare word,
#  'Duplicate'# is a string literal
#  "Invalid" is an expandable string even though it has no variable to expand.
$tokens | Format-Table Text, Kind, TokenFlags -AutoSize
"Parse errors: $($parseErrors.Count)"

# The AST groups pieces of syntax into nodes such as assignments, pipelines, and commands.
# Search for CommandAst nodes to list the three commands in order:
$commands = $pipelineAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.CommandAst]
}, $true)
"Pipeline commands: $(($commands | ForEach-Object GetCommandName) -join ' -> ')"


# Find a deliberate syntax error
##########################
# Predict the error before parsing. The filter opens with { and never closes.
$invalidSource = @'
Get-ChildItem -Path '.' |
    Where-Object { $_.Name -like '*.log'
'@
$invalidSource

$tokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput(
    $invalidSource, [ref]$tokens, [ref]$parseErrors
)

# Read the error ID, then locate line 2, column 18 in the sample string.
# The parser points to the opening brace.
$parseErrors | Format-Table -AutoSize -Wrap ErrorId,
    @{Name = 'Line'; Expression = { $_.Extent.StartLineNumber }},
    @{Name = 'Column'; Expression = { $_.Extent.StartColumnNumber }},
    Message
