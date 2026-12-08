#
#        _| _ __|_           Script:  '3.00 ArgumentCompleter.ps1'
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2016-12-04
#


# ARGUMENT COMPLETER
# for Intellisense and <Tab> completion

class LetterCompleter : System.Management.Automation.IArgumentCompleter {
    # PowerShell calls this method when the host asks for argument suggestions.
    [System.Collections.Generic.IEnumerable[System.Management.Automation.CompletionResult]] CompleteArgument(
        [string]$commandName,
        [string]$parameterName,
        [string]$wordToComplete,
        [System.Management.Automation.Language.CommandAst]$commandAst,
        [System.Collections.IDictionary]$fakeBoundParameters
    ) {
        # Return A to Z for any input. The typed prefix is available in $wordToComplete.
        return [System.Management.Automation.CompletionResult[]]@(
            foreach ($l in [char[]]'ABCDEFGHIJKLMNOPQRSTUVWXYZ') {

                [System.Management.Automation.CompletionResult]::new(
                    $l, # Text inserted into the command line.
                    $l, # Text displayed in the suggestion list.
                    [System.Management.Automation.CompletionResultType]::ParameterValue,
                    "The letter $l" # Tooltip shown by hosts that support it.
                ) # end ...CompletionResult
            } # end foreach
        ) # end return
    } # end CompleteArgument
} # end class


# Dot-source this demo, then type Write-Letter -Letter and press Tab.
function Write-Letter {
    param (
        # Attach the completer to the Letter parameter.
        [ArgumentCompleter([LetterCompleter])]
        [char]$Letter
    )
    Write-Output $Letter
}
