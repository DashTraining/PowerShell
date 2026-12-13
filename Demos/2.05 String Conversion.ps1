#
#        _| _ __|_           Script:  '2.05 String Conversion.ps1'
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2020-02-12
#


# CONVERTING STRINGS TO OTHER STRINGS
# Convert-String is a Windows PowerShell 5.1 cmdlet; it is not included in PowerShell 7.
# The setup. Some strings written out to a file
@"
Johnathan.Doe@adatum.com
Jane.Smith@contoso.com
Ola.Nordmann@something.no
Fake.Person@dash.training
"@ | Out-File emails.txt

# Let's see the strings that got produced:
Get-Content .\emails.txt

# We want to get just the first and last name from those e-mail addresses

# First attempt
Get-Content .\emails.txt |
Convert-String -Example "First.Last@domain.com=Last,First"

# Almost. This didn't find the last entry.
# Possibly because it had a much longer domain extension.

# Second attempt, with two "examples" for the command to learn from
Get-Content .\emails.txt |
Convert-String -Example "First.Last@domain.com=Last,First","First.Last@short.muchlonger=Last,First" |
ConvertFrom-Csv -Header 'Last','First'



# PowerShell 7: rearrange names in this First.Last@domain sample using a regular expression.
Get-Content .\emails.txt |
ForEach-Object { $_ -replace '^([^@.]+)\.([^@.]+)@[^@]+$', '$2,$1' } |
ConvertFrom-Csv -Header 'Last','First'



# CONVERTING STRINGS TO OBJECTS
# ConvertFrom-String is a Windows PowerShell 5.1 cmdlet; it is not included in PowerShell 7.

# The setup:
$netstat = netstat

# Let's see just the data from that output.
# We don't care about the first 4 lines and want to clean up the leading spaces.
($netstat[4..($netstat.Length-1)]).trim()

# Now just have the system make sense of it by converting to objects.
# You need to tell the cmdlet which "columns" of data it's seeing.
($netstat[4..($netstat.Length-1)]).trim() |
ConvertFrom-String  -PropertyNames Protocol,TO,FROM,State



# PowerShell 7: split TCP and UDP rows on whitespace and assign the fields to objects.
$netstat | Where-Object { $_ -match '^\s*(TCP|UDP)\s+' } | ForEach-Object {
	$protocol, $to, $from, $state = $_.Trim() -split '\s+', 4
	[pscustomobject]@{ Protocol = $protocol; TO = $to; FROM = $from; State = $state }
}



# ...or you can just use this PowerShell cmdlet (as Bror pointed out)
Get-NetTCPConnection -State Established,SynSent
