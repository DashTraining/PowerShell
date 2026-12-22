<#
.SYNOPSIS
    Generates a random password-like token.

.DESCRIPTION
    Lesson: build a random string from character codes with Get-Random.

    Generates a password of a specified length from randomly chosen characters.
    At least one of -IncludeUppercase, -IncludeLowercase, or -IncludeDigits must be specified.

    Note: Get-Random is NOT cryptographically secure. Do not use this
    function to generate real passwords; for that, use a cryptographic
    RNG such as [System.Security.Cryptography.RandomNumberGenerator].

    Prerequisites:
    - Any supported PowerShell version; no modules or Windows specifics
      required.
    - Nothing to clean up: the result is a string in memory only.

.PARAMETER Length
    Sets the length of the generated password. Valid range is 1 to 64.

.PARAMETER IncludeUppercase
    Include capital letters (A-Z) in the character pool.

.PARAMETER IncludeLowercase
    Include lowercase letters (a-z) in the character pool.

.PARAMETER IncludeDigits
    Include digits (0-9) in the character pool.

.EXAMPLE
    . '.\3.04 New-Password.ps1'
    New-Password -Length 5 -IncludeDigits

    Generates a password that is five characters long.
    Safe to run anywhere; it only creates a string in memory.

    Expected output (random, so values differ every run):

        48291

.EXAMPLE
    New-Password -Length 12 -IncludeUppercase -IncludeLowercase -IncludeDigits

    Generates a 12-character password drawing from all three classes.
#>

function New-Password {
    # TODO: Present this as a random-token example or use a cryptographic RNG; guarantee the requested character classes.
    [cmdletbinding()]
    param (
        [parameter(Mandatory=$true)]
        [ValidateRange(1,64)]
        [int]$Length,

        [switch]$IncludeUppercase,

        [switch]$IncludeLowercase,

        [switch]$IncludeDigits
    )

    if (-not ($IncludeUppercase -or $IncludeLowercase -or $IncludeDigits)) {
        Write-Error 'Select at least one character class: -IncludeUppercase, -IncludeLowercase, or -IncludeDigits.'
        return
    }

    New-Variable -Name Password

    Write-Verbose "Generating a password of length $Length..."

    for ($i = 1; $i -le $Length; $i++) {
        # Initialize blank array
        [char[]]$CharsToChooseFrom = @()

        # Get-Random's -Minimum is inclusive and -Maximum is exclusive,
        # so -Maximum is one past the last wanted code to include 'Z' (90), 'z' (122), and '9' (57).
        if ($IncludeUppercase) {
            $CharsToChooseFrom += Get-Random -Minimum 65 -Maximum 91
        }
        if ($IncludeLowercase) {
            $CharsToChooseFrom += Get-Random -Minimum 97 -Maximum 123
        }
        if ($IncludeDigits) {
             $CharsToChooseFrom += Get-Random -Minimum 48 -Maximum 58
        }
        $Password += $CharsToChooseFrom | Get-Random
    }

    Write-Output $Password
} # end of function