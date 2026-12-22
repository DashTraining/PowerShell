#           _          _       
#        __| |____ ___| |__    
#       / _  |__  / __| '_ \           Script: 'ADMembership.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G 

<#
.SYNOPSIS
Uses the "Have I Been Pwned" API to check if a password has been exposed in a data breach.
.NOTES
Documented here: https://haveibeenpwned.com/API/v3?ref=troyhunt.com#SearchingPwnedPasswordsByRange
Does NOT expose any data outside of the local system.
#>
# TODO: Handle API/network failures explicitly.
# TODO: Return a structured result or use Write-Host for colors; Write-Output does not accept ForegroundColor or BackgroundColor.
[cmdletBinding()]
param(
    # Password to be checked
    [Parameter(Mandatory=$true)]
    [System.Security.SecureString]$Password,

    # Returns only an integer of number of occurences
    [switch]$Quiet
)

# Vendored from DashTools.psm1 so this script works on a fresh console; it previously
# called Unprotect-SecureString without importing the module (which would fail).
# from http://blogs.msdn.com/b/besidethepoint/archive/2010/09/21/decrypt-secure-strings-in-powershell.aspx
function Unprotect-SecureString {
    param(
        [Parameter(ValueFromPipeline=$true,Mandatory=$true,Position=0)]
        [System.Security.SecureString]
        $InputObject
    )

    $marshal = [System.Runtime.InteropServices.Marshal]
    $ptr = $marshal::SecureStringToBSTR( $InputObject )
    $str = $marshal::PtrToStringBSTR( $ptr )
    $marshal::ZeroFreeBSTR( $ptr )
    Write-Output $str
}

$Plain = $Password | Unprotect-SecureString
try {
    $PlainChars = [char[]]$Plain
    $PasswordHash = -join [System.Security.Cryptography.SHA1CryptoServiceProvider]::new().ComputeHash([Text.Encoding]::Utf8.GetBytes($PlainChars)).ForEach{$_.ToString("X2")}
}
finally {
    # Best-effort cleanup: zero the plaintext char buffer and drop the references
    # so the unprotected password does not linger in memory.
    if ($PlainChars) {
        for ($i = 0; $i -lt $PlainChars.Length; $i++) { $PlainChars[$i] = [char]0 }
    }
    $PlainChars = $null
    $Plain      = $null
}
$Password.Dispose()

$HashList     = (Invoke-WebRequest -Method Get -Uri "https://api.pwnedpasswords.com/range/$($PasswordHash.Substring(0,5))").Content.Split("`n")
$Search       = $PasswordHash.Substring(5)
$Count        = 0
foreach ($line in $HashList) {
    if ($line.Contains($Search)) {
        $Count = $line.Split(':')[1] -as [int]
        break
    } 
}

if ($Quiet.IsPresent) {
    return $Count
}

if ($Count) {
    Write-Output "This password has been seen $Count times before!" -ForegroundColor Red -BackgroundColor White
} else {
    Write-Output "This password wasn't found." -ForegroundColor Green -BackgroundColor White
}
