#
#        _| _ __|_           Script:  '2.02 Send-Mail.ps1' 
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2021-02-11
#


# E-MAILING
# Uses the MailKit library that replaces System.Net.Mail

# Read the Send-Mail function, the setup requirements, the data structure for
# mail server configuration and examples of function invocation.



# SETUP

# The right assemblies need to be in place for the right Namespaces to be available.
# NuGet in Windows PowerShell seems to have issues. Try the below line with PowerShell 7.
Find-Package -Name 'MimeKit','MailKit','System.Buffers' `
             -Source 'https://www.nuget.org/api/v2' |
Install-Package -Verbose
# Also needs the Unprotect-SecureString function. It used to come from my
# external DashTools module; it is now vendored inline below so this script
# is self-contained.


# SERVER DATA

# Store connection parameters in an object like below. It may be wise to save this in your $PROFILE.
# The password is encrypted using your Windows session key. It's safe!
$MailConfig = [PSCustomObject][ordered]@{Server='smtp.gmail.com';Port=587;Address='';User='you@gmail.com';Password=''}
$MailConfig.Address  = $MailConfig.User
$MailConfig.Password = Read-Host -Prompt "Password for user $($MailConfig.User) on server $($MailConfig.Server)" -AsSecureString |
                       ConvertFrom-SecureString



# THE FUNCTION

# Unprotect-SecureString: minimal inline implementation (previously part of
# the external DashTools module). Converts a SecureString back to plain text
# so MailKit can authenticate.
function Unprotect-SecureString {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [securestring]$SecureString
    )

    begin {
        # Allocate unmanaged memory holding the decrypted Unicode string.
        $Pointer = [System.Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($SecureString)
    }

    process {
        # Read the managed string from the unmanaged buffer.
        [System.Runtime.InteropServices.Marshal]::PtrToStringUni($Pointer)
    }

    end {
        # Zero and free the unmanaged buffer so the plaintext does not linger.
        [System.Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($Pointer)
    }
}

# Put this in a module.
# Looking for the right assemblies needs fixing. Here the paths are hard-coded
# and appropriate for Windows Powershell. Other paths required for Core.

function Send-Mail {
    <#
    .SYNOPSIS
    Sends an e-mail message.
    .DESCRIPTION
    Theis cmdlet uses the MailKit library to send an e-mail message
    to the specified recipient with the provided title and body.
    .PARAMETER To
    Specifies the addresses to which the mail is sent.
    .PARAMETER Body
    Specifies the body (text content only) of the e-mail message.
    .PARAMETER Subject
    Specifies the subject of the e-mail message. The default value is set to the name of the previously executed command.
    #>

    [CmdletBinding()]
    param(
        [parameter(Mandatory=$true)]
        [string[]]$To,

        [parameter(Mandatory=$false)]
        [string]$Subject = "Send-Mail RESULT of $^",

        [parameter(Mandatory=$true,ValueFromPipeline=$true)]
        [string[]]$Body
    )

    BEGIN {
        # Load required assemblies
        $RequiredAssemblies = 'MailKit','MimeKit','System.Buffers'
        foreach ($Assembly in $RequiredAssemblies) {
            (Get-Package -ProviderName NuGet -Name $Assembly).Source
        }
        
        # TODO: Change so that paths don't need to be hard-coded
        # TODO: Consider different environment versions
        $PathMailKit =  'C:\Program Files\PackageManagement\NuGet\Packages\MailKit.3.3.0\lib\net48\MailKit.dll'
        $PathMimeKit =  'C:\Program Files\PackageManagement\NuGet\Packages\MimeKit.3.4.0\lib\net48\MimeKit.dll'
        $PathBuffers =  'C:\Program Files\PackageManagement\NuGet\Packages\System.Buffers.4.5.1\lib\net461\System.Buffers.dll'
        [System.Reflection.Assembly]::LoadFile($PathMailKit) > $null
        [System.Reflection.Assembly]::LoadFile($PathMimeKit) > $null
        [System.Reflection.Assembly]::LoadFile($PathBuffers) > $null
        # LoadFile doesn't work on its own. Neither does Add-Type on its own.
        # Doing both works. Why?
        Add-Type -Path $PathMailKit,$PathMailKit,$PathBuffers

        # Create message object
        $Message = New-Object -TypeName MimeKit.MimeMessage
        # Define From, To, and Subject
        $Message.From.Add($MailConfig.Address)
        foreach ($MailRecipient in $To) {
            $Message.To.Add($MailRecipient)
	    }
        $Message.Subject = $Subject

        # Start constructing message body
        $MessageBody = New-Object MimeKit.BodyBuilder
    }

    PROCESS {
        foreach ($Line in $Body) {
            # Add single line to message body
            $MessageBody.TextBody += ($Line + "`n")
        }
    }

    END {
        # Save the message body
        $Message.Body  = $MessageBody.ToMessageBody()

        # Create mail client
        $SMTP = New-Object MailKit.Net.Smtp.SmtpClient
        # Set TLS to automatically negotiate security
        $SSLAuto = [MailKit.Security.SecureSocketOptions]::Auto

        try {
            # Connect and send
            $SMTP.Connect($MailConfig.Server, $MailConfig.Port, $SSLAuto)
            $SMTP.Authenticate($MailConfig.User, ($MailConfig.Password | ConvertTo-SecureString | Unprotect-SecureString))
            $SMTP.Send($Message)
        } catch {
		    Write-Output "There was a problem sending the e-mail."
	    }

        # Cleanup
        $SMTP.Disconnect($true)
        $SMTP.Dispose()
    } # END END
} # END function



# EXAMPLES

# Send a simple message (uses $MailConfig from the SERVER DATA section above):
#
#   Send-Mail -To 'recipient@example.com' -Body 'Hello from the MailKit demo!'
#
# The subject defaults to the name of the previously executed command ($^),
# so it reflects the last command that ran. You can override it:
#
#   Send-Mail -To 'recipient@example.com' -Subject 'Demo run' -Body 'Testing 1-2-3'
#
# Body accepts pipeline input, so multiple lines can be sent at once:
#
#   'Line one.', 'Line two.' | Send-Mail -To 'recipient@example.com'
#
# NOTE: Uncomment and adapt the lines above only after completing SETUP and
# SERVER DATA - running them will actually send an e-mail.


