#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: 'Azure Storage Account Demo.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G


# TODO: Add parameters
# TODO: generate a globally unique storage name
# TODO: replace the personal photo path with sample data
# TODO: finish with opt-in cleanup/cost guidance.

# --- Prerequisite checks: Az module, Azure login, subscription selection ---
# (Implements the "prerequisite/login checks" part of issue #116.
#  The "Add parameters" part is tracked separately in PR #89.)

if (-not (Get-Module -ListAvailable -Name 'Az.Accounts')) {
    Write-Warning "The 'Az' module is not installed on this machine.`nInstall it first, then run this script again:  Install-Module Az -Scope CurrentUser"
    return
}

try {
    $azContext = Get-AzContext -ErrorAction Stop
} catch {
    Write-Warning "You are not logged in to Azure.`nLog in first, then run this script again:  Connect-AzAccount"
    return
}

if (-not $azContext.Subscription) {
    Write-Warning "No Azure subscription is selected.`nSelect one first, then run this script again:  Set-AzContext -SubscriptionId '<your-subscription-id>'"
    return
}

Write-Host "Prerequisites OK - logged in as '$($azContext.Account)' using subscription '$($azContext.Subscription.Name)'." -ForegroundColor Green

# Create a SA
New-AzStorageAccount -ResourceGroupName $RGName `
                     -Location $Loc `
                     -Name 'gdcstoragedemo2' `
                     -SkuName 'Standard_LRS' `
                     -OutVariable sa

$sa.Context

# Create a BLOB Container in the SA
New-AzStorageContainer -Name 'gallery' -Context $sa.Context -Permission blob

# Upload some files
Get-ChildItem C:\Users\Paul\OneDrive\Pictures\_MG*.jpg |
ForEach-Object {
  Set-AzStorageBlobContent -Container 'gallery' `
                           -File $_.FullName `
                           -Blob $_.Name `
                           -Context $sa.Context `
                           -Properties @{"ContentType" = "image/jpeg"}
}

# Retrieve links for access
(Get-AzStorageBlob -Container 'gallery' -Context $sa.Context).ICloudBlob.uri.AbsoluteUri
