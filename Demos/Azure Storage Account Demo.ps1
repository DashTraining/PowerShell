#           _          _
#        __| |____ ___| |__
#       / _  |__  / __| '_ \           Script: 'Azure Storage Account Demo.ps1'
#      | (_| |(_| \__ \ | | |          Author: Paul 'Dash'
#       \__,_\__,_|___/_| |_(_)        E-mail: paul@dash.training
#       T  R  A  I  N  I  N  G


# TODO: Add parameters and prerequisite/login checks
# TODO: generate a globally unique storage name
# TODO: replace the personal photo path with sample data
# TODO: finish with opt-in cleanup/cost guidance.
# TODO: Verify Azure login and subscription prerequisites before running this script.
# Create a SA
New-AzStorageAccount -ResourceGroupName $RGName `
                     -Location $Loc `
# TODO: Storage account names are globally unique; replace the hard-coded name with a generated unique name so it does not collide for students.
                     -Name 'gdcstoragedemo2' `
                     -SkuName 'Standard_LRS' `
                     -OutVariable sa

$sa.Context

# Create a BLOB Container in the SA
New-AzStorageContainer -Name 'gallery' -Context $sa.Context -Permission blob

# Upload some files
# TODO: This path is machine-specific; replace it with sample data that exists on student machines.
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
# TODO: Add opt-in cleanup and cost guidance for billable resources.
