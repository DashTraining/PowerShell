[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
# TODO: Convert the configuration block to validated parameters and add SupportsShouldProcess plus an explicit backup/recovery checkpoint before replacing or deleting any disk.
# TODO: Add bounded copy/startup waits, try/finally revocation and cleanup, post-copy integrity checks, current Az prerequisites, cost warnings, and a disposable test scenario.
param() {
	$ExistingDiskID         = "/subscriptions/{ID}/resourceGroups/DASH-Demo-rg/providers/Microsoft.Compute/disks/DASH-Demo-vm_disk1"

	$VMName         = "DASH-Demo-vm"

	$DiskSizeGB     = 32

	$AzSubscription = "Dash Training"

	# Name of the Managed Disk
	$NewDiskName    = "DASH-Demo-vhd"
}


# Script
# Provide your Azure admin credentials
Connect-AzAccount

#Provide the subscription Id of the subscription where snapshot is created
Select-AzSubscription -Subscription $AzSubscription

# VM to resize disk of
$VM = Get-AzVm | ? Name -eq $VMName

#Provide the name of your resource group where snapshot is created
$resourceGroupName = $VM.ResourceGroupName

# Get Disk from ID
$Disk = Get-AzDisk | ? Id -eq $ExistingDiskID

# Get VM/Disk generation from Disk
$HyperVGen = $Disk.HyperVGeneration

# Get Disk Name from Disk
$DiskName = $Disk.Name

# Get SAS URI for the Managed disk
$SAS = Grant-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $DiskName -Access 'Read' -DurationInSecond 600000;

#Provide storage account name where you want to copy the snapshot - the script will create a new one temporarily
$storageAccountName = "shrink" + [system.guid]::NewGuid().tostring().replace('-','').substring(1,18)

# Cost warning: the full OS disk VHD is copied into temporary storage, so storage
# and read charges accrue for the whole disk size until the temp storage account
# is removed at the end of the run.
Write-Warning "This script copies the full OS disk VHD to temporary storage account '$storageAccountName'. Charges will accrue for the lifetime of that storage account; the script removes it at the end, but any failure before then will leave it billing."

#Name of the storage container where the downloaded snapshot will be stored
$storageContainerName = $storageAccountName

#Provide the name of the VHD file to which snapshot will be copied.
$destinationVHDFileName = "$($VM.StorageProfile.OsDisk.Name).vhd"

#Create the context for the storage account which will be used to copy snapshot to the storage account 
$StorageAccount = New-AzStorageAccount -ResourceGroupName $resourceGroupName -Name $storageAccountName -SkuName Standard_LRS -Location $VM.Location
$destinationContext = $StorageAccount.Context
$container = New-AzStorageContainer -Name $storageContainerName -Permission Off -Context $destinationContext

#Copy the snapshot to the storage account and wait for it to complete.
#The read SAS grant is revoked in a finally block so that a failure or early
#exit cannot leave the grant open on the disk.
try {
	Start-AzStorageBlobCopy -AbsoluteUri $SAS.AccessSAS -DestContainer $storageContainerName -DestBlob $destinationVHDFileName -DestContext $destinationContext
	while(($state = Get-AzStorageBlobCopyState -Context $destinationContext -Blob $destinationVHDFileName -Container $storageContainerName).Status -ne "Success") { $state; Start-Sleep -Seconds 20 }
	$state
}
finally {
	# Revoke SAS token
	Revoke-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $DiskName
}

# Emtpy disk to get footer from
$emptydiskforfootername = "$($VM.StorageProfile.OsDisk.Name)-empty.vhd"

$diskConfig = New-AzDiskConfig `
    -Location $VM.Location `
    -Zone $VM.Zones `
    -CreateOption Empty `
    -DiskSizeGB $DiskSizeGB `
    -HyperVGeneration $HyperVGen

$dataDisk = New-AzDisk `
    -ResourceGroupName $resourceGroupName `
    -DiskName $emptydiskforfootername `
    -Disk $diskConfig

$VM = Add-AzVMDataDisk `
    -VM $VM `
    -Name $emptydiskforfootername `
    -CreateOption Attach `
    -ManagedDiskId $dataDisk.Id `
    -Lun 63

Update-AzVM -ResourceGroupName $resourceGroupName -VM $VM

if ($PSCmdlet.ShouldProcess($VMName, 'Stop VM to attach the temporary footer disk')) {
	$VM | Stop-AzVM -Force
}


# Get SAS token for the empty disk
$SAS = Grant-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $emptydiskforfootername -Access 'Read' -DurationInSecond 600000;

# Copy the empty disk to blob storage.
#The read SAS grant is revoked in a finally block so that a failure or early
#exit cannot leave the grant open on the disk.
try {
	Start-AzStorageBlobCopy -AbsoluteUri $SAS.AccessSAS -DestContainer $storageContainerName -DestBlob $emptydiskforfootername -DestContext $destinationContext
	while(($state = Get-AzStorageBlobCopyState -Context $destinationContext -Blob $emptydiskforfootername -Container $storageContainerName).Status -ne "Success") { $state; Start-Sleep -Seconds 20 }
	$state
}
finally {
	# Revoke SAS token
	Revoke-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $emptydiskforfootername
}

# Remove temp empty disk
Remove-AzVMDataDisk -VM $VM -DataDiskNames $emptydiskforfootername
Update-AzVM -ResourceGroupName $resourceGroupName -VM $VM

# Delete temp disk
if ($PSCmdlet.ShouldProcess($emptydiskforfootername, 'Delete temporary empty disk')) {
	Remove-AzDisk -ResourceGroupName $resourceGroupName -DiskName $emptydiskforfootername -Force;
}

# Get the blobs
$emptyDiskblob = Get-AzStorageBlob -Context $destinationContext -Container $storageContainerName -Blob $emptydiskforfootername
$osdisk = Get-AzStorageBlob -Context $destinationContext -Container $storageContainerName -Blob $destinationVHDFileName

$footer = New-Object -TypeName byte[] -ArgumentList 512
write-output "Get footer of empty disk"

$downloaded = $emptyDiskblob.ICloudBlob.DownloadRangeToByteArray($footer, 0, $emptyDiskblob.Length - 512, 512)

$osDisk.ICloudBlob.Resize($emptyDiskblob.Length)
$footerStream = New-Object -TypeName System.IO.MemoryStream -ArgumentList (,$footer)
write-output "Write footer of empty disk to OSDisk"
$osDisk.ICloudBlob.WritePages($footerStream, $emptyDiskblob.Length - 512)

Write-Output -InputObject "Removing empty disk blobs"
$emptyDiskblob | Remove-AzStorageBlob -Force

#Create the new disk with the same SKU as the current one
$accountType = $Disk.Sku.Name

# Get the new disk URI
$vhdUri = $osdisk.ICloudBlob.Uri.AbsoluteUri

# Specify the disk options
$diskConfig = New-AzDiskConfig -AccountType $accountType -Location $VM.location -Zone $VM.Zones -DiskSizeGB $DiskSizeGB -SourceUri $vhdUri -CreateOption Import -StorageAccountId $StorageAccount.Id -HyperVGeneration $HyperVGen

# Handle Trusted Launch VMs/Disks
If($Disk.SecurityProfile.SecurityType -eq "TrustedLaunch"){
    $diskconfig = Set-AzDiskSecurityProfile -Disk $diskconfig -SecurityType "TrustedLaunch"
}

#Create Managed disk
$NewManagedDisk = New-AzDisk -DiskName $NewDiskName -Disk $diskConfig -ResourceGroupName $resourceGroupName

if ($PSCmdlet.ShouldProcess($VMName, 'Stop VM and replace its OS disk')) {
	$VM | Stop-AzVM -Force

	# Set the VM configuration to point to the new disk  
	Set-AzVMOSDisk -VM $VM -ManagedDiskId $NewManagedDisk.Id -Name $NewManagedDisk.Name

	# Update the VM with the new OS disk
	Update-AzVM -ResourceGroupName $resourceGroupName -VM $VM
}

$VM | Start-AzVM

Write-Host 'Starting VM...'
Start-Sleep 180
Read-Host -Prompt 'Please check the VM is running before proceeding with the tidy-up steps...'

# Delete old Managed Disk
if ($PSCmdlet.ShouldProcess($DiskName, 'Delete the old OS disk')) {
	Remove-AzDisk -ResourceGroupName $resourceGroupName -DiskName $DiskName -Force;
}

# Delete old blob storage
$osdisk | Remove-AzStorageBlob -Force

# Delete temp storage account
if ($PSCmdlet.ShouldProcess($storageAccountName, 'Delete temporary storage account')) {
	$StorageAccount | Remove-AzStorageAccount -Force
}
