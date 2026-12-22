[CmdletBinding(SupportsShouldProcess = $true)]
# TODO: Add an explicit backup/recovery checkpoint before replacing or deleting any disk.
# TODO: Add post-copy integrity checks, current Az prerequisites, and a disposable test scenario.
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

# Warn before creating billable resources: the whole OS VHD is copied to a temporary storage account.
Write-Warning "This script copies the entire OS VHD into a temporary storage account. Storage, copy and egress costs accrue for the full VHD size until the temporary resources are deleted. Review the disk size before proceeding."

# Get SAS URI for the Managed disk
$SAS = Grant-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $DiskName -Access 'Read' -DurationInSecond 600000;

# The grant is revoked in a finally block so a mid-script failure cannot leave a ~7-day read SAS open on the disk.
try {
	#Provide storage account name where you want to copy the snapshot - the script will create a new one temporarily
	$storageAccountName = "shrink" + [system.guid]::NewGuid().tostring().replace('-','').substring(1,18)

	#Name of the storage container where the downloaded snapshot will be stored
	$storageContainerName = $storageAccountName

	#Provide the name of the VHD file to which snapshot will be copied.
	$destinationVHDFileName = "$($VM.StorageProfile.OsDisk.Name).vhd"

	#Create the context for the storage account which will be used to copy snapshot to the storage account 
	$StorageAccount = New-AzStorageAccount -ResourceGroupName $resourceGroupName -Name $storageAccountName -SkuName Standard_LRS -Location $VM.Location
	$destinationContext = $StorageAccount.Context
	$container = New-AzStorageContainer -Name $storageContainerName -Permission Off -Context $destinationContext

	#Copy the snapshot to the storage account and wait for it to complete
	Start-AzStorageBlobCopy -AbsoluteUri $SAS.AccessSAS -DestContainer $storageContainerName -DestBlob $destinationVHDFileName -DestContext $destinationContext
	while(($state = Get-AzStorageBlobCopyState -Context $destinationContext -Blob $destinationVHDFileName -Container $storageContainerName).Status -ne "Success") { $state; Start-Sleep -Seconds 20 }
	$state
}
finally {
	# Revoke SAS token (runs on success and on failure)
	Revoke-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $DiskName -ErrorAction SilentlyContinue
}

# Emtpy disk to get footer from
$emptydiskforfootername = "$($VM.StorageProfile.OsDisk.Name)-empty.vhd"

# Only pass -Zone for zonal VMs; $VM.Zones is $null for non-zoned VMs and should not be forwarded.
$diskConfigArgs = @{
    Location         = $VM.Location
    CreateOption     = 'Empty'
    DiskSizeGB       = $DiskSizeGB
    HyperVGeneration = $HyperVGen
}
if ($VM.Zones) { $diskConfigArgs['Zone'] = $VM.Zones }
$diskConfig = New-AzDiskConfig @diskConfigArgs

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

if ($PSCmdlet.ShouldProcess("VM '$($VM.Name)'", 'Stop')) {
	$VM | Stop-AzVM -Force
}

# Get SAS token for the empty disk
$SAS = Grant-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $emptydiskforfootername -Access 'Read' -DurationInSecond 600000;

# The grant is revoked in a finally block so a mid-script failure cannot leave a ~7-day read SAS open on the disk.
try {
	# Copy the empty disk to blob storage
	Start-AzStorageBlobCopy -AbsoluteUri $SAS.AccessSAS -DestContainer $storageContainerName -DestBlob $emptydiskforfootername -DestContext $destinationContext
	while(($state = Get-AzStorageBlobCopyState -Context $destinationContext -Blob $emptydiskforfootername -Container $storageContainerName).Status -ne "Success") { $state; Start-Sleep -Seconds 20 }
	$state
}
finally {
	# Revoke SAS token (runs on success and on failure)
	Revoke-AzDiskAccess -ResourceGroupName $resourceGroupName -DiskName $emptydiskforfootername -ErrorAction SilentlyContinue
}

if ($PSCmdlet.ShouldProcess("data disk '$emptydiskforfootername'", 'Remove')) {
	# Remove temp empty disk
	Remove-AzVMDataDisk -VM $VM -DataDiskNames $emptydiskforfootername
	Update-AzVM -ResourceGroupName $resourceGroupName -VM $VM

	# Delete temp disk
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

# Specify the disk options; only pass -Zone for zonal VMs ($VM.Zones is $null for non-zoned VMs).
$diskConfigArgs = @{
    AccountType      = $accountType
    Location         = $VM.location
    DiskSizeGB       = $DiskSizeGB
    SourceUri        = $vhdUri
    CreateOption     = 'Import'
    StorageAccountId = $StorageAccount.Id
    HyperVGeneration = $HyperVGen
}
if ($VM.Zones) { $diskConfigArgs['Zone'] = $VM.Zones }
$diskConfig = New-AzDiskConfig @diskConfigArgs

# Handle Trusted Launch VMs/Disks
If($Disk.SecurityProfile.SecurityType -eq "TrustedLaunch"){
    $diskconfig = Set-AzDiskSecurityProfile -Disk $diskconfig -SecurityType "TrustedLaunch"
}

#Create Managed disk
$NewManagedDisk = New-AzDisk -DiskName $NewDiskName -Disk $diskConfig -ResourceGroupName $resourceGroupName

if ($PSCmdlet.ShouldProcess("VM '$($VM.Name)'", 'Stop and replace OS disk')) {
	$VM | Stop-AzVM -Force

	# Set the VM configuration to point to the new disk  
	Set-AzVMOSDisk -VM $VM -ManagedDiskId $NewManagedDisk.Id -Name $NewManagedDisk.Name

	# Update the VM with the new OS disk
	Update-AzVM -ResourceGroupName $resourceGroupName -VM $VM

	$VM | Start-AzVM
}

Write-Host 'Starting VM...'
Start-Sleep 180
Read-Host -Prompt 'Please check the VM is running before proceeding with the tidy-up steps...'

if ($PSCmdlet.ShouldProcess("old disk '$DiskName'", 'Remove')) {
	# Delete old Managed Disk
	Remove-AzDisk -ResourceGroupName $resourceGroupName -DiskName $DiskName -Force;
}

if ($PSCmdlet.ShouldProcess("temporary storage account '$storageAccountName'", 'Remove')) {
	# Delete old blob storage
	$osdisk | Remove-AzStorageBlob -Force

	# Delete temp storage account
	$StorageAccount | Remove-AzStorageAccount -Force
}
