#Requires -Version 5.1

<#
.SYNOPSIS
Resizes an image using the Windows Image Acquisition (WIA) Scale filter.

.EXAMPLE
.\Image Resize.ps1 -InputPath .\photo.jpg -OutputPath .\photo-small.jpg

.EXAMPLE
.\Image Resize.ps1 -InputPath .\photo.jpg -OutputPath .\photo-small.jpg -MaximumWidth 800 -MaximumHeight 600 -WhatIf

.EXAMPLE
.\Image Resize.ps1 -InputPath .\photo.jpg -OutputPath .\photo-small.jpg -Force -Confirm
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    # Source image to load; relative paths are resolved from the current location.
    [Parameter(Mandatory, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [string]$InputPath,

    # Destination image. Its extension tells WIA which format to write.
    [Parameter(Mandatory, Position = 1)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath,

    # WIA fits the image within these bounds while preserving its aspect ratio.
    [Parameter()]
    [ValidateRange(1, 32768)]
    [int]$MaximumWidth = 1280,

    [Parameter()]
    [ValidateRange(1, 32768)]
    [int]$MaximumHeight = 1024,

    # Required to replace an existing destination; combine with -Confirm to approve it interactively.
    [Parameter()]
    [switch]$Force
)

# WIA's COM automation API is available on Windows; it is not a cross-platform image library.
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw 'This demo requires Windows and the Windows Image Acquisition (WIA) COM components.'
}

if (-not (Test-Path -LiteralPath $InputPath -PathType Leaf)) {
    throw "Input image not found: $InputPath"
}

# Resolve the source and destination once so comparisons and later file operations use full paths.
try {
    $InputFullPath = (Resolve-Path -LiteralPath $InputPath -ErrorAction Stop).ProviderPath
    $OutputFullPath = [System.IO.Path]::GetFullPath($OutputPath)
} catch {
    throw "Could not resolve the input or output path. $($_.Exception.Message)"
}

if ($InputFullPath -eq $OutputFullPath) {
    # Never overwrite the source image, even when -Force is supplied.
    throw 'InputPath and OutputPath must refer to different files.'
}

$OutputDirectory = Split-Path -Path $OutputFullPath -Parent
if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
    throw "Output folder does not exist: $OutputDirectory"
}
if ([string]::IsNullOrEmpty([System.IO.Path]::GetExtension($OutputFullPath))) {
    # WIA selects the encoder from the output filename extension.
    throw 'OutputPath must include an image file extension so WIA can select the output format.'
}
if (Test-Path -LiteralPath $OutputFullPath -PathType Container) {
    throw "OutputPath names a folder, not a file: $OutputFullPath"
}

$OutputAlreadyExists = Test-Path -LiteralPath $OutputFullPath -PathType Leaf
# Require explicit -Force for a real overwrite. -WhatIf is allowed to preview the proposed action.
if ($OutputAlreadyExists -and -not $Force -and -not $WhatIfPreference) {
    throw "Output already exists. Use -Force to explicitly allow replacement: $OutputFullPath"
}

try {
    # Check registration before creating COM objects to give a useful setup error.
    $WiaImageFileType = [type]::GetTypeFromProgID('WIA.ImageFile')
} catch {
    throw "Could not find the WIA COM components. $($_.Exception.Message)"
}
if (-not $WiaImageFileType) {
    throw 'WIA.ImageFile is not registered. Install or enable Windows Image Acquisition before running this demo.'
}

$InputImage = $null
$Transform = $null
$OutputImage = $null
$TemporaryOutputPath = $null

try {
    # 1. Load the source image and read its dimensions before creating the transform.
    $InputImage = New-Object -ComObject WIA.ImageFile -ErrorAction Stop
    $InputImage.LoadFile($InputFullPath)
    $SourceWidth = [int]$InputImage.Width
    $SourceHeight = [int]$InputImage.Height

    # 2. Create the WIA image process and select its Scale filter.
    $Transform = New-Object -ComObject WIA.ImageProcess -ErrorAction Stop
    $ScaleFilterId = $Transform.FilterInfos('Scale').FilterID
    $null = $Transform.Filters.Add($ScaleFilterId)

    # 3. Set maximum bounds; WIA scales the image to fit while preserving its aspect ratio.
    $Transform.Filters[1].Properties('MaximumWidth') = $MaximumWidth
    $Transform.Filters[1].Properties('MaximumHeight') = $MaximumHeight

    # 4. Apply the filter before asking to save, so failures leave any existing output untouched.
    $OutputImage = $Transform.Apply($InputImage)
    $ResultWidth = [int]$OutputImage.Width
    $ResultHeight = [int]$OutputImage.Height

    Write-Host ("Source image: {0} x {1}" -f $SourceWidth, $SourceHeight)
    Write-Host ("Resized image: {0} x {1} (maximum {2} x {3})" -f $ResultWidth, $ResultHeight, $MaximumWidth, $MaximumHeight)

    # ShouldProcess supplies -WhatIf and -Confirm behavior for the final write/replace operation.
    $Action = if ($OutputAlreadyExists) { 'Replace existing resized image' } else { 'Save resized image' }
    if ($PSCmdlet.ShouldProcess($OutputFullPath, $Action)) {
        # Keep the temporary file in the same folder and retain the extension so WIA chooses the right format.
        $OutputName = [System.IO.Path]::GetFileNameWithoutExtension($OutputFullPath)
        $OutputExtension = [System.IO.Path]::GetExtension($OutputFullPath)
        $TemporaryOutputPath = Join-Path $OutputDirectory ("{0}.{1}{2}" -f $OutputName, [guid]::NewGuid().ToString('N'), $OutputExtension)
        $OutputImage.SaveFile($TemporaryOutputPath)

        # SaveFile must succeed before the old destination is replaced. Recheck for a file created meanwhile.
        if ((Test-Path -LiteralPath $OutputFullPath -PathType Leaf) -and -not $Force) {
            throw "Output appeared during processing. Rerun with -Force to replace it: $OutputFullPath"
        }

        if ($Force) {
            Move-Item -LiteralPath $TemporaryOutputPath -Destination $OutputFullPath -Force -ErrorAction Stop
        } else {
            Move-Item -LiteralPath $TemporaryOutputPath -Destination $OutputFullPath -ErrorAction Stop
        }
        $TemporaryOutputPath = $null

        [pscustomobject]@{
            InputPath    = $InputFullPath
            OutputPath   = $OutputFullPath
            SourceWidth  = $SourceWidth
            SourceHeight = $SourceHeight
            ResultWidth  = $ResultWidth
            ResultHeight = $ResultHeight
        }
    }
} catch {
    throw "Image resize failed: $($_.Exception.Message)"
} finally {
    # Remove an incomplete staging file after any failure or declined operation.
    if ($TemporaryOutputPath -and (Test-Path -LiteralPath $TemporaryOutputPath -PathType Leaf)) {
        Remove-Item -LiteralPath $TemporaryOutputPath -Force -ErrorAction SilentlyContinue
    }

    # COM objects do not follow normal .NET garbage-collection timing; release them explicitly.
    foreach ($ComObject in @($OutputImage, $Transform, $InputImage)) {
        if ($null -ne $ComObject -and [System.Runtime.InteropServices.Marshal]::IsComObject($ComObject)) {
            [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($ComObject)
        }
    }
}