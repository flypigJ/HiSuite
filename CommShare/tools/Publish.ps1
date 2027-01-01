param(
    [Parameter(Mandatory)][string]$WintunDll,
    [string]$Dotnet = 'dotnet',
    [string]$QuickSettingsDirectory,
    [switch]$NoSymbols,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '../out/CommShare-win-x64')
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$wintun = Get-Item -LiteralPath $WintunDll
$expected = 'E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE'
if ((Get-FileHash -LiteralPath $wintun.FullName -Algorithm SHA256).Hash -ne $expected) {
    throw 'Use the unmodified AMD64 wintun.dll from the official Wintun 0.14.1 ZIP.'
}
if (Test-Path -LiteralPath $OutputDirectory) {
    throw 'Choose a new output directory for the release build.'
}
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
$symbolOptions = @()
if ($NoSymbols) { $symbolOptions = @('-p:DebugType=none','-p:DebugSymbols=false') }

# Unified single-pass ILLink partial trim across all 4 entrypoints so shared BCL/WinRT
# assemblies are consistent across CommShare, WindowsSharingRuntime, HwCommShare.Independent, and HmsDiscovery.
& $Dotnet publish (Join-Path $repoRoot 'src/PublishBundle/PublishBundle.csproj') -c Release -r win-x64 --self-contained true -m:1 -o $OutputDirectory --nologo @symbolOptions
if ($LASTEXITCODE -ne 0) { throw 'Publish failed for PublishBundle.' }

$bundleRuntimeConfigPath = Join-Path $OutputDirectory 'PublishBundle.runtimeconfig.json'
$bundleDepsPath = Join-Path $OutputDirectory 'PublishBundle.deps.json'
if (!(Test-Path -LiteralPath $bundleRuntimeConfigPath) -or !(Test-Path -LiteralPath $bundleDepsPath)) {
    throw 'PublishBundle metadata files were not produced.'
}
$bundleRuntimeConfig = Get-Content -LiteralPath $bundleRuntimeConfigPath -Raw | ConvertFrom-Json
$bundleDepsRaw = Get-Content -LiteralPath $bundleDepsPath -Raw

# Remove synthetic PublishBundle artifacts and unsigned HmsDiscovery.exe (HmsDiscovery.dll is hosted by Microsoft-signed dotnet.exe).
foreach ($obsolete in 'PublishBundle.exe','PublishBundle.dll','PublishBundle.pdb','PublishBundle.deps.json','PublishBundle.runtimeconfig.json','HmsDiscovery.exe') {
    $path = Join-Path $OutputDirectory $obsolete
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
}

Copy-Item -LiteralPath $wintun.FullName -Destination (Join-Path $OutputDirectory 'wintun.dll')
$dotnetExe = (Get-Command $Dotnet -ErrorAction Stop).Source
Copy-Item -LiteralPath $dotnetExe -Destination (Join-Path $OutputDirectory 'dotnet.exe') -Force
$fxrPath = Join-Path $OutputDirectory 'hostfxr.dll'
if (Test-Path -LiteralPath $fxrPath) {
    $fxrVer = ((Get-Item -LiteralPath $fxrPath).VersionInfo.ProductVersion -split '\s+')[0]
    if ($fxrVer -match '^\d+\.\d+\.\d+') {
        $fxrDir = New-Item -ItemType Directory -Path (Join-Path $OutputDirectory "host/fxr/$fxrVer") -Force
        Copy-Item -LiteralPath $fxrPath -Destination (Join-Path $fxrDir.FullName 'hostfxr.dll') -Force
    }
}

$utf8NoBom = New-Object Text.UTF8Encoding $false
function Write-FilteredDeps([string]$TemplateJson, [string]$DestinationPath, [Collections.Generic.HashSet[string]]$AllowedFiles, [bool]$IncludeResources) {
    $deps = $TemplateJson | ConvertFrom-Json
    foreach ($targetProp in $deps.targets.PSObject.Properties) {
        $target = $targetProp.Value
        $target.PSObject.Properties.Remove('PublishBundle/1.0.0') | Out-Null
        foreach ($pkgProp in @($target.PSObject.Properties)) {
            $pkg = $pkgProp.Value
            foreach ($sectionName in 'runtime','native') {
                if ($pkg.PSObject.Properties[$sectionName]) {
                    $section = $pkg.$sectionName
                    foreach ($assetProp in @($section.PSObject.Properties)) {
                        $leaf = [IO.Path]::GetFileName($assetProp.Name)
                        if (!$AllowedFiles.Contains($leaf)) {
                            $section.PSObject.Properties.Remove($assetProp.Name) | Out-Null
                        }
                    }
                    if (@($section.PSObject.Properties).Count -eq 0) {
                        $pkg.PSObject.Properties.Remove($sectionName) | Out-Null
                    }
                }
            }
            if ($pkg.PSObject.Properties['resources']) {
                if (!$IncludeResources) {
                    $pkg.PSObject.Properties.Remove('resources') | Out-Null
                }
                else {
                    $resources = $pkg.resources
                    foreach ($resProp in @($resources.PSObject.Properties)) {
                        $relPath = $resProp.Name.Replace('/', '\')
                        if (!(Test-Path -LiteralPath (Join-Path $OutputDirectory $relPath))) {
                            $resources.PSObject.Properties.Remove($resProp.Name) | Out-Null
                        }
                    }
                    if (@($resources.PSObject.Properties).Count -eq 0) {
                        $pkg.PSObject.Properties.Remove('resources') | Out-Null
                    }
                }
            }
        }
    }
    if ($deps.libraries.PSObject.Properties['PublishBundle/1.0.0']) {
        $deps.libraries.PSObject.Properties.Remove('PublishBundle/1.0.0') | Out-Null
    }
    [IO.File]::WriteAllText($DestinationPath, ($deps | ConvertTo-Json -Depth 12 -Compress), $utf8NoBom)
}

# Write self-contained runtimeconfig.json for every entrypoint.
$runtimeConfigJson = $bundleRuntimeConfig | ConvertTo-Json -Depth 10 -Compress
foreach ($app in 'CommShare','WindowsSharingRuntime','HwCommShare.Independent','HmsDiscovery') {
    [IO.File]::WriteAllText((Join-Path $OutputDirectory "$app.runtimeconfig.json"), $runtimeConfigJson, $utf8NoBom)
}

# Build full file set for Desktop/Pairing/HMS and lean engine-only file set for Program Files\CommShareLocal\engine-<ID>.
$allRootFiles = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($file in (Get-ChildItem -LiteralPath $OutputDirectory -File)) {
    [void]$allRootFiles.Add($file.Name)
}
$engineExcluded = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($name in @(
    'CommShare.exe','CommShare.dll','CommShare.deps.json','CommShare.runtimeconfig.json',
    'HmsDiscovery.dll','HmsDiscovery.deps.json','HmsDiscovery.runtimeconfig.json',
    'HwCommShare.Independent.exe','HwCommShare.Independent.deps.json','HwCommShare.Independent.runtimeconfig.json',
    'dotnet.exe',
    'System.Windows.Forms.dll','System.Windows.Forms.Primitives.dll',
    'System.Private.Windows.Core.dll','System.Private.Windows.GdiPlus.dll',
    'System.Drawing.Common.dll','Accessibility.dll',
    'Microsoft.VisualBasic.dll','Microsoft.VisualBasic.Forms.dll','Microsoft.VisualBasic.Core.dll'
)) { [void]$engineExcluded.Add($name) }

$engineFiles = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($name in $allRootFiles) {
    if (!$engineExcluded.Contains($name)) { [void]$engineFiles.Add($name) }
}

foreach ($app in 'CommShare','HwCommShare.Independent','HmsDiscovery') {
    Write-FilteredDeps $bundleDepsRaw (Join-Path $OutputDirectory "$app.deps.json") $allRootFiles $true
}
Write-FilteredDeps $bundleDepsRaw (Join-Path $OutputDirectory 'WindowsSharingRuntime.deps.json') $engineFiles $false

$rows = foreach ($file in (Get-ChildItem -LiteralPath $OutputDirectory -File | Where-Object { $_.Extension -in '.dll','.exe','.json' -and $engineFiles.Contains($_.Name) } | Sort-Object Name)) {
    if ($file.Name -notmatch '\A[\w.\-]+\z') { throw 'Unexpected package file name.' }
    "    ,@('$($file.Name)','$((Get-FileHash -LiteralPath $file.FullName).Hash)')"
}
$manifest = $rows -join [Environment]::NewLine
$tileManifest = ''
if ($QuickSettingsDirectory) {
    $package = (Resolve-Path -LiteralPath $QuickSettingsDirectory).Path
    $metadata = Get-Content -LiteralPath (Join-Path $package 'runtime-manifest.json') -Raw | ConvertFrom-Json
    if ($metadata.commShareTileOnly -ne $true -or $metadata.runtimeVersion -ne '1.7.3' -or
        $metadata.surface -ne 'PaginatedGridView' -or $metadata.protocol -ne 2 -or
        !$metadata.initialModDisabled -or !$metadata.supportedShellFingerprints.Count) {
        throw 'Only a dedicated mobile data tile package can accompany CommShare.'
    }
    $tile = Join-Path $OutputDirectory 'QuickSettings'
    $paths = @('Manage-Shell.ps1','runtime-manifest.json')
    foreach ($item in $metadata.files) {
        if ($item.path -notmatch '\A[\w.+-]+(?:/[\w.+-]+)*\z' -or $item.path -match '(^|/)\.{1,2}(/|$)') {
            throw 'Invalid file path in quick settings package.'
        }
        $relative = 'runtime/' + $item.path
        if ($relative -match '/(?:hmscore|hwaccount|hwdistributed|(?:lib)?(?:huks|softbus)|huawei)[^/]*\.(?:dll|exe|msi|msix|appx|hap|zip)$') {
            throw "Huawei runtime components must not be included in Quick Settings: $relative"
        }
        if ((Get-FileHash -LiteralPath (Join-Path $package $relative)).Hash -ne $item.sha256) {
            throw "Quick settings file did not match the build manifest: $relative"
        }
        $paths += $relative
    }
    foreach ($required in @('runtime/Data/Engine/settings.ini','runtime/HardwareSuite.ShellEngine.exe',
            ('runtime/Data/Engine/Mods/64/'+$metadata.moduleFileName),'runtime/Source/CommShare/CommShare.wh.cpp')) {
        if ($required -notin $paths) { throw "Missing tile component: $required" }
    }
    $scope = Get-Content -LiteralPath (Join-Path $package 'runtime/Data/Engine/settings.ini')
    $expectedScope = @('[Settings]','Exclude=*','Include=ShellHost.exe','InjectIntoCriticalProcesses=0',
        'InjectIntoIncompatiblePrograms=0','InjectIntoGames=0')
    if (($scope -join "`n") -cne ($expectedScope -join "`n")) {
        throw 'The tile runtime must be restricted to ShellHost.exe.'
    }
    $tileRows = foreach ($relative in $paths | Sort-Object -Unique) {
        $target = Join-Path $tile $relative
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
        [IO.File]::Copy((Join-Path $package $relative), $target)
        "    ,@('$relative','$((Get-FileHash -LiteralPath $target).Hash)')"
    }
    $tileManifest = $tileRows -join [Environment]::NewLine
}
function Get-ShortSha256([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))
        return ([BitConverter]::ToString($bytes).Replace('-', '')).Substring(0, 20)
    }
    finally { $sha.Dispose() }
}
$tileId = Get-ShortSha256 $tileManifest
$buildId = Get-ShortSha256 $manifest
$template = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'Prepare.ps1') -Raw
$rendered = $template.Replace('# PUBLISH_FILE_HASHES',$manifest).Replace('PUBLISH_BUILD_ID',$buildId).Replace('# PUBLISH_TILE_HASHES',$tileManifest).Replace('PUBLISH_TILE_ID',$tileId)
[IO.File]::WriteAllText((Join-Path $OutputDirectory 'Prepare.ps1'), $rendered, (New-Object Text.UTF8Encoding $true))
foreach ($doc in 'README.md', 'README.en.md') {
    Copy-Item -LiteralPath (Join-Path $repoRoot $doc) -Destination $OutputDirectory
}
Copy-Item -LiteralPath (Join-Path $repoRoot 'notices') -Destination $OutputDirectory -Recurse
Copy-Item -LiteralPath (Join-Path $repoRoot '../LICENSE') -Destination $OutputDirectory
Write-Output (Join-Path $OutputDirectory 'CommShare.exe')
