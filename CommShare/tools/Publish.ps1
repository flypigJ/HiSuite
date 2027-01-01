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

# Publish the engine first so its manifest only covers its own dependencies.
# Leave each app's framework references and dependency graph to the SDK.
function Publish-CommShareProject([string]$Project) {
    & $Dotnet publish (Join-Path $repoRoot $Project) -c Release -r win-x64 --self-contained false `
        -p:AppHostDotNetSearch=Global -m:1 -o $OutputDirectory --nologo @symbolOptions
    if ($LASTEXITCODE -ne 0) { throw "Publish failed for $Project." }
}
Publish-CommShareProject 'src/Engine/WindowsSharingRuntime.csproj'
Copy-Item -LiteralPath $wintun.FullName -Destination (Join-Path $OutputDirectory 'wintun.dll')
$engineFiles = @(Get-ChildItem -LiteralPath $OutputDirectory -File | Where-Object {
    $_.Extension -in '.dll','.exe','.json' -and $_.Name -notin
        'HwCommShare.Independent.exe','HwCommShare.Independent.deps.json','HwCommShare.Independent.runtimeconfig.json'
} | Select-Object -ExpandProperty Name)
Publish-CommShareProject 'src/Desktop/CommShare.csproj'
# AppHostDotNetSearch is applied at publish time, including for the pairing apphost.
Publish-CommShareProject 'src/Pairing/HwCommShare.Independent.csproj'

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
