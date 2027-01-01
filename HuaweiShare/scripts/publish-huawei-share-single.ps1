[CmdletBinding()]
param(
    [ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$Name = 'HuaweiShare-Local',
    [string]$PayloadDirectory,
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CertificateThumbprint,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($CertificateThumbprint -and $PayloadDirectory) { throw 'Signed builds must build their payload from source.' }
$publisher = $null
if ($CertificateThumbprint) {
    . (Join-Path $PSScriptRoot 'huawei-share-signing.ps1')
    $publisher = Get-HuaweiSharePublisher -Thumbprint $CertificateThumbprint
}
if (!$PayloadDirectory) {
    $PayloadDirectory = Join-Path $root "dist\$Name-win-x64"
    $publishOptions = @{ Name = "$Name-win-x64"; Force = $Force }
    if ($publisher) { $publishOptions.CertificateThumbprint = $CertificateThumbprint }
    & (Join-Path $PSScriptRoot 'publish-huawei-share-portable.ps1') @publishOptions
}
$payload = (Get-Item -LiteralPath $PayloadDirectory).FullName
& (Join-Path $PSScriptRoot 'check-huawei-share-payload.ps1') -Directory $payload
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$launcher = Join-Path $root 'src\share\CleanShare.Launcher'
$icon = Join-Path $root 'src\share\CleanShare.ShareMenu\assets\Share.ico'
$manifest = Join-Path $root 'src\share\CleanShare.Desktop\app.manifest'
$dest = Join-Path $root "dist\$Name"
$target = Join-Path $dest 'HuaweiShare.exe'
if ((Test-Path -LiteralPath $target) -and !$Force) { throw 'Choose a fresh -Name or pass -Force to replace the executable.' }
if ($payload -eq $dest) { throw 'The bootstrapper cannot replace the inner app.' }
$stage = Join-Path $root ('build\share-next\compressed\' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($stage)
Add-Type -Path (Join-Path $launcher 'HuaweiSharePacker.cs')
$resources = [Collections.Generic.List[string]]::new()
$prefix = $payload.TrimEnd('\') + '\'
$rows = foreach ($file in (Get-ChildItem -LiteralPath $payload -Recurse -File -Force | Sort-Object FullName)) {
    if (!$file.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Not under payload: $($file.FullName)" }
    $path = $file.FullName.Substring($prefix.Length).Replace('\','/')
    $hash = (Get-FileHash -LiteralPath $file.FullName).Hash
    $part = Join-Path $stage $hash
    if (![IO.File]::Exists($part)) {
        [HuaweiSharePacker]::Pack($file.FullName, $part)
        $resources.Add('/resource:"' + $part + '",part.' + $hash)
    }
    "$hash $($file.Length) $path"
}
$hashes = Join-Path $stage 'files.sha256'
[IO.File]::WriteAllLines($hashes, [string[]]$rows)
$response = Join-Path $stage 'resources.rsp'
[IO.File]::WriteAllLines($response, $resources, [Text.Encoding]::UTF8)
$exe = Join-Path $stage 'HuaweiShare.exe'
$options = @('/nologo','/target:winexe','/platform:x64','/optimize+','/debug-','/warnaserror+','/codepage:65001',
    '/reference:System.Windows.Forms.dll',"/win32icon:$icon","/win32manifest:$manifest","/out:$exe",
    "@$response","/resource:$hashes,files.sha256",(Join-Path $launcher 'Program.cs'))
& $compiler @options
if ($LASTEXITCODE -ne 0) { throw 'Compiling the Windows launcher failed.' }
if ($publisher) { Set-HuaweiShareSignature -Publisher $publisher -Stage $stage -Launcher }
[void][IO.Directory]::CreateDirectory($dest)
if ((Get-Item -LiteralPath $dest).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid output directory.' }
if ((Test-Path -LiteralPath $target) -and ((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid output path.' }
[IO.File]::Copy($exe, $target, [bool]$Force)
Write-Output "SINGLE_EXE=$target"
Write-Output "SINGLE_BYTES=$((Get-Item -LiteralPath $target).Length)"
Write-Output "SINGLE_SHA256=$((Get-FileHash -LiteralPath $target).Hash)"
