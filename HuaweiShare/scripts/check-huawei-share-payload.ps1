[CmdletBinding()]
param([Parameter(Mandatory)][string]$Directory)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$payload = (Get-Item -LiteralPath $Directory).FullName
foreach ($req in 'HuaweiShare.exe', 'CleanShare.LiveProbe.exe', 'HmsDiscovery.exe', 'HmsDiscovery.dll', 'CleanShare.dll',
        'coreclr.dll', 'shell-menu/CleanShareMenu.dll',
        'shell-menu/CleanShareMenuHost.exe', 'shell-menu/AppxManifest.xml', 'shell-menu/Share.ico',
        'shell-menu/ShareDark.ico', 'shell-menu/ShareLogo.png', 'register-cleanshare-menu.ps1',
        'LICENSE', 'README.md', 'THIRD-PARTY-NOTICES.md', 'dotnet-LICENSE.txt','dotnet-ThirdPartyNotices.txt') {
    if (!(Test-Path -LiteralPath (Join-Path $payload $req) -PathType Leaf)) { throw "Missing $req" }
}

$prefix = $payload.TrimEnd('\') + '\'
foreach ($file in Get-ChildItem -LiteralPath $payload -Recurse -Force) {
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'No links in package.' }
    if ($file.PSIsContainer) { continue }
    if (!$file.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw "Not under package: $($file.FullName)" }
    $path = $file.FullName.Substring($prefix.Length).Replace('\', '/')
    $allowed = $path -match '^(?:CleanShare\.LiveProbe|HuaweiShare|HmsDiscovery)\.(?:dll|exe|(?:deps|runtimeconfig)\.json)$' -or
        $path -match '^(?:Microsoft|System)(?:\.[\w.-]+)?\.dll$' -or
        $path -match '^(?:Accessibility|CleanShare|clretwrc|clrgc|clrgcexp|clrjit|coreclr|hostfxr|hostpolicy|mscordaccore(?:_amd64_amd64_[\d.]+)?|mscordbi|mscorlib|mscorrc|msquic|netstandard|WindowsBase|WinRT\.Runtime)\.dll$' -or
        $path -match '^zh-Hans/[\w.-]+\.resources\.dll$' -or
        $path -match '^shell-menu/(?:AppxManifest\.xml|CleanShareMenu\.dll|CleanShareMenuHost\.exe|Share(?:Dark)?\.ico|ShareLogo\.png)$' -or
        $path -in 'createdump.exe','register-cleanshare-menu.ps1','Receive.cmd','LICENSE','README.md','THIRD-PARTY-NOTICES.md',
            'dotnet-LICENSE.txt','dotnet-ThirdPartyNotices.txt'
    if (!$allowed) { throw "Unexpected file in package $path" }
    if ($file.Extension -in '.json','.xml','.ps1','.cmd','.md','.txt') {
        $content = [IO.File]::ReadAllText($file.FullName)
        if ($content.IndexOf($root, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw "Workspace path in $path" }
    }
}
