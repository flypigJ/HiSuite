[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '..\build\cleanshare-menu')
)
$ErrorActionPreference = 'Stop'
$project = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$out = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $out -Force | Out-Null
$source = Join-Path $project 'src\share\CleanShare.ShareMenu'
Copy-Item -LiteralPath (Join-Path $source 'AppxManifest.xml') -Destination $out -Force

$assetSource = Join-Path $source 'assets'
foreach ($iconFile in @('Share.ico', 'ShareDark.ico', 'ShareLogo.png')) {
    Copy-Item -LiteralPath (Join-Path $assetSource $iconFile) -Destination (Join-Path $out $iconFile) -Force
}

$rc = Join-Path $out 'CleanShareMenu.rc'
$resource = '#pragma code_page(65001)' + "`r`n" +
    '101 ICON "' + (Join-Path $out 'Share.ico').Replace('\', '/') + '"' + "`r`n" +
    '102 ICON "' + (Join-Path $out 'ShareDark.ico').Replace('\', '/') + '"' + "`r`n" + @'
LANGUAGE 9, 1
STRINGTABLE
BEGIN
201 "Send with Huawei Share"
END
LANGUAGE 4, 2
STRINGTABLE
BEGIN
201 "通过华为分享发送"
END
'@
[IO.File]::WriteAllText($rc, $resource, (New-Object Text.UTF8Encoding($false)))

$bin = Split-Path -Parent (Get-Command g++.exe -ErrorAction Stop).Source
& (Join-Path $bin 'windres.exe') $rc (Join-Path $out 'CleanShareMenu.res.o')
if ($LASTEXITCODE -ne 0) { throw 'CleanShareMenu resource compilation failed.' }

& (Join-Path $bin 'g++.exe') -std=c++17 -O2 -shared -static-libgcc -static-libstdc++ `
    -o (Join-Path $out 'CleanShareMenu.dll') (Join-Path $source 'CleanShareMenu.cpp') (Join-Path $out 'CleanShareMenu.res.o') `
    -lole32 -lshell32 -lshlwapi -luuid -ladvapi32
if ($LASTEXITCODE -ne 0) { throw 'CleanShareMenu.dll compilation failed.' }

& (Join-Path $bin 'g++.exe') -std=c++17 -O2 -municode -mwindows -DCLEANSHARE_MENU_HOST -static-libgcc -static-libstdc++ `
    -o (Join-Path $out 'CleanShareMenuHost.exe') (Join-Path $source 'CleanShareMenu.cpp') (Join-Path $out 'CleanShareMenu.res.o') `
    -lole32 -lshell32 -lshlwapi -luuid -ladvapi32
if ($LASTEXITCODE -ne 0) { throw 'CleanShareMenuHost.exe compilation failed.' }

& (Join-Path $bin 'g++.exe') -std=c++17 -O2 -municode -static-libgcc -static-libstdc++ `
    -o (Join-Path $out 'VerifyCleanShareMenu.exe') (Join-Path $source 'VerifyCleanShareMenu.cpp') `
    -lole32 -lshell32 -lshlwapi -luuid -ladvapi32
if ($LASTEXITCODE -ne 0) { throw 'VerifyCleanShareMenu.exe compilation failed.' }

Write-Output $out
