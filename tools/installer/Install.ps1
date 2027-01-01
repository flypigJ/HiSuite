[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HiSuiteLocal'),
    [switch]$SkipShortcuts
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'InstallCommon.ps1')

function Get-PackageVersion {
    foreach ($entry in $Files.Values) {
        $source = Join-Path $PSScriptRoot $entry
        Assert-PlainPath $source
        if (![IO.File]::Exists($source)) { throw "安装包缺少 $entry" }
    }
    $version = (Get-Item -LiteralPath (Join-Path $PSScriptRoot 'Setup.exe')).VersionInfo.ProductVersion
    if ($version -notmatch '^\d+\.\d+(\.\d+)?$') { throw '安装程序版本无效。' }
    foreach ($app in 'Setup.exe','apps\CommShare-Local.exe','apps\HuaweiShare.exe') {
        $info = (Get-Item -LiteralPath (Join-Path $PSScriptRoot $app)).VersionInfo
        if ($info.ProductVersion -ne $version) { throw "组件版本不一致：$app" }
    }
    return $version
}

function Install-SuiteFiles($Record) {
    [void][IO.Directory]::CreateDirectory($ProductDir)
    $stage = Join-Path $ProductDir ([Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($stage)
    $changed = @()
    $names = @($Files.Keys) + 'install-info.json'
    $committed = $false
    try {
        foreach ($name in $Files.Keys) {
            [IO.File]::Copy((Join-Path $PSScriptRoot $Files[$name]), (Join-Path $stage $name))
        }
        $Record | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $stage 'install-info.json') -Encoding UTF8
        Write-Host '@@step 70 正在更新应用文件'
        # Replace each file on the same volume. Publish the record last and
        # restore all previous versions if a locked file interrupts an update.
        foreach ($name in $names) {
            $new = Join-Path $stage $name
            $dest = Join-Path $ProductDir $name
            if ([IO.File]::Exists($dest)) { [IO.File]::Replace($new, $dest, "$new.old") }
            else { [IO.File]::Move($new, $dest) }
            $changed += $name
        }
        $committed = $true
    }
    catch {
        foreach ($name in $changed) {
            $dest = Join-Path $ProductDir $name
            $backup = Join-Path $stage "$name.old"
            if ([IO.File]::Exists($backup)) { [IO.File]::Replace($backup, $dest, (Join-Path $stage $name)) }
            else { [IO.File]::Delete($dest) }
        }
        throw
    }
    finally {
        foreach ($name in $names) {
            [IO.File]::Delete((Join-Path $stage $name))
            # Never discard a backup if restoring it failed.
            if ($committed) { [IO.File]::Delete((Join-Path $stage "$name.old")) }
        }
        if (!(Get-ChildItem -LiteralPath $stage -Force | Select-Object -First 1)) { [IO.Directory]::Delete($stage) }
    }
}

$gate = [Threading.Mutex]::new($false, 'Global\HiSuite.Local.Install')
try {
    try { $held = $gate.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw '另一个安装或卸载任务正在运行。' }
    Write-Host '@@step 40 正在检查安装文件'
    Assert-InstallContext $InstallDir
    $version = Get-PackageVersion
    $prior = Read-InstallRecord
    if ($prior -and [version]$prior.version -gt [version]$version) { throw '已安装更新版本，请使用新版安装程序。' }
    Assert-AppsClosed

    Write-Host '@@step 50 正在安装通信共享和华为分享'
    Install-SuiteFiles ([ordered]@{
        product = $ProductId
        version = $version
        installDir = $ProductDir
        shortcuts = !$SkipShortcuts -or $prior.shortcuts -eq $true
    })
    Write-Host '@@step 80 正在注册卸载程序'
    $launcher = Join-Path $ProductDir 'Uninstall.exe'
    $properties = @{
        DisplayName = 'HiSuite'
        DisplayVersion = $version
        DisplayIcon = ('"' + $launcher + '",0')
        InstallLocation = $ProductDir
        UninstallString = ('"' + $launcher + '" --uninstall')
    }
    if (!(Test-Path -LiteralPath $UninstallKey)) { New-Item -Path $UninstallKey | Out-Null }
    foreach ($name in $properties.Keys) {
        Set-ItemProperty -LiteralPath $UninstallKey -Name $name -Value $properties[$name]
    }
    foreach ($name in 'NoModify','NoRepair') {
        Set-ItemProperty -LiteralPath $UninstallKey -Name $name -Value 1 -Type DWord
    }
    if (!$SkipShortcuts) {
        Write-Host '@@step 95 正在创建开始菜单快捷方式'
        Set-MenuLinks
    }
    Write-Host "HiSuite $version 已安装至 $ProductDir"
}
catch { Write-Host ("ERROR: " + $_.Exception.Message); exit 1 }
finally {
    if ($held) { $gate.ReleaseMutex() }
    $gate.Dispose()
}
