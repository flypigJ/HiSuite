$ErrorActionPreference = 'Stop'
if ([Console]::IsOutputRedirected) { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) }

$ProductId = 'HiSuite.Local'
$ProductDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'HiSuiteLocal'
$RecordFile = Join-Path $ProductDir 'install-info.json'
$UninstallSubkey = "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$ProductId"
$UninstallKey = "HKLM:\$UninstallSubkey"
$MenuDir = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'HiSuite Local'
$Links = [ordered]@{ '通信共享.lnk' = 'CommShare-Local.exe'; '华为分享.lnk' = 'HuaweiShare.exe' }
$Files = [ordered]@{
    'CommShare-Local.exe' = 'apps\CommShare-Local.exe'
    'HuaweiShare.exe' = 'apps\HuaweiShare.exe'
    'LICENSE' = 'LICENSE'
    'Uninstall.exe' = 'Setup.exe'
    'Uninstall.ps1' = 'Uninstall.ps1'
    'InstallCommon.ps1' = 'InstallCommon.ps1'
}

function Assert-PlainPath([string]$Path) {
    for ($node = $Path; $node; $node = [IO.Path]::GetDirectoryName($node)) {
        if ((Test-Path -LiteralPath $node) -and
            ((Get-Item -LiteralPath $node -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "不能使用目录联接或符号链接：$node"
        }
    }
}

function Assert-InstallContext([string]$Path) {
    $user = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (![Environment]::Is64BitProcess -or !$user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '请使用 64 位管理员安装程序。'
    }
    if ($Path -ne $ProductDir) { throw '安装目录与此版本不匹配。' }
    Assert-PlainPath $ProductDir
    if (Test-Path -LiteralPath $UninstallKey) {
        $existing = Get-ItemProperty -LiteralPath $UninstallKey
        if ($existing.InstallLocation -ne $ProductDir) { throw '卸载记录属于其他安装位置。' }
    }
}

function Read-InstallRecord {
    if (!(Test-Path -LiteralPath $ProductDir)) { return }
    if (!(Test-Path -LiteralPath $RecordFile -PathType Leaf)) {
        if (Get-ChildItem -LiteralPath $ProductDir -Force | Select-Object -First 1) {
            throw '目标文件夹已有其他内容，未找到本版本的安装记录。'
        }
        return
    }
    Assert-PlainPath $RecordFile
    $record = Get-Content -LiteralPath $RecordFile -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($record.product -cne $ProductId -or $record.installDir -ne $ProductDir -or !$record.version) {
        throw '安装记录与此版本或目录不匹配。'
    }
    foreach ($name in $Files.Keys) {
        $path = Join-Path $ProductDir $name
        Assert-PlainPath $path
        if ([IO.Directory]::Exists($path)) { throw "文件位置已被目录占用：$name" }
    }
    return $record
}

function Assert-AppsClosed {
    # Both single-file launchers exit after starting their per-user runtime.
    foreach ($app in Get-Process -Name 'CommShare-Local','CommShare','HuaweiShare' -ErrorAction SilentlyContinue) {
        if ($app.Path -in @((Join-Path $ProductDir 'CommShare-Local.exe'), (Join-Path $ProductDir 'HuaweiShare.exe')) -or
            $app.Path -match '\\(CommShare|HuaweiShare)Local\\runtime\\[0-9a-f]{24}\\\1\.exe$') {
            throw '请先从系统托盘退出通信共享和华为分享，再重试。'
        }
    }
}

function Set-MenuLinks([switch]$Remove) {
    Assert-PlainPath $MenuDir
    if ($Remove -and ![IO.Directory]::Exists($MenuDir)) { return }
    if (!$Remove) { [void][IO.Directory]::CreateDirectory($MenuDir) }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($name in $Links.Keys) {
        $path = Join-Path $MenuDir $name
        Assert-PlainPath $path
        $target = Join-Path $ProductDir $Links[$name]
        $exists = [IO.File]::Exists($path)
        if (!$exists -and $Remove) { continue }
        $link = $shell.CreateShortcut($path)
        if ($exists) {
            if ($link.TargetPath -ne $target -or $link.Arguments) {
                Write-Host "WARNING: 已保留其他快捷方式 $name"
            }
            elseif ($Remove) { [IO.File]::Delete($path) }
            continue
        }
        $link.TargetPath = $target
        $link.WorkingDirectory = $ProductDir
        $link.Save()
    }
    if ($Remove -and !(Get-ChildItem -LiteralPath $MenuDir -Force | Select-Object -First 1)) {
        [IO.Directory]::Delete($MenuDir)
    }
}
