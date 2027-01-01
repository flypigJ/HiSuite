[CmdletBinding()]
param(
    [string]$InstallDir = $PSScriptRoot,
    [switch]$KeepLauncher
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'InstallCommon.ps1')

$gate = [Threading.Mutex]::new($false, 'Global\HiSuite.Local.Install')
try {
    try { $held = $gate.WaitOne(0) } catch [Threading.AbandonedMutexException] { $held = $true }
    if (!$held) { throw '另一个安装或卸载任务正在运行。' }
    Write-Host '@@step 10 正在检查安装记录'
    Assert-InstallContext $InstallDir
    $record = Read-InstallRecord
    if (!$record) { throw '没有找到本版本的安装记录。' }
    Assert-AppsClosed
    if ($record.shortcuts) {
        Write-Host '@@step 30 正在移除开始菜单快捷方式'
        Set-MenuLinks -Remove
    }
    Write-Host '@@step 55 正在移除应用文件'
    # The in-place uninstaller removes its own executable once it has exited.
    foreach ($name in $Files.Keys) {
        if ($KeepLauncher -and $name -eq 'Uninstall.exe') { continue }
        [IO.File]::Delete((Join-Path $ProductDir $name))
    }
    Write-Host '@@step 90 正在清理安装记录'
    if (Test-Path -LiteralPath $UninstallKey) {
        [Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey($UninstallSubkey, $false)
    }
    [IO.File]::Delete($RecordFile)
    if (!(Get-ChildItem -LiteralPath $ProductDir -Force | Select-Object -First 1)) {
        [IO.Directory]::Delete($ProductDir)
    }
    Write-Host '已移除 HiSuite，保留用户设置和接收的文件。'
}
catch { Write-Host ("ERROR: " + $_.Exception.Message); exit 1 }
finally {
    if ($held) { $gate.ReleaseMutex() }
    $gate.Dispose()
}
