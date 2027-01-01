[CmdletBinding()]
param(
    [ValidateSet('Install', 'Remove', 'Inspect')][string]$Action = 'Inspect',
    [Parameter(Mandatory = $true)][string]$PackageDirectory,
    [string]$VerificationId = '',
    [switch]$ClassicOnly
)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($PackageDirectory).TrimEnd('\')
$exe = Join-Path $root 'HuaweiShare.exe'
$command = '"' + $exe + '" --share "%1"'
$owner = 'CleanShare.Local.Desktop.v1'

function Get-MenuKeyPath([string]$itemType) {
    if ($VerificationId) {
        if ($VerificationId -notmatch '^[a-f0-9]{32}$') { throw 'Invalid VerificationId.' }
        $suffix = if ($itemType -eq '*') { 'File' } else { 'Directory' }
        return "Software\CleanShareLocal\Verification\$VerificationId\$suffix"
    }
    return "Software\Classes\$itemType\shell\CleanShare.Local.Send"
}

function Set-ClassicItem([string]$itemType) {
    $kp = Get-MenuKeyPath $itemType
    $existing = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($kp)
    try {
        if ($existing -and $existing.GetValue('Owner') -ne $owner) {
            throw "Menu key $kp is owned by another application."
        }
    }
    finally { if ($existing) { $existing.Dispose() } }

    if ($Action -eq 'Install') {
        if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { throw "Missing $exe" }
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($kp)
        try {
            $key.SetValue('Owner', $owner)
            $key.SetValue('ExecutablePath', $exe)
            $menuDll = Join-Path $root 'shell-menu\CleanShareMenu.dll'
            if (Test-Path -LiteralPath $menuDll -PathType Leaf) {
                $theme = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -ErrorAction SilentlyContinue
                $iconId = if ($theme.AppsUseLightTheme -eq 0) { 102 } else { 101 }
                $key.SetValue('MUIVerb', '@' + $menuDll + ',-201')
                $key.SetValue('Icon', '"' + $menuDll + '",-' + $iconId)
            }
            else {
                $label = if ((Get-UICulture).TwoLetterISOLanguageName -eq 'zh') { '通过华为分享发送' } else { 'Send with Huawei Share' }
                $key.SetValue('MUIVerb', $label)
                $key.SetValue('Icon', '"' + $exe + '",0')
            }
            $key.SetValue('MultiSelectModel', 'Document')
            $sub = $key.CreateSubKey('command')
            try { $sub.SetValue('', $command) } finally { $sub.Dispose() }
        }
        finally { $key.Dispose() }
    }
    elseif ($Action -eq 'Remove') {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($kp, $false)
    }

    $k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($kp)
    try {
        if (!$k) { return $false }
        $sub = $k.OpenSubKey('command')
        try { return ($null -ne $sub -and $sub.GetValue('') -eq $command) } finally { if ($sub) { $sub.Dispose() } }
    }
    finally { if ($k) { $k.Dispose() } }
}

$fileOk = Set-ClassicItem '*'
$dirOk = Set-ClassicItem 'Directory'

$sendToPath = Join-Path ([Environment]::GetFolderPath('SendTo')) ($(if ((Get-UICulture).TwoLetterISOLanguageName -eq 'zh') { '华为分享（附近）.lnk' } else { 'Huawei Share (Nearby).lnk' }))
$sendToOk = $false
if (!$VerificationId) {
    if ($Action -eq 'Install') {
        $ws = New-Object -ComObject WScript.Shell
        $sc = $ws.CreateShortcut($sendToPath)
        $sc.TargetPath = $exe
        $sc.Arguments = '--share'
        $sc.WorkingDirectory = $root
        $sc.IconLocation = "$exe,0"
        $sc.Save()
    }
    elseif ($Action -eq 'Remove' -and (Test-Path -LiteralPath $sendToPath)) {
        Remove-Item -LiteralPath $sendToPath -Force
    }
    $sendToOk = Test-Path -LiteralPath $sendToPath -PathType Leaf
}

$modernInstalled = $false
$modernPath = Join-Path $root 'shell-menu\AppxManifest.xml'
if (!$VerificationId -and !$ClassicOnly -and [Environment]::OSVersion.Version.Build -ge 22000) {
    $packageName = 'CleanShare.Local.ShareMenu'
    $registered = Get-AppxPackage -Name $packageName -ErrorAction SilentlyContinue
    if ($registered -and $registered.Publisher -ne 'CN=CleanShare') {
        throw 'CleanShare.Local.ShareMenu belongs to another publisher.'
    }
    if ($Action -eq 'Install' -and (Test-Path -LiteralPath $modernPath -PathType Leaf)) {
        $location = Split-Path $modernPath
        $dev = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock' -ErrorAction SilentlyContinue
        if ($dev.AllowDevelopmentWithoutDevLicense -eq 1) {
            Add-AppxPackage -Register $modernPath -ExternalLocation $location -ForceApplicationShutdown -ErrorAction Stop
            $registered = Get-AppxPackage -Name $packageName -ErrorAction SilentlyContinue
        }
    }
    elseif ($Action -eq 'Remove' -and $registered) {
        Remove-AppxPackage -Package $registered.PackageFullName -ErrorAction Stop
        $registered = $null
    }
    $modernInstalled = $null -ne $registered
}

[ordered]@{
    action = $Action
    isolated = [bool]$VerificationId
    fileInstalled = $fileOk
    directoryInstalled = $dirOk
    sendToInstalled = $sendToOk
    modernInstalled = $modernInstalled
    command = $command
} | ConvertTo-Json
