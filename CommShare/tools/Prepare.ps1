param(
    [Parameter(Mandatory)][guid]$Ticket,
    [Parameter(Mandatory)][int]$OwnerPid,
    [Parameter(Mandatory)][string]$OwnerSid
)
$ErrorActionPreference = 'Stop'
$env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($identity.User.Value -ne $OwnerSid) { throw 'Use the same Windows account that started CommShare.' }
$files = @(
# PUBLISH_FILE_HASHES
)
if (!$files.Count) { throw 'Use the published preparation script.' }
$base = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CommShareLocal'
function Confirm-Directory([string]$path) {
    $directory = [IO.Directory]::CreateDirectory($path)
    if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Invalid installation directory.' }
}
function Remove-StaleDirectories([string]$root, [string]$prefix, [string]$keepName) {
    foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -Filter ($prefix + '*') -ErrorAction SilentlyContinue)) {
        if ($dir.Name -eq $keepName) { continue }
        try { Remove-Item -LiteralPath $dir.FullName -Recurse -Force -ErrorAction Stop } catch {}
    }
}
Confirm-Directory $base
$version = Join-Path $base 'engine-PUBLISH_BUILD_ID'
if (![IO.Directory]::Exists($version)) {
    $stage = Join-Path $base ([guid]::NewGuid().ToString('N'))
    Confirm-Directory $stage
    foreach ($entry in $files) {
        $target = Join-Path $stage $entry[0]
        [IO.File]::Copy((Join-Path $PSScriptRoot $entry[0]), $target)
        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry[1]) { throw 'Package verification failed.' }
    }
    try { [IO.Directory]::Move($stage, $version) }
    catch [IO.IOException] { if (![IO.Directory]::Exists($version)) { throw } }
}
Confirm-Directory $version
Remove-StaleDirectories $base 'engine-' 'engine-PUBLISH_BUILD_ID'
$sessionRoot = Join-Path $base 'Sessions'
Confirm-Directory $sessionRoot
$userSession = Join-Path $sessionRoot $OwnerSid
Confirm-Directory $userSession
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
foreach ($pair in @(@('S-1-5-18','FullControl'),@('S-1-5-32-544','FullControl'),@($OwnerSid,'ReadAndExecute'))) {
    $sid = New-Object Security.Principal.SecurityIdentifier($pair[0])
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,$pair[1],'ContainerInherit,ObjectInherit','None','Allow')))
}
$acl.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
Set-Acl -LiteralPath $userSession -AclObject $acl
Set-Location -LiteralPath $version
# Start only packaged code with the system runtime and system PowerShell modules.
Get-ChildItem Env: | Where-Object { $_.Name -match '^(DOTNET_|CORECLR_|COR_|COMPLUS_)' } | ForEach-Object { [Environment]::SetEnvironmentVariable($_.Name,$null,'Process') }
$env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
$env:DOTNET_EnableDiagnostics = '0'
$env:PATH = [Environment]::SystemDirectory
$runtime = Join-Path $version 'WindowsSharingRuntime.exe'
$tileFiles = @(
# PUBLISH_TILE_HASHES
)
if (!$tileFiles.Count) {
    & $runtime --prepared $Ticket.ToString('N') $OwnerPid
    exit $LASTEXITCODE
}

# The elevated runtime connects to the initiating desktop first. Its process
# lifetime also bounds the separate, optional OpenMagicHub Quick Settings host.
$worker = Start-Process -FilePath $runtime -WorkingDirectory $version -ArgumentList @('--prepared',$Ticket.ToString('N'),"$OwnerPid") -WindowStyle Hidden -PassThru
$tileRoot = Join-Path $base 'tile-PUBLISH_TILE_ID'
$manager = Join-Path $tileRoot 'Manage-Shell.ps1'
$tileState = Join-Path $userSession 'quick-settings.json'
function Write-TileStatus([string]$Phase) {
    $data = [ordered]@{id='PUBLISH_TILE_ID'; phase=$Phase; updated=[DateTime]::UtcNow.ToString('o')}
    [IO.File]::WriteAllText($tileState, ($data | ConvertTo-Json -Compress))
}
function Test-QuickSettingsBuildSupported {
    $manifestEntry = $tileFiles | Where-Object { $_[0] -eq 'runtime-manifest.json' } | Select-Object -First 1
    if (!$manifestEntry) { return $false }
    $sourceManifest = Join-Path (Join-Path $PSScriptRoot 'QuickSettings') 'runtime-manifest.json'
    if (!(Test-Path -LiteralPath $sourceManifest)) { return $false }
    if ((Get-FileHash -LiteralPath $sourceManifest -Algorithm SHA256).Hash -ne $manifestEntry[1]) {
        throw 'Quick Settings package verification failed.'
    }
    $metadata = Get-Content -LiteralPath $sourceManifest -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($metadata.surface -ne 'PaginatedGridView' -or $metadata.protocol -ne 2) { return $false }
    $current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    foreach ($supported in @($metadata.supportedShellFingerprints)) {
        if ($supported -and [string]$supported.build -eq [string]$current.CurrentBuildNumber -and
            [int]$supported.revision -eq [int]$current.UBR) { return $true }
    }
    return $false
}
function Start-MobileDataTile {
    if ($worker.HasExited) { return 'stopped' }
    if ($env:COMMSHARE_NO_TILE -eq '1') { return 'disabled' }
    if ((Get-Process -Name HardwareSuite.ShellEngine,windhawk,windhawk-x64-helper -ErrorAction SilentlyContinue |
            Where-Object { $_.SessionId -eq $worker.SessionId })) { return 'busy' }
    if (!(Test-QuickSettingsBuildSupported)) {
        return 'unsupported'
    }
    if (![IO.Directory]::Exists($tileRoot)) {
        $stage = Join-Path $base ([guid]::NewGuid().ToString('N'))
        Confirm-Directory $stage
        foreach ($entry in $tileFiles) {
            $target = Join-Path $stage $entry[0]
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target)) | Out-Null
            [IO.File]::Copy((Join-Path (Join-Path $PSScriptRoot 'QuickSettings') $entry[0]), $target)
            if ((Get-FileHash -LiteralPath $target).Hash -ne $entry[1]) { throw 'Quick Settings package verification failed.' }
        }
        try { [IO.Directory]::Move($stage,$tileRoot) }
        catch [IO.IOException] { if (![IO.Directory]::Exists($tileRoot)) { throw } }
    }
    Confirm-Directory $tileRoot
    foreach ($entry in $tileFiles) {
        if ($entry[0] -notin 'Manage-Shell.ps1','runtime-manifest.json' -and $entry[0] -notlike 'runtime/Data/Engine/Mods/64/*' -and
            $entry[0] -ne 'runtime/Data/Engine/settings.ini') { continue }
        if ((Get-FileHash -LiteralPath (Join-Path $tileRoot $entry[0])).Hash -ne $entry[1]) { throw 'Quick Settings component changed.' }
    }
    $inspection = & $manager -Action Inspect | ConvertFrom-Json
    if (!$inspection.adaptation.supported) { return 'unsupported' }
    if ($inspection.processes.Count -ne 0) { return 'busy' }
    if (!$inspection.registered) { & $manager -Action Register | Out-Null }
    $enabled = & $manager -Action Enable | ConvertFrom-Json
    if ($enabled.disabled) { return 'unsupported' }
    if ($worker.HasExited) { return 'stopped' }
    $created = $worker.StartTime.ToFileTimeUtc()
    $hostResult = & $manager -Action Start -HostParentId $worker.Id -HostParentCreationFileTime $created | ConvertFrom-Json
    if ($hostResult.alreadyRunning) { return 'busy' }
    if ($hostResult.running) { return 'started' }
    return 'unavailable'
}
try {
    try {
        Write-TileStatus 'preparing'
        $status = Start-MobileDataTile
        Write-TileStatus $status
    } catch {
        try { Write-TileStatus ('failed-' + $_.Exception.GetType().Name + '-' + $_.InvocationInfo.ScriptLineNumber) } catch {}
    }
    $worker.WaitForExit()
    $code = $worker.ExitCode
} finally {
    $worker.Dispose()
}
exit $code
