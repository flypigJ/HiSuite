#requires -Version 7.4
param(
    [string]$ToolchainDirectory = (Join-Path $PSScriptRoot '../../../analysis/implementation/shell/toolchain'),
    [string]$ManifestTool = 'mt.exe',
    [string]$OutputDirectory = (Join-Path $PSScriptRoot '../../out/quick-settings-test')
)
# No desktop activation, live shell changes, network switches or mouse input.
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$out = [IO.Path]::GetFullPath($OutputDirectory)
$compiler = Join-Path $ToolchainDirectory 'Compiler/bin/clang++.exe'
$src = Join-Path $root 'src/QuickSettings'
$test = Join-Path $out 'Island.exe'
$mt = (Get-Command $ManifestTool -CommandType Application -ErrorAction Stop).Source
[void][IO.Directory]::CreateDirectory($out)
& dotnet run --project (Join-Path $root 'tests/Popup/PopupChecks.csproj') -c Release -- --check-tile $out
if ($LASTEXITCODE) { throw 'Tile state tests failed.' }
$options = @('-std=c++23','-target','x86_64-w64-mingw32','-DUNICODE','-D_UNICODE','-DWINVER=0x0A00',
    '-D_WIN32_WINNT=0x0A00','-DNTDDI_VERSION=0x0A000008','-D__USE_MINGW_ANSI_STDIO=0',('-I'+$src),
    '-O0','-municode','-static',(Join-Path $PSScriptRoot 'Island.cpp'),'-o',$test,
    '-lole32','-lruntimeobject','-luser32','-ladvapi32','-loleaut32')
& $compiler @options
if ($LASTEXITCODE) { throw 'Compiling the isolated XAML host failed.' }
& $mt -nologo -manifest (Join-Path $PSScriptRoot 'Island.manifest') "-outputresource:$test;#1"
if ($LASTEXITCODE) { throw 'Embedding the XAML Island compatibility manifest failed.' }
& $test $out
if ($LASTEXITCODE) { throw 'XAML interaction tests failed.' }
