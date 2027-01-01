# 华为分享 · 附近分享

在附近的手机和 Windows 电脑之间传输文件、文件夹或文本。无需在电脑上登录账号即可手动确认接收。[查看使用说明](src/share/CleanShare.Desktop/README.md)

## 构建与自检

使用 Windows x64、PowerShell 7.4 或更高版本、.NET 10 SDK。打包资源管理器菜单还需要 w64devkit，确保 `g++.exe` 和 `windres.exe` 位于同一目录并可通过 PATH 找到。在本目录运行以下命令。

```powershell
dotnet run --project .\src\share\CleanShare.Tests\CleanShare.Tests.csproj -c Release
dotnet run --project .\src\share\CleanShare.LiveProbe\CleanShare.LiveProbe.csproj -c Release -- --self-test
dotnet run --project .\src\share\ShareHmsDiscovery\ShareHmsDiscovery.csproj -c Release -- --self-test
.\scripts\publish-huawei-share-single.ps1
```

单文件版位于 `dist\HuaweiShare-Local\HuaweiShare.exe`。也可保留完整的 `dist\HuaweiShare-Local-win-x64` 目录运行。再次构建时用 `-Name` 指定新名称。打包不会安装菜单、配置开机启动或登录账号。

## 项目结构

- [CleanShare](src/share/CleanShare/) 提供附近传输协议和回环测试所用的库。
- [CleanShare.LiveProbe](src/share/CleanShare.LiveProbe/) 接入 Windows 蓝牙、WLAN 及收发流程。
- [ShareHmsDiscovery](src/share/ShareHmsDiscovery/) 核验本机已有账号状态和关联手机。未安装兼容 HMS Core 时使用手动确认。
- [CleanShare.Desktop](src/share/CleanShare.Desktop/) 提供托盘、传输面板、接收审批与本机历史。

本项目为独立实现。再分发前请查看[第三方声明](src/share/CleanShare.LiveProbe/THIRD-PARTY-NOTICES.md)及[协议库声明](src/share/CleanShare/THIRD-PARTY-NOTICES.md)。
