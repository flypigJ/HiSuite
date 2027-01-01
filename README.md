# 通信共享与华为分享

两个独立的 Windows x64 桌面程序，共用一个解决方案。可以单独构建和使用。项目由社区独立开发，与华为官方无隶属关系。

| 项目 | 日常用法 | 可选的本机信任功能 |
| --- | --- | --- |
| [通信共享 CommShare](CommShare/README.md) | 输入手机上的六位码配对，手动共享移动网络 | 核验本机状态和已配对手机后，按用户设置自动连接 |
| [华为分享 HuaweiShare](HuaweiShare/README.md) | 通过蓝牙发现附近设备，使用 Wi-Fi 直连传文件或文本，逐次确认接收 | 关联已核验的附近手机，按用户设置自动接收 |

## 账号和设备信任

两个程序均不提供华为云账号登录、访问令牌获取、云端设备注册或远程文件中转。手动使用无需在电脑上登录华为账号。

同账号功能可选。程序通过电脑已安装的 HMS Core 读取本机状态，结合已配对手机的身份证明作出判断。仅有同名设备、同账号提示或历史记录不足以放行。核验失败或超时会停用相关的自动操作，仍可走手动流程。外部 HMS Core 自身的网络行为由该组件决定。通信共享另有 GitHub 更新检查，首次安装依赖可能需要联网。

设置和配对信息保存在当前 Windows 用户的本地目录。请勿提交个人配置、运行日志或配对数据。

## 从源码构建

在 Windows x64 上安装 .NET 10 SDK 和 PowerShell 7.4 或更高版本。从仓库根目录运行以下命令。

```powershell
dotnet build .\ShareSuite.slnx -c Release -m:1
```

此命令编译托管程序和测试项目。要制作可独立运行的单文件程序，请分别阅读[通信共享构建说明](CommShare/docs/BUILD.md)和[华为分享构建说明](HuaweiShare/README.md#构建与自检)。两者可能使用同一 Wi-Fi 直连通道，繁忙时可等当前任务结束再试。

## 离线验证

完成上面的编译后运行以下命令。它们使用模拟状态或本机回环，不需要登录账号或连接手机。

```powershell
dotnet run --project CommShare/tests/Connection/ConnectionChecks.csproj -c Release --no-build
dotnet run --project CommShare/tests/PairedLink/PairedLink.csproj -c Release --no-build
dotnet run --project CommShare/tests/Popup/PopupChecks.csproj -c Release --no-build -- --check-local-trust
dotnet run --project HuaweiShare/src/share/CleanShare.Tests/CleanShare.Tests.csproj -c Release --no-build
dotnet run --project HuaweiShare/src/share/CleanShare.LiveProbe/CleanShare.LiveProbe.csproj -c Release --no-build -- --self-test
```

实际连接还取决于手机、驱动、系统权限和可用的本机组件。再分发前请阅读[通信共享第三方声明](CommShare/notices/)及[华为分享第三方声明](HuaweiShare/src/share/CleanShare.LiveProbe/THIRD-PARTY-NOTICES.md)。项目不附带华为账号 SDK 二进制文件。
