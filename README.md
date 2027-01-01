<h1 align="center">
  <img src="HuaweiShare/src/share/CleanShare.ShareMenu/assets/ShareLogo.png" width="60" alt="">
  <img src="CommShare/src/Desktop/Assets/Firmware/communicationshare.png" width="60" alt=""><br>
  HiSuite
</h1>

<p align="center">
  在 Windows 上与附近的华为手机互传文件，也能直接用手机流量上网，无需开启个人热点。
</p>

<p align="center">
  <a href="https://github.com/flypigJ/HiSuite/archive/refs/heads/hisuite.zip"><img src="docs/images/download.svg" alt="下载 HiSuite 源码（ZIP）" width="202" height="44"></a><br>
  <sub>源码下载 · Windows x64
  · <a href="#从源码构建">构建说明</a>
  · <a href="README.en.md">English</a></sub>
</p>

<p align="center">
  本项目由社区独立开发，与华为公司无隶属关系。遇到兼容性问题，欢迎提交 <a href="https://github.com/flypigJ/HiSuite/issues/new">Issue</a> 或 <a href="https://github.com/flypigJ/HiSuite/compare">PR</a>。
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/send-dark.png">
    <img src="docs/images/send-light.png" width="268" hspace="8" vspace="4" alt="华为分享已选中附近手机和两个文件，等待发送">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/panel-dark.png">
    <img src="docs/images/panel-light.png" width="268" hspace="8" vspace="4" alt="通信共享已选中移动数据，电脑正通过手机上网">
  </picture>
</p>

<p align="center">
  <a href="HuaweiShare/README.md">华为分享</a> · <a href="CommShare/README.md">通信共享</a><br>
  <sub>以上为示例设备在两个独立程序中的界面。可单独构建和使用。</sub>
</p>

## 开始之前

准备一台支持蓝牙和 Wi-Fi 直连的 x64 电脑，运行 Windows 10（2004 及以上）或 Windows 11。打开电脑和手机的蓝牙与 WLAN。通信共享还需要支持该功能的鸿蒙 5 或更高版本手机。

**手动收发文件和六位码配对都无需安装华为电脑管家或 HMS Core。** 这里提供的是源码，先按[构建说明](#从源码构建)生成需要的程序。旧版 CommShare 的下载包只含通信共享。

## 华为分享

### 从电脑发到手机

1. 解锁手机，打开 **华为分享**，让附近的电脑可以发现它。
2. 双击 `HuaweiShare.exe`，把文件拖到面板里。要发送整个文件夹，点 **选择分享内容 → 选择文件夹**。要发一段文字，按 <kbd>Ctrl</kbd> + <kbd>V</kbd>，粘贴的文本会替换已选文件。
3. 点 **选择附近设备**，选中手机，核对名称和文件后点 **发送**，在手机上确认。

经常从文件夹发文件，可以在设置中开启 **资源管理器右键分享**。下次右键单击文件，选择 **通过华为分享发送**。在 Windows 11 上可能需要先点 **显示更多选项**。

### 从手机发到电脑

保持电脑端的 **后台接收附近分享** 开启。手机上选中照片或文件，点 **分享 → 华为分享**，再选电脑名称。在电脑上核对发送方，点 **接收** 或 **拒绝**。30 秒内没有操作会自动拒绝。

默认保存到 `%USERPROFILE%\Downloads\HuaweiShareLocal`。点面板右上角的时钟查看传输记录，点齿轮更改接收目录。清空记录会保留已经收到的文件。

> 仅支持附近分享，不含远程分享、云端中转或设备注册。若显示 **等待 Wi-Fi 直连空闲**，先暂停通信共享、投屏或移动热点，再重试。

[查看收件卡片、自动接收和华为分享构建说明](HuaweiShare/README.md)

## 通信共享

1. 解锁手机，打开移动数据和 **通信共享**，停留在蓝牙设置页。
2. 运行 `CommShare-Local.exe`，确认管理员授权。选中手机并点 **开始配对**，在手机上确认后，把六位授权码输入电脑。
3. 点 **开始共享**。如果提示缺少 [Npcap](https://npcap.com/#download)，选择 **下载并安装**。首次下载需要网络。

| 面板选项 | 电脑如何上网 |
| --- | --- |
| **自动切换**（默认） | 优先用 Wi-Fi，无法上网时尝试切到手机，恢复后切回。 |
| **Wi-Fi** | 继续用电脑的 Wi-Fi，手机保持待命。 |
| **移动数据** | 通过手机上网，两端的 Wi-Fi 都要保持开启。 |

要断开连接，从托盘打开通信共享，点 **停止共享**。[查看无网自动连接、信号显示和 Win+A 磁贴](CommShare/README.md)

## 同账号功能

想自动接收已关联手机的文件，或让通信共享自动连接同账号手机，可以按各自的使用说明开启。程序会检查电脑上已有的兼容 HMS Core 登录状态，并核验配对手机的身份。核验失败或超时后，仍可手动操作。

项目不附带华为 SDK、HMS Core 服务或安装包，也不会代你登录华为账号。外部 HMS Core 自身的联网行为由该组件决定。通信共享会检查 GitHub 上的正式版更新。

## 从源码构建

安装 [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) 和 [PowerShell 7.4 或更高版本](https://github.com/PowerShell/PowerShell/releases)。在仓库根目录运行以下命令，编译两个桌面程序及测试项目。

```powershell
dotnet build .\HiSuite.slnx -c Release -m:1
```

制作单文件程序还需分别运行打包脚本。

| 程序 | 额外准备 | 生成文件 |
| --- | --- | --- |
| [华为分享](HuaweiShare/README.md#构建与自检) | w64devkit | `HuaweiShare\dist\HuaweiShare-Local\HuaweiShare.exe` |
| [通信共享](CommShare/docs/BUILD.md) | Wintun 0.14.1（AMD64） | `CommShare\out\single-file\CommShare-Local.exe` |

<details>
<summary>在本机运行离线检查</summary>

编译后在同一目录运行以下命令。测试使用模拟状态或本机回环，无需登录账号或连接手机。

```powershell
dotnet run --project HuaweiShare/src/share/CleanShare.Tests/CleanShare.Tests.csproj -c Release --no-build
dotnet run --project HuaweiShare/src/share/CleanShare.LiveProbe/CleanShare.LiveProbe.csproj -c Release --no-build -- --self-test
dotnet run --project CommShare/tests/Connection/ConnectionChecks.csproj -c Release --no-build
dotnet run --project CommShare/tests/PairedLink/PairedLink.csproj -c Release --no-build
dotnet run --project CommShare/tests/Popup/PopupChecks.csproj -c Release --no-build -- --check-local-trust
```

</details>

## 许可证

HiSuite 自有代码采用 [GNU GPL 第 3 版](LICENSE)（`GPL-3.0-only`）。第三方组件、商标与图标的权利归各自权利人所有。请查看[华为分享第三方声明](HuaweiShare/src/share/CleanShare.LiveProbe/THIRD-PARTY-NOTICES.md)、[通信共享第三方声明](CommShare/notices/)和[图标来源](CommShare/notices/Signal-icons.txt)。

## No Anthropic · 维护者声明

维护者反对 Anthropic、其关联公司及代表其行事的第三方使用本项目代码。请勿为上述各方抓取、汇编或提供本仓库的代码和文档，用于训练、微调或评估 Claude 等模型。

本声明呼应 [No Anthropic](https://github.com/48ytw4q7zg-sudo/all_license_na) 倡议，仅表达维护者立场，不具有约束力。项目未采用该倡议的定制许可证，GPLv3 授予的权利不受影响。

---

[反馈问题](https://github.com/flypigJ/HiSuite/issues) · [华为分享](HuaweiShare/README.md) · [通信共享](CommShare/README.md) · [English](README.en.md)
