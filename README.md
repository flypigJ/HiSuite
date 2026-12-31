<h1 align="center">
  <img src="https://raw.githubusercontent.com/flypigJ/commshare/main/src/Desktop/Assets/Firmware/communicationshare.png" width="60" alt=""><br>
  CommShare
</h1>

<p align="center">
  在 Windows 上使用华为手机的移动数据，无需开启个人热点。
</p>

<p align="center">
  <a href="https://github.com/flypigJ/commshare/releases/latest/download/CommShare.exe"><img src="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/download.svg" alt="下载 CommShare.exe（Windows x64）" width="202" height="44"></a><br>
  <sub>Windows x64
  · <a href="https://github.com/flypigJ/commshare/releases/latest">版本说明</a>
  · <a href="README.en.md">English</a></sub>
</p>

<p align="center">
  本项目处于早期阶段，可能遇到各种兼容性问题，请提交 <a href="https://github.com/flypigJ/commshare/issues/new">Issue</a> 或 <a href="https://github.com/flypigJ/commshare/compare">PR</a>。
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/panel-dark.png">
    <img src="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/panel-light.png" width="268" hspace="8" vspace="4" alt="托盘面板已选中移动数据，电脑正通过手机上网">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/quick-settings-dark.png">
    <img src="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/quick-settings-light.png" width="246" hspace="8" vspace="4" alt="Win+A 移动数据设置">
  </picture>
</p>

## 第一次连接

手机需运行鸿蒙 5 或更高版本。电脑需支持蓝牙和 Wi-Fi 直连，并运行 x64 版 Windows 10（2004 及以上）或 Windows 11。

六位码配对、手动共享和**无网时连接已配对手机**都不需要在电脑上安装华为电脑管家或 HMS Core。**同账号自动连接**需要电脑上有兼容的华为账号 SDK，并已登录同一华为账号。

1. 解锁手机，保持蓝牙、Wi-Fi、移动数据和通信共享开启，停留在蓝牙设置页。
2. 打开电脑蓝牙，双击 `CommShare.exe`，确认管理员授权。
3. 在电脑上选中手机，点 **开始配对**。搜到多台手机时，每页并排显示两台，可用左右箭头翻页。在手机上确认后，在电脑上输入六位授权码，点 **确认配对**。
4. 点 **开始共享**。如果提示缺少 Npcap，选 **下载并安装**，安装完成后会自动继续连接。

> Windows 能识别出手机时，可保留自定义蓝牙名称。同名手机可通过名称下方的蓝牙地址末四位区分。
>
> 下载 [Npcap](https://npcap.com/#download) 需要联网，建议在 Wi-Fi 环境下完成首次连接。

CommShare 每次启动时会在后台检查 GitHub 上的最新正式版。也可以右键点击托盘图标，选择 **检查更新**。发现新版后，点击 **下载** 打开对应发布页。下载完成后，从托盘退出旧版，再替换 `CommShare.exe`。

## 切换网络

手机名称下方显示电脑当前使用的网络，勾号表示你选择的模式。看到 **电脑使用 Wi-Fi** 时，手机已连接，正在待命。

右键单击托盘图标，开启 **记住上次网络选择**，重新连接或登录后自动连接时就会沿用上次手动选择的模式。自动切网不会覆盖选择。此选项默认关闭，关闭后下次连接恢复 **自动切换**。直接点击 Win+A 磁贴开启移动数据时，优先使用手机流量。

| 面板选项 | 什么时候用 |
| --- | --- |
| **自动切换**（默认） | 优先用 Wi-Fi。Wi-Fi 无法上网时尝试切到手机，恢复后自动切回。 |
| **Wi-Fi** | 继续用已连接的 Wi-Fi。 |
| **移动数据** | 立即通过手机上网。状态会变为[电脑使用移动数据](https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/mobile-data.png)。 |

用手机流量时，需保持两端的 Wi-Fi 开启。

信号格综合手机蜂窝信号和 Wi-Fi 直连强度。两项都有读数时显示较弱的一项，只有一项时显示该项。使用移动数据时，横杠表示暂时没有可用读数，五格全灰表示手机上报了 0 格。

要断开连接，右键单击托盘图标，选择 **打开通信共享**，再点 **停止共享**。

## 电脑重启后自动连接

配对后，右键单击托盘图标，开启 **登录后自动连接**。重启电脑并登录 Windows 后，确认管理员授权，CommShare 会尝试连接上次配对的手机。

- 如果只想在无网时连接手机，开启 **无网时连接已配对手机**。此时，登录开关显示为 **登录后自动启动**。开盖、唤醒或断网时，CommShare 会先等 Windows 重连 Wi-Fi。
- 无网模式和 **同账号自动连接** 只能选一个。
- 手动点 **停止共享** 或 **取消连接** 会暂停本次运行中的自动连接。点 **开始共享** 可恢复。

自动连接成功或自动切到手机上网时，Windows 会发出通知。

## 在 Win+A 控制中心内管理 CommShare

在支持的系统上，启动 CommShare 就会准备**移动数据**磁贴，无需先连接手机。按 <kbd>Win</kbd> + <kbd>A</kbd> 打开快速设置，磁贴默认在第一行第三格，长按即可拖动。若显示“待配对”，点击左侧图标即可打开 CommShare，完成首次配对和驱动安装。磁贴变蓝时，电脑正在用手机流量。

- 点左侧图标使用手机流量。再点一次会切回可用的 Wi-Fi，手机转为待命。若 Wi-Fi 不可用，共享会停止。
- 点右侧箭头查看手机和本次流量，或切换上网方式。要断开连接，点 **停止共享**。

<details>
<summary>哪些系统支持磁贴？如何只用托盘？</summary>

磁贴使用随包附带的 Windhawk 1.7.3 扩展。目前仅在系统文件匹配的 Windows 11 x64 版本 `26320.10022`、`26320.10137` 和 `26320.10270` 上尝试启用。首次加载可能需要下载微软的调试符号。

系统版本不匹配、其他 Windhawk 实例正在运行或扩展加载失败时，仍可使用托盘。退出 CommShare 会卸载磁贴。若只想用托盘，启动前将环境变量 `COMMSHARE_NO_TILE` 设为 `1`。

</details>

---

[反馈问题](https://github.com/flypigJ/commshare/issues) · [从源码构建](https://github.com/flypigJ/commshare/blob/main/docs/BUILD.md)

CommShare 是独立开发的实验性项目，与华为公司无隶属关系。
