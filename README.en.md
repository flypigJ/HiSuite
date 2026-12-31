<h1 align="center">
  <img src="https://raw.githubusercontent.com/flypigJ/commshare/main/src/Desktop/Assets/Firmware/communicationshare.png" width="60" alt=""><br>
  CommShare
</h1>

<p align="center">
  Use your Huawei phone’s mobile data on Windows without turning on its hotspot.
</p>

<p align="center">
  <a href="https://github.com/flypigJ/commshare/releases/latest/download/CommShare.exe"><img src="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/download.svg" alt="Download CommShare.exe for Windows x64" width="202" height="44"></a><br>
  <sub>Windows x64
  · <a href="https://github.com/flypigJ/commshare/releases/latest">Release notes</a>
  · <a href="README.md">简体中文</a></sub>
</p>

<p align="center">
  CommShare is still in early development. If you run into compatibility problems, please <a href="https://github.com/flypigJ/commshare/issues/new">open an issue</a> or <a href="https://github.com/flypigJ/commshare/compare">submit a pull request</a>.
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/panel-dark.png">
    <img src="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/panel-light.png" width="268" hspace="8" vspace="4" alt="CommShare tray panel with Mobile data selected">
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/quick-settings-dark.png">
    <img src="https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/quick-settings-light.png" width="246" hspace="8" vspace="4" alt="Mobile data settings in Win+A">
  </picture>
</p>

## Connect your phone

Your phone needs HarmonyOS 5 or later. Your PC must support Bluetooth and Wi-Fi Direct and run an x64 edition of Windows 10 (version 2004 or later) or Windows 11.

Six-digit pairing, manual sharing and **Connect when offline** work without Huawei PC Manager or HMS Core on the PC. **Same account** requires a compatible Huawei account SDK on the PC and the same Huawei ID signed in on both devices.

1. Unlock your phone. Keep Bluetooth, Wi-Fi, mobile data, and **通信共享** (communication sharing) on. Leave Bluetooth settings open.
2. Turn on Bluetooth on your PC. Double-click `CommShare.exe` and approve the administrator prompt.
3. Select your phone on the PC and click **开始配对** (Start pairing). CommShare shows up to two phones side by side. Use the arrows to see more. Confirm on your phone. Enter the six-digit authorization code on your PC and click **确认配对** (Confirm pairing).
4. Click **开始共享** (Start sharing). If prompted to install Npcap, select **Download and install**. CommShare resumes the connection automatically after setup.

> You can keep your custom Bluetooth name if Windows recognizes the device as a phone. For phones with identical names, look for the last four digits of the Bluetooth address below each name.
>
> Downloading [Npcap](https://npcap.com/#download) requires internet access. We recommend using Wi-Fi for your first connection.

CommShare checks GitHub for a newer stable release in the background at startup. You can also right-click the tray icon and choose **检查更新** (Check for updates). If an update is available, click **下载** (Download) to open its release page. After downloading, quit CommShare from the system tray and replace `CommShare.exe`.

## Switch networks

The line below the phone name shows the active network. The check mark shows your selection. When you see **电脑使用 Wi-Fi**, your phone is connected and on standby.

Right-click the tray icon and turn on **记住上次网络选择** (Remember last network choice) to reuse your last manual selection when reconnecting, including at sign-in. Automatic network changes leave it intact. This option is off by default. Turning it off restores **Automatic** on the next connection. Turning on mobile data from the Win+A tile still requests your phone's connection.

| Panel option | When to use it |
| --- | --- |
| **自动切换** (Automatic, default) | Prefer Wi-Fi. If Wi-Fi loses internet access, CommShare tries your phone and switches back when Wi-Fi recovers. |
| **Wi-Fi** | Keep using the current Wi-Fi network. |
| **移动数据** (Mobile data) | Use your phone now. Look for [电脑使用移动数据](https://raw.githubusercontent.com/flypigJ/commshare/main/docs/images/mobile-data.png) under its name to confirm the switch. |

Keep Wi-Fi on for both devices while using mobile data.

The signal bars show the weaker of the phone’s cellular signal and the Wi-Fi Direct link. If only one reading is available, CommShare uses it. On mobile data, a dash means neither reading is available. Five dim bars mean the phone reported zero signal.

To disconnect, right-click the tray icon, select **打开通信共享** (Open CommShare), then click **停止共享** (Stop sharing).

## Connect automatically after restarting your PC

After pairing, right-click the tray icon and enable **登录后自动连接** (Connect at sign-in). When you sign in to Windows after a restart, approve the administrator prompt. CommShare will try to connect to the last paired phone.

- To connect only when offline, enable **无网时连接已配对手机** (Connect when offline). The sign-in option then reads **登录后自动启动** (Start at sign-in). After you open the lid, wake the PC, or lose connectivity, CommShare gives Windows time to reconnect to Wi-Fi.
- This mode replaces **同账号自动连接** (Same account).
- **停止共享** (Stop sharing) and **取消连接** (Cancel connection) pause automatic connections for this run. Click **开始共享** (Start sharing) to resume.

Windows notifies you when CommShare automatically connects to the phone or switches to mobile data.

## Manage CommShare in Quick Settings (Win+A)

On supported systems, CommShare prepares the **移动数据** (Mobile data) tile at startup, even before you connect a phone. Press <kbd>Win</kbd> + <kbd>A</kbd> to open Quick Settings. The tile starts in the third position. Drag it to move it. If it shows **待配对** (Pairing needed), click the left icon to open CommShare for pairing and driver setup. A blue tile means the PC is using your phone.

- Click the icon on the left to use mobile data. Click again to switch back to available Wi-Fi and keep your phone on standby. If Wi-Fi is unavailable, sharing stops.
- Click the arrow on the right to check data usage or switch networks. Select **停止共享** (Stop sharing) to disconnect.

<details>
<summary>Which systems support the tile? Can I use the tray alone?</summary>

The tile uses the bundled Windhawk 1.7.3 extension. CommShare checks the system files against Windows 11 x64 builds `26320.10022`, `26320.10137`, and `26320.10270`. It only attempts to load the tile on a match. The first launch may download Microsoft debug symbols.

Use the tray if the files do not match, another Windhawk instance is running, or the extension fails to load. Exiting CommShare removes the tile. To use the tray alone, set the environment variable `COMMSHARE_NO_TILE` to `1` before starting CommShare.

</details>

---

[Report an issue](https://github.com/flypigJ/commshare/issues) · [Build from source](https://github.com/flypigJ/commshare/blob/main/docs/BUILD.en.md)

CommShare is an independent, experimental project with no affiliation to Huawei.
