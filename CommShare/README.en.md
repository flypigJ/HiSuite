# CommShare for Windows

[中文](README.md) · [Build instructions](docs/BUILD.en.md)

Use a nearby phone's mobile data on a Windows PC through Bluetooth pairing and Wi-Fi Direct.

## Connect your phone

Use a HarmonyOS 5 or later phone and an x64 PC running Windows 10 version 2004 or later or Windows 11. Both Bluetooth and Wi-Fi Direct are required.

1. Unlock the phone and enable Bluetooth, Wi-Fi, mobile data and communication sharing. Open Bluetooth settings.
2. Enable Bluetooth on the PC, run `CommShare-Local.exe` and approve the Windows administrator prompt.
3. Select your phone, start pairing and confirm on the phone. Enter its six-digit code on the PC.
4. Start sharing. Install [Npcap](https://npcap.com/#download) when prompted. Downloading the installer requires internet access.

Manual connections and optional offline reconnection to a paired phone work without HMS Core. Disconnect from the tray when done.

## Optional same-account connections

CommShare checks the existing local sign-in state through the installed Windows HMS Core 6.9.0.300 component and requires proof from the paired phone. It does not sign in or register the PC with Huawei's cloud. A failed or timed-out check disables same-account connections. You can still connect manually.

Keep local pairing data in `%LOCALAPPDATA%\CommShareLocal` private. Update checks look for a stable GitHub release containing `CommShare-Local.exe`. Exit the previous version before replacing the file.

This is an independent project. See the [third-party notices](notices/) and [icon credits](notices/Signal-icons.txt).
