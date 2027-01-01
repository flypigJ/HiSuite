# CleanShare 近场共享与高速文件传输协议库

`CleanShare` 是基于双室隔离（Chinese Wall / Clean-Room）软件工程准则独立编写的 `.NET 10`（`net10.0`）近场发现与高速文件共享协议库。全库仅依赖 `.NET 10` 基础类库（BCL），**零 NuGet 第三方包依赖、零外部非系统原生库调用**，所有自动化回环验证均严格绑定于本机回环地址 `127.0.0.1` 与 RFC 7042 合成测试向量。

---

## 1. 模块化架构概览

```mermaid
flowchart LR
    A["Nearby 模块<br/>BLE 0xFE35 双段广播<br/>递归 TLV (1..5)<br/>HKDF / AES / HMAC"] --> B["Dtcp 模块<br/>双通道 TCP 控制与预览<br/>v800/v600 协商 + 确认/拒绝/取消"]
    B --> C["DFile 模块<br/>8B 大端帧头 (0x01..0x0E)<br/>TCP 流式 & UDP 选择性补包"]
    D["SimpleFile 模块<br/>轻量单流 TCP 直传<br/>FixedTimeEquals 口令校验"]
    A & B & C --> E["Pipeline 模块<br/>CleanSharePipelineCoordinator<br/>端到端全链路回环门面"]
```

| 目录 / 命名空间 | 核心职责 | 主要公开类型 |
| --- | --- | --- |
| `Common` (`CleanShare.Common`) | 相对路径安全校验与路径穿越（`..`、绝对路径、盘符）防护 | `PathSafetyValidator` |
| `Nearby` (`CleanShare.Nearby`) | BLE `0xFE35` 双段广播帧编解码、`Idle -> Enabled -> Discovered -> P2pNegotiating -> Connected` 状态机、类型化递归 TLV（`ValueKind` `1..5`，标准 Tag `0x0301..0x1501`）、`HKDF-SHA256` 密钥派生、`AES`（CBC/CFB/CTR）+ `HMAC-SHA256` 控制包保护及 `0x1500`/`0x1501` 原子会话密钥轮换 | `BleSegmentA`、`BleSegmentB`、`BleDualSegmentAdvertisement`、`TlvNode`、`TlvCodec`、`NearbySessionContext`、`ProximityStateMachine` |
| `Dtcp` (`CleanShare.Dtcp`) | 双通道 TCP 控制与预览状态机：支持 `Huawei.DTCP.Version:800` 与 `600` 降级协商、`Session:<id>` 绑定、大端 `WriteUtf` 预览清单与 `"end"` 帧尾、空间检查（`spaceOK` / `previewOK`）、`confirm` / `reject`->`rejectOK`、双向 `cancel`->`cancelOK`->`cancelACK` 及 `DfileStartServerOk:<port>` 切换 | `DtcpServer`、`DtcpClient`、`DtcpCommandStream`、`DtcpPreviewCodec`、`DtcpPreviewItem` |
| `DFile` (`CleanShare.DFile`) | 统一 8 字节大端帧头（`0x01..0x0E` 全帧类型）、`SETTING_FRAME`（强制 `SessionId == 0 && TransId == 0`）、`FILE_HEADER_FRAME`、`FILE_DATA_FRAME`（`0x01`/`0x00`/`0x03` 分片标志）、`FILE_DATA_ACK_FRAME` 缺块选择性重传、`BACK_PRESSURE_FRAME`，同时支持 **TCP** 与 **UDP** 传输引擎 | `DFileFrameHeader`、`DFileFrameCodec`、`DFileTcpServer`、`DFileTcpClient`、`DFileUdpServer`、`DFileUdpClient` |
| `SimpleFile` (`CleanShare.SimpleFile`) | 单流 TCP 文件直传：`BE16` 版本钳制（`<= 1`）、`CryptographicOperations.FixedTimeEquals` 常量时间挑战校验、14 字节批次汇总头与流式多文件（含空文件）收发 | `SimpleFileServer`、`SimpleFileClient`、`SimpleFileSendItem` |
| `Pipeline` (`CleanShare.Pipeline`) | 串联 Nearby 加密 TLV 会话引导、DTCP 双通道协商预览与 DFile（TCP/UDP）高速文件传输的端到端协调器 | `CleanSharePipelineCoordinator`、`SharePipelineOptions`、`SharePipelineResult` |

---

## 2. 核心公开 API 示例

### 2.1 全链路 Pipeline 回环会话

```csharp
using System.Security.Cryptography;
using CleanShare.DFile;
using CleanShare.Pipeline;

byte[] preMasterSecret = RandomNumberGenerator.GetBytes(32);
DFileSendItem[] items =
[
    new DFileSendItem("docs/spec-note.txt", @"C:\temp\spec-note.txt"),
];

SharePipelineResult result = await CleanSharePipelineCoordinator.ExecuteLoopbackSessionAsync(
    filesToShare: items,
    destinationDirectory: @"C:\temp\received",
    sharedPreMasterSecret: preMasterSecret,
    options: new SharePipelineOptions
    {
        TransportType = DFileConnectionType.WlanUdp,
        PerformSessionKeyRotation = true,
    });
```

### 2.2 SimpleFile 单流直传

```csharp
using CleanShare.SimpleFile;

await using SimpleFileServer server = new(@"C:\temp\simple-out", expectedChallenge: "loopback-token-01");
Task<SimpleFileTransferResult> recvTask = server.AcceptAndReceiveAsync();

SimpleFileClient client = new(requestedVersion: 1);
await client.SendFilesAsync(server.Port, "loopback-token-01",
[
    new SimpleFileSendItem("readme.txt", @"C:\temp\readme.txt"),
]);

SimpleFileTransferResult summary = await recvTask;
```

---

## 3. 离线自检

安装 .NET 10 SDK 并还原依赖后，在本目录中运行以下命令。

```powershell
dotnet run --project ..\CleanShare.Tests\CleanShare.Tests.csproj -c Release
```

退出码 `0` 表示协议层自检与 `127.0.0.1` 回环测试通过。
