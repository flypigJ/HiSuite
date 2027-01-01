#nullable disable warnings
using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace NearbyShare;

internal sealed class DtcpReceiveHandshake
{
	private readonly DtcpWire command;

	private readonly Func<CancellationToken, Task<DtcpWire>> waitForData;

	private readonly SemaphoreSlim gate = new SemaphoreSlim(1, 1);

	private readonly string sessionId;

	public DtcpReceiveStage Stage { get; private set; }

	public DtcpReceiveHandshake(DtcpWire command, DtcpWire data, string session)
		: this(command, (CancellationToken _) => Task.FromResult(data), session)
	{
	}

	public DtcpReceiveHandshake(DtcpWire command, Func<CancellationToken, Task<DtcpWire>> waitForData, string session)
	{
		this.command = command ?? throw new ArgumentNullException("command");
		this.waitForData = waitForData ?? throw new ArgumentNullException("waitForData");
		sessionId = ValidateSession(session);
	}

	private static string ValidateSession(string value)
	{
		int length = value.Length;
		bool flag = ((length < 1 || length > 128) ? true : false);
		if (flag || value.Any((char c) => c < '!' || c > '~'))
		{
			throw new ArgumentException("DTCP 会话标识无效", "value");
		}
		return value;
	}

	public async Task<DtcpPreparedReceive> PrepareAsync(CancellationToken token = default(CancellationToken))
	{
		await gate.WaitAsync(token);
		try
		{
			if (Stage != DtcpReceiveStage.New)
			{
				throw new InvalidOperationException("DTCP 会话已经开始");
			}
			Stage = DtcpReceiveStage.Preparing;
			try
			{
				await command.WriteLineAsync("Huawei.DTCP.Version:700", token);
				int peerVersion = DtcpWire.ParseVersion(await command.ReadLineAsync(token));
				if (peerVersion != 900)
				{
					throw new NotSupportedException($"尚未验证 DTCP 对端版本 {peerVersion} 的接收流程");
				}
				await command.WriteLineAsync(sessionId, token);
				DtcpWire data = await waitForData(token).WaitAsync(token);
				token.ThrowIfCancellationRequested();
				if (!string.Equals(await data.ReadUtfAsync(token), sessionId, StringComparison.Ordinal))
				{
					throw new InvalidDataException("DTCP 数据通道会话不匹配");
				}
				DtcpFileOffer offer = await data.ReadFileOfferAsync(token);
				await command.WriteLineAsync("previewOK", token);
				Stage = DtcpReceiveStage.AwaitingConsent;
				return new DtcpPreparedReceive(peerVersion, offer);
			}
			catch
			{
				Stage = DtcpReceiveStage.Failed;
				throw;
			}
		}
		finally
		{
			gate.Release();
		}
	}

	public async Task DecideAsync(bool accept, CancellationToken token = default(CancellationToken))
	{
		if (!(await gate.WaitAsync(0, token)))
		{
			throw new InvalidOperationException("DTCP 会话仍在处理预览或接收决定");
		}
		try
		{
			if (Stage != DtcpReceiveStage.AwaitingConsent)
			{
				throw new InvalidOperationException("DTCP 会话尚未等待接收决定");
			}
			try
			{
				await command.WriteLineAsync(accept ? "confirm" : "reject", token);
				Stage = (accept ? DtcpReceiveStage.Confirmed : DtcpReceiveStage.Rejected);
			}
			catch
			{
				Stage = DtcpReceiveStage.Failed;
				throw;
			}
		}
		finally
		{
			gate.Release();
		}
	}
}
