#nullable disable warnings
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace NearbyShare;

internal sealed class PeerApplicationChannels : IAsyncDisposable
{
	private readonly IPAddress local;

	private readonly IPAddress peer;

	private readonly CancellationTokenSource lifetime;

	private readonly object gate = new object();

	private readonly Dictionary<string, TaskCompletionSource<TcpClient>> arrivals = new Dictionary<string, TaskCompletionSource<TcpClient>>
	{
		["DTCP:Cmd"] = new TaskCompletionSource<TcpClient>(TaskCreationOptions.RunContinuationsAsynchronously),
		["DTCP:Data"] = new TaskCompletionSource<TcpClient>(TaskCreationOptions.RunContinuationsAsynchronously)
	};

	private readonly Dictionary<string, TcpListener> listeners = new Dictionary<string, TcpListener>();

	private readonly List<Task> accepts = new List<Task>();

	private readonly List<TcpClient> connected = new List<TcpClient>();

	private readonly HashSet<string> consumed = new HashSet<string>();

	private bool disposed;

	public CancellationToken Token => lifetime.Token;

	public PeerApplicationChannels(IPAddress local, IPAddress peer, TimeSpan timeout, CancellationToken parent = default(CancellationToken))
	{
		if (local.AddressFamily != AddressFamily.InterNetwork || peer.AddressFamily != AddressFamily.InterNetwork || local.Equals(IPAddress.Any) || peer.Equals(IPAddress.Any))
		{
			throw new ArgumentException("应用通道需要明确的 IPv4 地址");
		}
		if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(5L))
		{
			throw new ArgumentOutOfRangeException("timeout");
		}
		this.local = local;
		this.peer = peer;
		lifetime = CancellationTokenSource.CreateLinkedTokenSource(parent);
		lifetime.CancelAfter(timeout);
	}

	public byte[] Open(SocketChannelInfo request)
	{
		SocketResource.ValidateTcpOptions(request);
		lock (gate)
		{
			ObjectDisposedException.ThrowIf(disposed, this);
			lifetime.Token.ThrowIfCancellationRequested();
			if (request.Value3 != 1 || !arrivals.ContainsKey(request.Service))
			{
				throw new NotSupportedException("仅支持 DTCP TCP 应用通道");
			}
			if (listeners.ContainsKey(request.Service))
			{
				throw new InvalidDataException("应用通道重复创建");
			}
			TcpListener tcpListener = new TcpListener(local, 0);
			try
			{
				tcpListener.Start(1);
				ushort port = checked((ushort)((IPEndPoint)tcpListener.LocalEndpoint).Port);
				byte[] result = SocketResource.EncodeTcpAcceptance(request, port);
				listeners.Add(request.Service, tcpListener);
				accepts.Add(AcceptAsync(tcpListener, arrivals[request.Service]));
				return result;
			}
			catch
			{
				tcpListener.Stop();
				throw;
			}
		}
	}

	private async Task AcceptAsync(TcpListener listener, TaskCompletionSource<TcpClient> arrival)
	{
		try
		{
			TcpClient tcpClient;
			while (true)
			{
				tcpClient = await listener.AcceptTcpClientAsync(lifetime.Token);
				if (tcpClient.Client.RemoteEndPoint is IPEndPoint iPEndPoint && iPEndPoint.Address.Equals(peer))
				{
					break;
				}
				tcpClient.Dispose();
			}
			lock (gate)
			{
				if (disposed || lifetime.IsCancellationRequested)
				{
					tcpClient.Dispose();
					lifetime.Token.ThrowIfCancellationRequested();
					throw new ObjectDisposedException("PeerApplicationChannels");
				}
				tcpClient.NoDelay = true;
				connected.Add(tcpClient);
				arrival.TrySetResult(tcpClient);
			}
		}
		catch (OperationCanceledException)
		{
			arrival.TrySetCanceled(lifetime.Token);
		}
		catch (Exception exception)
		{
			arrival.TrySetException(exception);
		}
		finally
		{
			listener.Stop();
		}
	}

	public async Task<Stream> WaitForStreamAsync(string service, CancellationToken token = default(CancellationToken))
	{
		Task<TcpClient> task;
		lock (gate)
		{
			ObjectDisposedException.ThrowIf(disposed, this);
			if (!arrivals.TryGetValue(service, out TaskCompletionSource<TcpClient> value))
			{
				throw new ArgumentException("未知应用通道", "service");
			}
			if (!consumed.Add(service))
			{
				throw new InvalidOperationException("应用通道已有读取者");
			}
			task = value.Task;
		}
		using CancellationTokenSource wait = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token, token);
		return (await task.WaitAsync(wait.Token)).GetStream();
	}

	public async ValueTask DisposeAsync()
	{
		Task[] tasks;
		lock (gate)
		{
			if (disposed)
			{
				return;
			}
			disposed = true;
			lifetime.Cancel();
			foreach (TcpListener value in listeners.Values)
			{
				value.Stop();
			}
			foreach (TcpClient item in connected)
			{
				item.Dispose();
			}
			foreach (TaskCompletionSource<TcpClient> value2 in arrivals.Values)
			{
				value2.TrySetCanceled(lifetime.Token);
			}
			tasks = accepts.ToArray();
		}
		await Task.WhenAll(tasks);
		foreach (TaskCompletionSource<TcpClient> value3 in arrivals.Values)
		{
			if (value3.Task.IsFaulted)
			{
				_ = value3.Task.Exception;
			}
		}
		lifetime.Dispose();
	}
}
