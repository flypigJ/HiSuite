#nullable disable warnings
using System;
using System.Threading;
using System.Threading.Tasks;

namespace NearbyShare;

internal sealed class AsyncCallbackLifetime
{
	private sealed class Lease : IDisposable
	{
		private AsyncCallbackLifetime current;

		public Lease(AsyncCallbackLifetime owner)
		{
			current = owner;
		}

		public void Dispose()
		{
			Interlocked.Exchange(ref current, null)?.Leave();
		}
	}

	private readonly object gate = new object();

	private readonly TaskCompletionSource drained = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

	private int active;

	private bool closing;

	public IDisposable? TryEnter()
	{
		lock (gate)
		{
			if (closing)
			{
				return null;
			}
			active++;
			return new Lease(this);
		}
	}

	public Task CloseAsync()
	{
		lock (gate)
		{
			closing = true;
			if (active == 0)
			{
				drained.TrySetResult();
			}
			return drained.Task;
		}
	}

	private void Leave()
	{
		lock (gate)
		{
			active--;
			if (closing && active == 0)
			{
				drained.TrySetResult();
			}
		}
	}
}
