#nullable disable warnings
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;
using Windows.Devices.Bluetooth;

namespace NearbyShare;

internal sealed partial class IntelAdvertisement : IAsyncDisposable
{
	[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
	private struct RadioInfo
	{
		public uint Size;

		public ulong Address;

		[MarshalAs(UnmanagedType.ByValTStr, SizeConst = 248)]
		public string Name;

		public uint DeviceClass;

		public ushort LmpSubversion;

		public ushort Manufacturer;
	}

	private struct FindRadio
	{
		public uint Size;
	}

	private struct Luid
	{
		public uint Low;

		public int High;
	}

	private struct Privilege
	{
		public uint Count;

		public Luid Id;

		public uint Attributes;
	}

	private readonly List<byte> ownedExtendedSlots = new List<byte>();

	private const byte Instance = 7;

	private CancellationTokenSource? lifetime;

	private Task? rotation;

	private bool ownsSlot;

	private bool ready;

	private readonly object gate = new object();

	private readonly bool extended;

	private SafeFileHandle? radio;

	public bool Started => Volatile.Read(in ready);

	public event Action<string>? Status;

	private void Set(byte[] manufacturer, byte[] response)
	{
		lock (gate)
		{
			if (ownsSlot)
			{
				Send(IntelHciCodec.Enable(7, enabled: false));
			}
			Send(IntelHciCodec.Parameters(7, scanResponse: true));
			ownsSlot = true;
			Send(IntelHciCodec.Data(7, manufacturer, scanResponse: false));
			Send(IntelHciCodec.Data(7, response, scanResponse: true));
			Send(IntelHciCodec.Enable(7, enabled: true));
		}
	}

	public void ResumeAfterDisconnect()
	{
		lock (gate)
		{
			if (!extended || !Started)
			{
				return;
			}
			SafeFileHandle safeFileHandle = radio;
			if (safeFileHandle == null || safeFileHandle.IsClosed)
			{
				return;
			}
			try
			{
				foreach (byte ownedExtendedSlot in ownedExtendedSlots)
				{
					Send(ExtendedHciCodec.Enable(ownedExtendedSlot, enabled: true, 0));
				}
				this.Status?.Invoke("蓝牙会话断开后已重新提交自有广播实例");
			}
			catch (Exception ex)
			{
				this.Status?.Invoke("断开后重新广播失败：" + ex.Message);
			}
		}
	}

	public async Task StartAsync(byte[] mac, byte[] publicKey, string name)
	{
		if (radio != null)
		{
			throw new InvalidOperationException("Intel 广播已启动");
		}
		ValidateEnvironment();
		EnablePrivilege();
		(SafeFileHandle, RadioInfo) tuple = OpenRadio();
		(radio, _) = tuple;
		if (tuple.Item2.Manufacturer != 2)
		{
			radio.Dispose();
			radio = null;
			throw new NotSupportedException("当前后端仅支持已分析的 Intel 控制器");
		}
		byte[] response = IntelHciCodec.Service(ShareAdvertisement.ScanResponsePayload(name));
		byte[][] packets = new byte[3][]
		{
			IntelHciCodec.Manufacturer(ShareAdvertisement.DiscoveryPayload(mac)),
			IntelHciCodec.Manufacturer(ShareAdvertisement.SecurePayload(publicKey, 31)),
			IntelHciCodec.Manufacturer(ShareAdvertisement.SecurePayload(publicKey, 30))
		};
		lifetime = new CancellationTokenSource();
		try
		{
			if (extended)
			{
				for (int i = 0; i < packets.Length; i++)
				{
					byte b = (byte)(237 + i);
					Send(ExtendedHciCodec.Parameters(b));
					ownedExtendedSlots.Add(b);
					Send(ExtendedHciCodec.Data(b, packets[i], scanResponse: false));
					if (i == 0)
					{
						Send(ExtendedHciCodec.Data(b, response, scanResponse: true));
					}
					Send(ExtendedHciCodec.Enable(b, enabled: true, 0));
				}
				Volatile.Write(ref ready, value: true);
				this.Status?.Invoke("三个 FC3B 广播实例已提交；手机发现待验证");
				return;
			}
			Set(packets[0], response);
			Volatile.Write(ref ready, value: true);
			this.Status?.Invoke("Intel 普通广播和扫描响应已提交");
			rotation = Task.Run(async delegate
			{
				try
				{
					int index = 0;
					while (true)
					{
						await Task.Delay(750, lifetime.Token);
						index = (index + 1) % packets.Length;
						lifetime.Token.ThrowIfCancellationRequested();
						Set(packets[index], response);
					}
				}
				catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
				{
				}
				catch (Exception ex2)
				{
					Volatile.Write(ref ready, value: false);
					this.Status?.Invoke("Intel 广播停止：" + ex2.Message);
				}
			});
			await Task.Yield();
		}
		catch
		{
			await DisposeAsync();
			throw;
		}
	}

	public async ValueTask DisposeAsync()
	{
		Volatile.Write(ref ready, value: false);
		lifetime?.Cancel();
		try
		{
			if (rotation != null)
			{
				await rotation;
			}
			lock (gate)
			{
				List<Exception> list = new List<Exception>();
				try
				{
					SafeFileHandle safeFileHandle = radio;
					if (safeFileHandle != null && !safeFileHandle.IsClosed)
					{
						foreach (byte ownedExtendedSlot in ownedExtendedSlots)
						{
							try
							{
								Send(ExtendedHciCodec.Enable(ownedExtendedSlot, enabled: false, 0));
							}
							catch (Exception item)
							{
								list.Add(item);
							}
							try
							{
								Send(ExtendedHciCodec.Remove(ownedExtendedSlot));
							}
							catch (Exception item2)
							{
								list.Add(item2);
							}
						}
						if (ownsSlot)
						{
							try
							{
								Send(IntelHciCodec.Enable(7, enabled: false));
							}
							catch (Exception item3)
							{
								list.Add(item3);
							}
						}
					}
				}
				finally
				{
					ownsSlot = false;
					radio?.Dispose();
					radio = null;
					ownedExtendedSlots.Clear();
				}
				if (list.Count > 0)
				{
					throw new AggregateException("部分自有广播实例清理失败", list);
				}
			}
		}
		finally
		{
			lifetime?.Dispose();
			lifetime = null;
			rotation = null;
		}
	}

	public static async Task<object> ProbeAsync()
	{
		using RSA rsa = RSA.Create(2048);
		BluetoothAdapter adapter = (await BluetoothAdapter.GetDefaultAsync()) ?? throw new IOException("没有蓝牙适配器");
		byte[] mac = (from i in Enumerable.Range(0, 6)
			select (byte)(adapter.BluetoothAddress >> 8 * (5 - i))).ToArray();
		object result;
		await using (IntelAdvertisement advertisement = new IntelAdvertisement())
		{
			List<string> events = new List<string>();
			object logGate = new object();
			advertisement.Status += delegate(string s)
			{
				lock (logGate)
				{
					events.Add(s);
				}
			};
			await advertisement.StartAsync(mac, rsa.ExportSubjectPublicKeyInfo(), "Nearby-PC");
			await Task.Delay(10000);
			lock (logGate)
			{
				result = new
				{
					started = advertisement.Started,
					events = events.ToArray(),
					scope = "Ten-second Intel discovery probe; phone visibility and interoperability require independent verification"
				};
			}
		}
		return result;
	}

	public IntelAdvertisement(bool extended = false)
	{
		this.extended = extended;
	}

	[DllImport("BluetoothApis.dll", SetLastError = true)]
	private static extern nint BluetoothFindFirstRadio(ref FindRadio parameters, out nint radio);

	[DllImport("BluetoothApis.dll")]
	private static extern bool BluetoothFindRadioClose(nint find);

	[DllImport("BluetoothApis.dll")]
	private static extern uint BluetoothGetRadioInfo(SafeFileHandle radio, ref RadioInfo info);

	[DllImport("kernel32.dll", SetLastError = true)]
	private static extern bool DeviceIoControl(SafeFileHandle handle, uint ioctl, byte[] input, int inputSize, byte[] output, int outputSize, out int returned, nint overlapped);

	[DllImport("kernel32.dll")]
	private static extern nint GetCurrentProcess();

	[DllImport("advapi32.dll", SetLastError = true)]
	private static extern bool OpenProcessToken(nint process, uint access, out SafeFileHandle token);

	[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
	private static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);

	[DllImport("advapi32.dll", SetLastError = true)]
	private static extern bool AdjustTokenPrivileges(SafeFileHandle token, bool disableAll, ref Privilege privileges, uint size, nint previous, nint returned);

	private static bool IsAdministrator()
	{
		using WindowsIdentity ntIdentity = WindowsIdentity.GetCurrent();
		return new WindowsPrincipal(ntIdentity).IsInRole(WindowsBuiltInRole.Administrator);
	}

	private static (SafeFileHandle Radio, RadioInfo Info) OpenRadio()
	{
		FindRadio parameters = new FindRadio
		{
			Size = (uint)Marshal.SizeOf<FindRadio>()
		};
		nint preexistingHandle;
		nint num = BluetoothFindFirstRadio(ref parameters, out preexistingHandle);
		if (num == IntPtr.Zero)
		{
			throw new Win32Exception(Marshal.GetLastPInvokeError(), "找不到本机蓝牙控制器");
		}
		BluetoothFindRadioClose(num);
		SafeFileHandle safeFileHandle = new SafeFileHandle(preexistingHandle, ownsHandle: true);
		try
		{
			RadioInfo info = new RadioInfo
			{
				Size = (uint)Marshal.SizeOf<RadioInfo>(),
				Name = ""
			};
			uint num2 = BluetoothGetRadioInfo(safeFileHandle, ref info);
			if (num2 != 0)
			{
				throw new Win32Exception((int)num2);
			}
			return (Radio: safeFileHandle, Info: info);
		}
		catch
		{
			safeFileHandle.Dispose();
			throw;
		}
	}

	public static object ProbeRadio()
	{
		(SafeFileHandle, RadioInfo) tuple = OpenRadio();
		using (tuple.Item1)
		{
			return new
			{
				available = true,
				manufacturer = tuple.Item2.Manufacturer,
				lmpSubversion = tuple.Item2.LmpSubversion,
				intel = (tuple.Item2.Manufacturer == 2),
				administrator = IsAdministrator(),
				scope = "Radio information only; no device name/address logged and no HCI commands sent"
			};
		}
	}

	public static void ValidateEnvironment()
	{
		if (!IsAdministrator())
		{
			throw new UnauthorizedAccessException("Intel 分享广播需要管理员进程；尚未启动蓝牙或无线热点");
		}
		string[] array = new string[3] { "HnTrustCircleService", "HuaweiShareService", "HwShareService" };
		for (int i = 0; i < array.Length; i++)
		{
			Process[] processesByName = Process.GetProcessesByName(array[i]);
			try
			{
				if (processesByName.Length != 0)
				{
					throw new InvalidOperationException("原厂分享后台仍在运行，请先使用有自动恢复的隔离测试入口");
				}
			}
			finally
			{
				Process[] array2 = processesByName;
				for (int j = 0; j < array2.Length; j++)
				{
					array2[j].Dispose();
				}
			}
		}
		(SafeFileHandle, RadioInfo) tuple = OpenRadio();
		using (tuple.Item1)
		{
			if (tuple.Item2.Manufacturer != 2)
			{
				throw new NotSupportedException("当前广播后端仅验证了 Intel 控制器");
			}
		}
	}

	private static void EnablePrivilege()
	{
		if (!IsAdministrator())
		{
			throw new UnauthorizedAccessException("Intel 分享广播需要管理员进程；本轮未修改蓝牙配置");
		}
		if (!OpenProcessToken(GetCurrentProcess(), 40u, out SafeFileHandle token))
		{
			throw new Win32Exception(Marshal.GetLastPInvokeError());
		}
		using (token)
		{
			if (!LookupPrivilegeValue(null, "SeLoadDriverPrivilege", out var luid))
			{
				throw new Win32Exception(Marshal.GetLastPInvokeError());
			}
			Privilege privileges = new Privilege
			{
				Count = 1u,
				Id = luid,
				Attributes = 2u
			};
			if (!AdjustTokenPrivileges(token, disableAll: false, ref privileges, (uint)Marshal.SizeOf<Privilege>(), IntPtr.Zero, IntPtr.Zero))
			{
				throw new Win32Exception(Marshal.GetLastPInvokeError());
			}
			int lastPInvokeError = Marshal.GetLastPInvokeError();
			if (lastPInvokeError != 0)
			{
				throw new Win32Exception(lastPInvokeError);
			}
		}
	}

	private void Send(byte[] command)
	{
		byte[] array = new byte[256];
		if (!DeviceIoControl(radio, 4259920u, command, command.Length, array, array.Length, out var returned, IntPtr.Zero))
		{
			throw new Win32Exception(Marshal.GetLastPInvokeError(), "Intel 蓝牙广播命令失败");
		}
		if (extended)
		{
			if (returned < 1 || returned > array.Length)
			{
				throw new IOException("Intel 扩展命令返回长度无效");
			}
			this.Status?.Invoke($"FC3B 0x{BitConverter.ToUInt16(command, 9):X4} I/O 成功，返回 {returned} 字节；控制器状态未单独解码");
		}
		else
		{
			byte b = IntelHciCodec.ControllerStatus(array, returned);
			if (b != 0)
			{
				throw new IOException($"Intel 控制器拒绝广播请求：0x{b:X2}");
			}
		}
	}
}
