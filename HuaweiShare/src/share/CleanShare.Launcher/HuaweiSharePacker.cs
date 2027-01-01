// Built by publish-huawei-share-single.ps1. Windows 8+ provides LZMS in cabinet.dll.
// Independent resources let the launcher repair just one damaged component.
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

public static class HuaweiSharePacker
{
    private const uint Lzms = 5, BlockSize = 1;
    private const int InsufficientBuffer = 122;

    [DllImport("cabinet.dll", SetLastError = true)]
    private static extern bool CreateCompressor(uint algorithm, IntPtr allocation, out IntPtr handle);
    [DllImport("cabinet.dll", SetLastError = true)]
    private static extern bool SetCompressorInformation(IntPtr handle, uint key, ref uint value, UIntPtr size);
    [DllImport("cabinet.dll", SetLastError = true)]
    private static extern bool Compress(IntPtr handle, byte[] input, UIntPtr length, [Out] byte[] output,
        UIntPtr capacity, out UIntPtr written);
    [DllImport("cabinet.dll")]
    private static extern bool CloseCompressor(IntPtr handle);

    public static void Pack(string source, string destination)
    {
        if (new FileInfo(source).Length < 1024 || source.EndsWith(".xz", StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(source, destination);
            return;
        }
        IntPtr handle;
        if (!CreateCompressor(Lzms, IntPtr.Zero, out handle)) throw new Win32Exception();
        try
        {
            uint block = 4 * 1024 * 1024;
            if (!SetCompressorInformation(handle, BlockSize, ref block, (UIntPtr)sizeof(uint)))
                throw new Win32Exception();
            var data = File.ReadAllBytes(source);
            var output = new byte[data.Length];
            var length = (UIntPtr)data.Length;
            UIntPtr written;
            if (!Compress(handle, data, length, output, length, out written))
            {
                int error = Marshal.GetLastWin32Error();
                if (error != InsufficientBuffer) throw new Win32Exception(error);
                written = length;
            }
            using (var file = new FileStream(destination, FileMode.CreateNew, FileAccess.Write))
            {
                if (written == length) file.Write(data, 0, data.Length);
                else file.Write(output, 0, checked((int)written.ToUInt64()));
            }
        }
        finally { CloseCompressor(handle); }
    }
}
