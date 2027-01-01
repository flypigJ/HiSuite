using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace HiSuite;

public static class Package
{
    static readonly Assembly Binary = typeof(Package).Assembly;

    public static void Verify(string file)
    {
        string work = Path.Combine(Path.GetTempPath(), "HiSuite-Check-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try { Unpack(file, work, CancellationToken.None, _ => { }); }
        finally { Directory.Delete(work, true); }
    }

    internal static long InstalledMiB(string file)
    {
        using var bundle = File.OpenRead(file);
        long stub = bundle.Length - PayloadSize(bundle) - 16;
        return (PackageInfo().Size + stub + 1048575) / 1048576;
    }

    static (long Size, string Digest) PackageInfo()
    {
        using var stream = Binary.GetManifestResourceStream("size.txt")
            ?? throw new InvalidDataException("缺少安装包信息。");
        using var reader = new StreamReader(stream);
        string size = reader.ReadLine();
        string hash = reader.ReadLine();
        if (!long.TryParse(size, out long bytes) || bytes < 1 || hash?.Length != 64)
            throw new InvalidDataException("安装包信息无效。");
        return (bytes, hash);
    }

    // The standalone file is the WPF launcher, a ZIP, its Int64 length and the "HiSuite1" marker.
    // Preserve just the bundle prefix for the installed uninstaller.
    static long PayloadSize(Stream bundle)
    {
        if (bundle.Length < 16) throw new InvalidDataException("安装包不完整。");
        bundle.Seek(-16, SeekOrigin.End);
        using var reader = new BinaryReader(bundle, Encoding.UTF8, leaveOpen: true);
        long size = reader.ReadInt64();
        if (size <= 0 || size >= bundle.Length - 16 || Encoding.ASCII.GetString(reader.ReadBytes(8)) != "HiSuite1")
            throw new InvalidDataException("安装包格式无效，请重新下载。");
        return size;
    }

    internal static void Unpack(string file, string work, CancellationToken token, Action<int> report)
    {
        using var bundle = File.OpenRead(file);
        long size = PayloadSize(bundle);
        long offset = bundle.Length - 16 - size;
        using var map = MemoryMappedFile.CreateFromFile(bundle, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, true);
        using var data = map.CreateViewStream(offset, size, MemoryMappedFileAccess.Read);
        using var sha = SHA256.Create();
        if (BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "") != PackageInfo().Digest)
            throw new InvalidDataException("安装文件校验失败，请重新下载。");
        token.ThrowIfCancellationRequested();
        data.Position = 0;
        using var zip = new ZipArchive(data, ZipArchiveMode.Read);
        var required = new HashSet<string>(StringComparer.Ordinal)
        {
            "Install.ps1", "Uninstall.ps1", "InstallCommon.ps1", "LICENSE",
            "apps/CommShare-Local.exe", "apps/HuaweiShare.exe"
        };
        long total = offset + zip.Entries.Sum(e => e.Length);
        long done = 0;
        int last = -1;
        byte[] buffer = new byte[81920];
        void Copy(Stream input, string name, long length)
        {
            using var output = new FileStream(Path.Combine(work, name), FileMode.CreateNew, FileAccess.Write);
            int bytes;
            while ((bytes = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                token.ThrowIfCancellationRequested();
                output.Write(buffer, 0, bytes);
                done += bytes;
                int percent = (int)(done * 35 / total);
                if (percent != last) report(last = percent);
            }
            if (output.Length != length) throw new InvalidDataException("安装文件不完整。");
        }

        using (var stub = map.CreateViewStream(0, offset, MemoryMappedFileAccess.Read))
            Copy(stub, "Setup.exe", offset);
        Directory.CreateDirectory(Path.Combine(work, "apps"));
        foreach (var entry in zip.Entries)
        {
            string name = entry.FullName.Replace('\\', '/');
            if (name == "apps/" && entry.Length == 0) continue;
            if (!required.Remove(name) || entry.Length == 0) throw new InvalidDataException("安装包中包含无效文件。");
            using var input = entry.Open();
            Copy(input, name, entry.Length);
        }
        if (required.Count > 0) throw new InvalidDataException("安装包中缺少文件。");
        foreach (string name in new[] { "Setup.exe", "apps/CommShare-Local.exe", "apps/HuaweiShare.exe" })
        {
            var info = FileVersionInfo.GetVersionInfo(Path.Combine(work, name));
            if (new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart) != Binary.GetName().Version)
                throw new InvalidDataException(name + " 与安装程序版本不一致。");
        }
    }
}
