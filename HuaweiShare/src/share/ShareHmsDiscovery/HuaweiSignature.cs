using System.Runtime.InteropServices;
using System.Text;

namespace HmsDiscovery;

// Ask Windows to verify the embedded Authenticode signature, then identify
// the publisher from that verified chain, not the file's version resources.
internal static class HuaweiSignature
{
    private static readonly Guid VerifyAuthenticode = new("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
    private const uint NoUi = 2, FileChoice = 1, Verify = 1, Close = 2, CacheOnly = 0x1000;
    private const uint AttributeName = 3;
    private const string OrganizationOid = "2.5.4.10";

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustFile
    {
        internal uint Size;
        internal nint Path, Handle, KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        internal uint Size;
        internal nint Policy, Callback;
        internal uint UiChoice, Revocation, Choice;
        internal nint File;
        internal uint Action;
        internal nint State, UrlReference;
        internal uint ProviderFlags, UiContext;
        internal nint SignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertificateHeader
    {
        internal uint Size;
        internal nint Context;
    }

    internal static bool IsValid(FileStream file)
    {
        var info = new TrustFile
        {
            Size = (uint)Marshal.SizeOf<TrustFile>(),
            Handle = file.SafeFileHandle.DangerousGetHandle(),
            Path = Marshal.StringToCoTaskMemUni(file.Name)
        };
        var data = new TrustData
        {
            Size = (uint)Marshal.SizeOf<TrustData>(),
            UiChoice = NoUi, Choice = FileChoice, Action = Verify, ProviderFlags = CacheOnly
        };
        try
        {
            data.File = Marshal.AllocCoTaskMem((int)info.Size);
            Marshal.StructureToPtr(info, data.File, false);
            if (WinVerifyTrust(-1, in VerifyAuthenticode, ref data) != 0 || data.State == 0) return false;
            nint provider = WTHelperProvDataFromStateData(data.State);
            if (provider == 0) return false;
            nint signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            if (signer == 0) return false;
            nint leaf = WTHelperGetProvCertFromChain(signer, 0);
            if (leaf == 0) return false;
            var certificate = Marshal.PtrToStructure<ProviderCertificateHeader>(leaf);
            if (certificate.Size < Marshal.SizeOf<ProviderCertificateHeader>() || certificate.Context == 0) return false;
            var organization = new StringBuilder(256);
            uint length = CertGetNameStringW(certificate.Context, AttributeName, 0, OrganizationOid, organization, 256);
            if (length <= 1 || length != organization.Length + 1) return false;
            string publisher = organization.ToString();
            return publisher.Equals("Huawei Technologies Co., Ltd.", StringComparison.OrdinalIgnoreCase) ||
                publisher.Equals("Huawei Device Co., Ltd.", StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (data.State != 0)
            {
                data.Action = Close;
                WinVerifyTrust(-1, in VerifyAuthenticode, ref data);
            }
            Marshal.FreeCoTaskMem(data.File);
            Marshal.FreeCoTaskMem(info.Path);
            GC.KeepAlive(file);
        }
    }

    [DllImport("wintrust.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(nint owner, in Guid action, ref TrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperProvDataFromStateData(nint state);

    [DllImport("wintrust.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperGetProvSignerFromChain(nint provider, uint index, int counterSigner, uint counterIndex);

    [DllImport("wintrust.dll", ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint WTHelperGetProvCertFromChain(nint signer, uint index);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint CertGetNameStringW(nint certificate, uint type, uint flags,
        [MarshalAs(UnmanagedType.LPStr)] string oid, StringBuilder name, uint length);
}
