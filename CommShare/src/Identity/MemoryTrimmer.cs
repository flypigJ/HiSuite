using System.Runtime;
using System.Runtime.InteropServices;

namespace HwCommShare.Independent;

public static class MemoryTrimmer
{
    private static readonly nint CurrentProcess = -1;

    public static void TrimWorkingSet(bool compactLoh = false)
    {
        try
        {
            if (compactLoh)
                GCSettings.LargeObjectHeapCompactionMode = GCLargeObjectHeapCompactionMode.CompactOnce;
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, blocking: false, compacting: compactLoh);
            _ = K32EmptyWorkingSet(CurrentProcess);
        }
        catch
        {
            // Best-effort memory trim only.
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool K32EmptyWorkingSet(nint hProcess);
}
