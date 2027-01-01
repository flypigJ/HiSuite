using System.ComponentModel;
using CommShare.Desktop;

namespace CommShare;

internal static partial class PopupChecks
{
    private static void CheckStartup()
    {
        static void Verify(Func<Task<bool>> response, int expectedCode, int expectedOpens)
        {
            using var grant = new SharingGrant { Authorize = response };
            int opened = 0;
            int result = DesktopStartup.Run(grant, () =>
            {
                if (!grant.Ready) throw new Exception("UI created before the engine acknowledged approval.");
                opened++;
            });
            if (result != expectedCode || opened != expectedOpens || grant.Requests != 1)
                throw new Exception($"Unexpected startup: result={result}, opened={opened}, requests={grant.Requests}");
        }
        Verify(() => Task.FromException<bool>(new Win32Exception(1223)), 0, 0);
        Verify(() => Task.FromException<bool>(new Win32Exception(5)), 1, 0);
        Verify(() => Task.FromException<bool>(new IOException("Engine exited")), 1, 0);
        Verify(() => Task.FromException<bool>(new InvalidDataException("Package changed")), 1, 0);
        Verify(() => Task.FromCanceled<bool>(new CancellationToken(true)), 1, 0);
        Verify(() => Task.FromResult(false), 1, 0);
        Verify(async () => { await Task.Yield(); return true; }, 0, 1);
        Console.WriteLine("Passed: cancellation, denial, failed startup and missing readiness open no UI. Approval opens once.");
    }
}
