using System.Diagnostics;
namespace HwCommShare.Independent;

// Internal fixed-operation runner; it is not exposed by the privileged IPC protocol.
internal static class WindowsNetworkCommand
{
    internal static string Run(string command)
    {
        var launch=new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"System32/WindowsPowerShell/v1.0/powershell.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
        foreach(string arg in new[]{"-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; "+command})launch.ArgumentList.Add(arg);
        using var process=Process.Start(launch)??throw new IOException("Could not start the fixed interface-settings operation.");
        var output=process.StandardOutput.ReadToEndAsync();var error=process.StandardError.ReadToEndAsync();
        if(!process.WaitForExit(15000)){process.Kill();throw new TimeoutException("Interface-settings operation timed out.");}
        if(process.ExitCode!=0)throw new IOException("Owned interface-settings operation failed.");return output.GetAwaiter().GetResult().Trim();
    }
}
