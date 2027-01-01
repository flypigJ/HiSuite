using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

// PID-bound UAC helper. Receives no pairing keys, Wi-Fi password, arbitrary commands or file paths.
internal sealed class PrivilegedStationAddressBroker : IAsyncDisposable
{
    private sealed class Message
    {
        public string Action{get;set;}="";public bool Administrator{get;set;}public int Error{get;set;}public string? InterfaceId{get;set;}public string? Mac{get;set;}public string? Client{get;set;}public string? Owner{get;set;}public string? SsidHash{get;set;}public int Frequency{get;set;}public int Seconds{get;set;}public JsonElement? Lease{get;set;}
    }
    private readonly NamedPipeServerStream pipe;private readonly Process process;private Message? last;private int disposed,nativeError;private bool cleanupReplyReceived,armed,applied;
    private PrivilegedStationAddressBroker(NamedPipeServerStream pipe,Process process){this.pipe=pipe;this.process=process;}
    private static async Task Write(Stream stream,Message message,CancellationToken token)
    {byte[] bytes=JsonSerializer.SerializeToUtf8Bytes(message);if(bytes.Length>4096)throw new InvalidDataException("Station helper message too large.");byte[] header=new byte[4];BinaryPrimitives.WriteInt32LittleEndian(header,bytes.Length);await stream.WriteAsync(header,token);await stream.WriteAsync(bytes,token);await stream.FlushAsync(token);}
    private static async Task<Message> Read(Stream stream,CancellationToken token)
    {byte[] header=new byte[4];await stream.ReadExactlyAsync(header,token);int size=BinaryPrimitives.ReadInt32LittleEndian(header);if(size is <2 or >4096)throw new InvalidDataException("Invalid station helper message.");byte[] bytes=new byte[size];await stream.ReadExactlyAsync(bytes,token);return JsonSerializer.Deserialize<Message>(bytes)??throw new InvalidDataException("Missing station helper message.");}
    internal static async Task<PrivilegedStationAddressBroker> StartAsync(CancellationToken token)
    {
        string host=Environment.ProcessPath??"",assembly=System.Reflection.Assembly.GetEntryAssembly()!.Location;
        if(!Path.IsPathFullyQualified(host)||!Path.GetFileName(host).Equals("dotnet.exe",StringComparison.OrdinalIgnoreCase)||!Path.IsPathFullyQualified(assembly))throw new InvalidOperationException("Expected installed dotnet host.");
        string name="HWCommShare.StationAddress."+Guid.NewGuid().ToString("N");var acl=new PipeSecurity();acl.SetAccessRuleProtection(true,false);
        acl.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!,PipeAccessRights.FullControl,AccessControlType.Allow));acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null),PipeAccessRights.FullControl,AccessControlType.Allow));acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),PipeAccessRights.FullControl,AccessControlType.Allow));
        var pipe=NamedPipeServerStreamAcl.Create(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096,acl);
        try
        {
            var start=new ProcessStartInfo(host){UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden};start.ArgumentList.Add(assembly);start.ArgumentList.Add("--station-address-helper");start.ArgumentList.Add(name);start.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            var process=await Task.Run(()=>Process.Start(start)??throw new IOException("UAC helper was not started."));using var wait=CancellationTokenSource.CreateLinkedTokenSource(token);wait.CancelAfter(TimeSpan.FromSeconds(20));await pipe.WaitForConnectionAsync(wait.Token);
            if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out uint pid)||pid!=process.Id)throw new InvalidDataException("Unexpected station helper client.");var broker=new PrivilegedStationAddressBroker(pipe,process);broker.last=await Read(pipe,wait.Token);if(broker.last.Action!="hello"||!broker.last.Administrator)throw new UnauthorizedAccessException("Station helper is not elevated.");return broker;
        }
        catch{pipe.Dispose();throw;}
    }
    internal async Task ArmAsync(Guid id,string mac,PeerGoProbe.Offer offer,int seconds,CancellationToken token)
    {
        if(seconds is <20 or >60)throw new ArgumentOutOfRangeException(nameof(seconds));if(armed)throw new InvalidOperationException("Station helper already armed.");StationAddressLease.ValidatePair(offer.ClientIp,offer.OwnerIp);
        await Write(pipe,new(){Action="arm",InterfaceId=id.ToString(),Mac=mac,Client=offer.ClientIp.ToString(),Owner=offer.OwnerIp.ToString(),SsidHash=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(offer.Ssid))),Frequency=offer.Frequency,Seconds=seconds},token);last=await Read(pipe,token);if(last.Action!="armed"||last.Error!=0){await DrainFailureAsync();throw new Win32Exception(nativeError);}armed=true;
    }
    internal async Task ApplyAsync(CancellationToken token)
    {if(!armed||applied)throw new InvalidOperationException("One armed station address application is allowed.");await Write(pipe,new(){Action="apply"},token);last=await Read(pipe,token);if(last.Action!="ready"||last.Error!=0){await DrainFailureAsync();throw new Win32Exception(nativeError);}applied=true;}
    private async Task DrainFailureAsync()
    {
        nativeError=last?.Error is >0?last.Error:13;
        try{using var wait=new CancellationTokenSource(TimeSpan.FromSeconds(3));var closed=await Read(pipe,wait.Token);if(closed.Action=="closed"){last=closed;cleanupReplyReceived=true;}}catch{}
    }
    internal object Metadata()=>new{armed,applied,helperAdministrator=last?.Administrator==true,cleanupReplyReceived,nativeError,lease=last?.Lease};
    public async ValueTask DisposeAsync()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;
        try{if(!cleanupReplyReceived&&pipe.IsConnected){using var stop=new CancellationTokenSource(TimeSpan.FromSeconds(5));await Write(pipe,new(){Action="stop"},stop.Token);last=await Read(pipe,stop.Token);cleanupReplyReceived=last.Action=="closed";}}
        catch{}finally{pipe.Dispose();process.Dispose();}
    }
    internal static async Task<int> RunHelperAsync(string name,int parent)
    {
        const string prefix="HWCommShare.StationAddress.";if(!name.StartsWith(prefix,StringComparison.Ordinal)||!Guid.TryParseExact(name[prefix.Length..],"N",out _))throw new ArgumentException("Invalid owned station pipe.");
        using var pipe=new NamedPipeClientStream(".",name,PipeDirection.InOut,PipeOptions.Asynchronous);await pipe.ConnectAsync(15000);
        if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out uint pid)||pid!=parent)throw new InvalidDataException("Unexpected station helper parent.");bool admin=new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);using var lifetime=new CancellationTokenSource(TimeSpan.FromSeconds(120));await Write(pipe,new(){Action="hello",Administrator=admin},lifetime.Token);if(!admin)return 5;
        StationAddressLease? lease=null;WlanStationLease.Witness? witness=null;
        try
        {
            var request=await Read(pipe,lifetime.Token);if(request.Action=="stop")return 0;if(request.Action!="arm")throw new InvalidDataException("Station helper requires one arm request.");
            if(request.Seconds is <20 or >60)throw new InvalidDataException("Invalid bounded station duration.");Guid id=Guid.Parse(request.InterfaceId??"");var client=IPAddress.Parse(request.Client??"");var owner=IPAddress.Parse(request.Owner??"");StationAddressLease.ValidatePair(client,owner);
            witness=new(id,request.SsidHash??"");await Write(pipe,new(){Action="armed",Administrator=true},lifetime.Token);
            var next=await Read(pipe,lifetime.Token);if(next.Action=="stop")return 0;if(next.Action!="apply"||!witness.MatchesTarget)throw new InvalidOperationException("The helper did not witness the expected secure station association.");
            lease=StationAddressLease.Create(id,request.Mac??"",request.Frequency,client,owner,request.Seconds+15);await lease.WaitPreferredAsync(lifetime.Token);await Write(pipe,new(){Action="ready",Administrator=true,Lease=JsonSerializer.SerializeToElement(lease.Metadata())},lifetime.Token);
            using var duration=CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);duration.CancelAfter(TimeSpan.FromSeconds(request.Seconds));next=await Read(pipe,duration.Token);if(next.Action!="stop")throw new InvalidDataException("Only station lease stop is allowed.");
        }
        catch(Exception error){try{using var wait=new CancellationTokenSource(TimeSpan.FromSeconds(2));await Write(pipe,new(){Action="failed",Administrator=true,Error=error is Win32Exception native?native.NativeErrorCode:13},wait.Token);}catch{}}
        finally
        {
            lease?.Dispose();witness?.Dispose();try{using var wait=new CancellationTokenSource(TimeSpan.FromSeconds(2));await Write(pipe,new(){Action="closed",Administrator=true,Lease=lease is null?null:JsonSerializer.SerializeToElement(lease.Metadata())},wait.Token);}catch{}
        }
        return 0;
    }
    [DllImport("kernel32.dll",SetLastError=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint pid);
}
