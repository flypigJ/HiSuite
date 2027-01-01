using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace HwCommShare.Independent;

/// <summary>One explicitly elevated, PID-bound P2P lease. Host validation and explicit IPv4 promotion only; no credentials, arbitrary commands, addresses or DHCP changes.</summary>
public sealed class PrivilegedP2pRouteBroker : IAsyncDisposable
{
    private sealed class Message
    {
        public string Action{get;set;}="";public bool Administrator{get;set;}public bool Applied{get;set;}public int Error{get;set;}
        public string? InterfaceId{get;set;}public string? Source{get;set;}public string? Peer{get;set;}public string[]? Targets{get;set;}public string[]? Dns{get;set;}public JsonElement? Lease{get;set;}
    }
    private readonly NamedPipeServerStream pipe;private readonly Process helper;private int applied,disposed;private bool broken,cleanupReplyReceived;private Message? last;
    private PrivilegedP2pRouteBroker(NamedPipeServerStream pipe,Process helper){this.pipe=pipe;this.helper=helper;}
    public object Metadata()=>new{helperAdministrator=last?.Administrator==true,routeApplied=last?.Applied==true,nativeError=last?.Error,cleanupReplyReceived,lease=last?.Lease,addressesChanged=false};
    private static async Task Write(Stream stream,Message value,CancellationToken token)
    {byte[] data=JsonSerializer.SerializeToUtf8Bytes(value);if(data.Length>32768)throw new InvalidDataException("Route broker message too large.");byte[] header=new byte[4];BinaryPrimitives.WriteInt32LittleEndian(header,data.Length);await stream.WriteAsync(header,token);await stream.WriteAsync(data,token);await stream.FlushAsync(token);}
    private static async Task<Message> Read(Stream stream,CancellationToken token)
    {byte[] header=new byte[4];await stream.ReadExactlyAsync(header,token);int size=BinaryPrimitives.ReadInt32LittleEndian(header);if(size is <2 or >32768)throw new InvalidDataException("Invalid route broker message size.");byte[] data=new byte[size];await stream.ReadExactlyAsync(data,token);return JsonSerializer.Deserialize<Message>(data)??throw new InvalidDataException("Missing route broker message.");}
    public static async Task<PrivilegedP2pRouteBroker> StartAsync(string dotnetHost,string entryAssembly,CancellationToken token)
    {
        if(!Path.IsPathFullyQualified(dotnetHost)||!File.Exists(dotnetHost)||!string.Equals(Path.GetFileName(dotnetHost),"dotnet.exe",StringComparison.OrdinalIgnoreCase)||!Path.IsPathFullyQualified(entryAssembly)||!File.Exists(entryAssembly))throw new ArgumentException("An explicit installed runtime and this application's entry DLL are required.");
        string name="HWCommShare.RouteLease."+Guid.NewGuid().ToString("N");var security=new PipeSecurity();security.SetAccessRuleProtection(true,false);
        security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!,PipeAccessRights.FullControl,AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null),PipeAccessRights.FullControl,AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null),PipeAccessRights.FullControl,AccessControlType.Allow));
        var pipe=NamedPipeServerStreamAcl.Create(name,PipeDirection.InOut,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,8192,8192,security);
        try
        {
            var launch=new ProcessStartInfo(dotnetHost){UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden};
            launch.ArgumentList.Add(entryAssembly);launch.ArgumentList.Add("--route-helper");launch.ArgumentList.Add(name);launch.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
            // UAC is intentionally not bypassed. No phone/key/group lifetime starts until the operator approves it.
            Process helper=await Task.Run(()=>Process.Start(launch)??throw new IOException("Elevation did not create a route helper."));
            await pipe.WaitForConnectionAsync(token);
            if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out uint client)||client!=helper.Id)throw new InvalidDataException("The route helper pipe client is not the launched process.");
            var broker=new PrivilegedP2pRouteBroker(pipe,helper);broker.last=await Read(pipe,token);
            if(broker.last.Action!="hello"||!broker.last.Administrator)throw new UnauthorizedAccessException("The helper did not obtain an administrator token.");return broker;
        }
        catch{pipe.Dispose();throw;}
    }
    public async Task ApplyAsync(AssignedP2pSource source,IPAddress authenticatedPeer,IReadOnlyList<IPAddress> targets,CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);if(Interlocked.Exchange(ref applied,1)!=0)throw new InvalidOperationException("A route broker accepts only one lease.");
        try
        {
            await Write(pipe,new(){Action="apply",InterfaceId=source.InterfaceId.ToString("D"),Source=source.Address.ToString(),Peer=authenticatedPeer.ToString(),Targets=targets.Select(x=>x.ToString()).ToArray()},token);
            last=await Read(pipe,token);if(last.Action!="ready"||!last.Applied)throw new Win32Exception(last.Error==0?13:last.Error);
        }
        catch{broken=true;throw;}
    }
    public async Task AddHostRouteAsync(IPAddress destination,CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);if(applied!=1||broken)throw new InvalidOperationException("The privileged lease is not active.");
        TcpDirectProtocol.ValidateAddress(destination);
        try{await Write(pipe,new(){Action="add",Targets=new[]{destination.ToString()}},token);last=await Read(pipe,token);if(last.Action!="ready"||!last.Applied)throw new Win32Exception(last.Error==0?13:last.Error);}
        catch{broken=true;throw;}
    }
    public async Task PromoteIpv4Async(IReadOnlyList<IPAddress> phoneDns,CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);if(applied!=1||broken)throw new InvalidOperationException("The privileged lease is not active.");
        try{await Write(pipe,new(){Action="promote-ipv4",Dns=phoneDns.Select(x=>x.ToString()).ToArray()},token);last=await Read(pipe,token);if(last.Action!="ready"||!last.Applied)throw new Win32Exception(last.Error==0?13:last.Error);}
        catch{broken=true;throw;}
    }
    public async Task TestExclusiveDefaultAsync(IPAddress destination,CancellationToken token)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);TcpDirectProtocol.ValidateAddress(destination);
        try{await Write(pipe,new(){Action="test-exclusive-default",Targets=new[]{destination.ToString()}},token);last=await Read(pipe,token);if(last.Action!="ready"||!last.Applied)throw new Win32Exception(last.Error==0?13:last.Error);}
        catch{broken=true;throw;}
    }
    public async ValueTask DisposeAsync()
    {
        if(Interlocked.Exchange(ref disposed,1)!=0)return;
        try
        {
            if(!broken&&pipe.IsConnected){using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(45));await Write(pipe,new(){Action="stop"},timeout.Token);last=await Read(pipe,timeout.Token);cleanupReplyReceived=last.Action=="closed";}
        }
        catch{broken=true;}
        finally{pipe.Dispose();helper.Dispose();}
    }
    public static async Task<int> RunHelperAsync(string pipeName,int expectedParent)
    {
        if(!pipeName.StartsWith("HWCommShare.RouteLease.",StringComparison.Ordinal)||!Guid.TryParseExact(pipeName["HWCommShare.RouteLease.".Length..],"N",out _))throw new ArgumentException("Invalid owned route pipe.");
        using var timeout=new CancellationTokenSource();using var pipe=new NamedPipeClientStream(".",pipeName,PipeDirection.InOut,PipeOptions.Asynchronous);
        await pipe.ConnectAsync(15000,timeout.Token);
        if(!GetNamedPipeServerProcessId(pipe.SafePipeHandle,out uint server)||server!=expectedParent)throw new InvalidDataException("The route helper server is not its launcher.");
        bool admin=new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);await Write(pipe,new(){Action="hello",Administrator=admin},timeout.Token);if(!admin)return 5;
        OwnedP2pRouteLease? lease=null;OwnedP2pInternetLease? internet=null;
        try
        {
            var request=await Read(pipe,timeout.Token);if(request.Action=="stop")return 0;
            if(request.Action!="apply"||request.Targets is null||request.Targets.Length is <1 or >8)throw new InvalidDataException("Only one bounded host-route lease is allowed.");
            var source=AssignedP2pSource.FromCurrentInterface(Guid.Parse(request.InterfaceId??""),IPAddress.Parse(request.Source??""));
            lease=OwnedP2pRouteLease.Create(source,IPAddress.Parse(request.Peer??""),request.Targets.Select(IPAddress.Parse).ToArray());
            await Write(pipe,new(){Action="ready",Administrator=true,Applied=true,Lease=JsonSerializer.SerializeToElement(lease.Metadata())},timeout.Token);
            while(true)
            {
                var next=await Read(pipe,timeout.Token);if(next.Action=="stop")break;
                if(next.Action=="add"&&next.Targets?.Length==1)
                {lease.AddHostRoute(IPAddress.Parse(next.Targets[0]));await Write(pipe,new(){Action="ready",Administrator=true,Applied=true,Lease=JsonSerializer.SerializeToElement(lease.Metadata())},timeout.Token);}
                else if(next.Action=="promote-ipv4"&&next.Dns is {Length:>=1 and <=4}&&internet is null)
                {
                    var dns=next.Dns.Select(IPAddress.Parse).ToArray();foreach(var address in dns)lease.AddHostRoute(address);
                    internet=OwnedP2pInternetLease.Create(source,IPAddress.Parse(request.Peer??""),dns);
                    await Write(pipe,new(){Action="ready",Administrator=true,Applied=true,Lease=JsonSerializer.SerializeToElement(new{hosts=lease.Metadata(),internet=internet.Metadata()})},timeout.Token);
                }
                else if(next.Action=="test-exclusive-default"&&next.Targets?.Length==1&&internet is not null)
                {internet.TestExclusiveDefault(IPAddress.Parse(next.Targets[0]));await Write(pipe,new(){Action="ready",Administrator=true,Applied=true,Lease=JsonSerializer.SerializeToElement(new{hosts=lease.Metadata(),internet=internet.Metadata()})},timeout.Token);}
                else throw new InvalidDataException("Unsupported or repeated owned route operation.");
            }
        }
        catch(Exception e)
        {
            try{using var report=new CancellationTokenSource(TimeSpan.FromSeconds(2));await Write(pipe,new(){Action="ready",Administrator=true,Applied=false,Error=e is Win32Exception native?native.NativeErrorCode:13},report.Token);}catch{}
        }
        finally
        {
            internet?.Dispose();lease?.Dispose();try{using var report=new CancellationTokenSource(TimeSpan.FromSeconds(2));await Write(pipe,new(){Action="closed",Administrator=true,Applied=false,Lease=lease is null?null:JsonSerializer.SerializeToElement(new{hosts=lease.Metadata(),internet=internet?.Metadata()})},report.Token);}catch{}
        }
        return 0;
    }
    [DllImport("kernel32.dll",SetLastError=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)][DefaultDllImportSearchPaths(DllImportSearchPath.System32)]private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe,out uint pid);
}
