using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace HwCommShare.RawIp;

public sealed record RawTcpProbeResult(bool SynAckObserved,bool HostResetObserved,bool CleanupResetInjected,int FramesInjected,int FramesCaptured)
{
    public bool NativeTcpOwnershipNeedsIsolation=>HostResetObserved;
    public bool FullCommunicationSharingReady=>false;
    public int OutboundSocketSends=>0;
}

/// <summary>Tests raw TCP reachability and whether the host stack sends an unwanted RST. No TCP proxy.</summary>
public static class RawTcpProbe
{
    public static async Task<RawTcpProbeResult> RunAsync(VerifiedRawLink link,IPAddress destination,CancellationToken cancellation,
        Action<object>? observe=null,Action<string,byte[]>? observeFrame=null)
    {
        link.EnsureOwned();
        using var reserve=new Socket(AddressFamily.InterNetwork,SocketType.Stream,ProtocolType.Tcp){ExclusiveAddressUse=true};
        reserve.Bind(new IPEndPoint(link.Source,0));
        ushort port=checked((ushort)((IPEndPoint)reserve.LocalEndPoint!).Port);
        using var capture=NpcapSession.Open(link.InterfaceId,$"tcp and host {destination} and port {port}");
        uint sequence=System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(RandomNumberGenerator.GetBytes(4));
        byte[] syn=PacketCodec.TcpProbeFrame(link.OwnMac,link.PeerMac,link.Source,destination,port,sequence,0,2);
        int sent=0,received=0;bool synAck=false,hostReset=false,cleaned=false;uint serverSequence=0;
        using var budget=CancellationTokenSource.CreateLinkedTokenSource(cancellation);budget.CancelAfter(TimeSpan.FromSeconds(8));
        var watch=Stopwatch.StartNew();TimeSpan? receivedAt=null;
        try
        {
            while(watch.Elapsed<TimeSpan.FromSeconds(5))
            {
                budget.Token.ThrowIfCancellationRequested();link.EnsureOwned();
                if(!synAck&&sent<2&&watch.Elapsed>=TimeSpan.FromSeconds(sent))
                {capture.Send(syn);sent++;observeFrame?.Invoke("tcp-syn-tx",syn);}
                for(int i=0;i<64;i++)
                {
                    byte[]? frame=capture.Read();if(frame is null)break;received++;
                    if(received<=32)observeFrame?.Invoke("tcp-capture",frame);
                    var inbound=PacketCodec.MatchTcpTuple(frame,destination,link.Source,443,port);
                    if(inbound is {ChecksumValid:true}&&(inbound.Flags&0x12)==0x12&&inbound.Acknowledgment==unchecked(sequence+1))
                    {if(!synAck){synAck=true;receivedAt=watch.Elapsed;serverSequence=inbound.Sequence;observe?.Invoke(new{kind="RawTcpSynAckObserved"});}}
                    var outbound=PacketCodec.MatchTcpTuple(frame,link.Source,destination,port,443);
                    // Local NIC checksum offload may leave a placeholder in a captured outgoing RST.
                    if(outbound is not null&&(outbound.Flags&4)!=0&&outbound.Sequence==unchecked(sequence+1))
                    {hostReset=true;observe?.Invoke(new{kind="UnexpectedHostTcpResetObserved"});}
                }
                if(receivedAt is {} start&&watch.Elapsed-start>=TimeSpan.FromSeconds(1))break;
                await Task.Delay(10,budget.Token);
            }
        }
        finally
        {
            if(synAck&&!hostReset)
            {
                try
                {
                    link.EnsureOwned();byte[] reset=PacketCodec.TcpProbeFrame(link.OwnMac,link.PeerMac,link.Source,destination,port,unchecked(sequence+1),unchecked(serverSequence+1),0x14);
                    capture.Send(reset);sent++;cleaned=true;observeFrame?.Invoke("tcp-cleanup-rst-tx",reset);
                }
                catch(OperationCanceledException){}
            }
        }
        return new(synAck,hostReset,cleaned,sent,received);
    }
}
