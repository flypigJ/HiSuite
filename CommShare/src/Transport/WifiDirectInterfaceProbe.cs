using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace HwCommShare.Independent;

public sealed record WifiDirectProbeResult(bool Success, bool RequestSent, bool ResponseReceived,
    bool PeerMacPresent, bool PeerIpv4Present, string Outcome, bool FullCommunicationSharingReady,
    IReadOnlyList<object> Events);

/// <summary>A bounded, read-only command30 query; does not advertise Wi-Fi capability, create a group or enable cellular sharing.</summary>
public static class WifiDirectInterfaceProbe
{
    public static async Task<WifiDirectProbeResult> RunAsync(ISessionProbeTransport transport, byte[] key, long authSeq,
        BrControl control, DateTimeOffset? referenceRetryAt, CancellationToken cancellationToken, string? captureDirectory = null)
    {
        var events = new List<object>(); var watch = Stopwatch.StartNew();
        bool sent = false; WifiDirectNegotiation.InterfaceInfo? info = null; string outcome = "P2pInterfaceResponseTimeout";
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<ConnectionFrame>? read = null;
        try
        {
            long seq = (BitConverter.ToInt64(RandomNumberGenerator.GetBytes(8)) & 0x3FFFFFFFFFFFFFFE) + 2;
            await transport.WriteFrameAsync(WifiDirectNegotiation.CreateInterfaceRequest(key, authSeq, seq, 0), TimeSpan.FromSeconds(3), lifetime.Token);
            sent = true; events.Add(new { kind="P2pInterfaceQuerySent", module=15, command=30 });
            while(watch.Elapsed < TimeSpan.FromSeconds(10) && events.Count < 64)
            {
                read ??= transport.ReadFrameAsync(TimeSpan.FromSeconds(12), lifetime.Token);
                var tick = Task.Delay(100, lifetime.Token);
                if(await Task.WhenAny(read, tick) != read)
                {
                    lifetime.Token.ThrowIfCancellationRequested();
                    if(referenceRetryAt is not null && DateTimeOffset.UtcNow >= referenceRetryAt)
                    {await transport.WriteFrameAsync(control.CreateReferenceRetry(),TimeSpan.FromSeconds(3),lifetime.Token);referenceRetryAt=null;}
                    continue;
                }
                var frame = await read; read=null;
                if(frame.Module==BrControl.Module)
                {
                    var c=control.Handle(frame); events.Add(new {kind="BrControl", method=c.Method, disposition=c.Disposition.ToString()});
                    if(c.Response is not null) await transport.WriteFrameAsync(c.Response,TimeSpan.FromSeconds(3),lifetime.Token);
                    if(c.Disposition==BrControlDisposition.ReferenceRetryRequired) referenceRetryAt=DateTimeOffset.UtcNow+BrControl.ReferenceRetryDelay;
                    if(c.Disposition is BrControlDisposition.Invalid or BrControlDisposition.Unsupported or BrControlDisposition.CloseRequested)
                    {outcome="BrControlStoppedP2pProbe";break;}
                    continue;
                }
                if(frame.Module != 14) {events.Add(new {kind="OtherModule",module=frame.Module,bytes=frame.Payload.Length});continue;}
                var head=SoftBusFrames.DecodeAuthentication(frame.Payload);
                if(head.DataType != WifiDirectNegotiation.ConnectionDataType || head.Module != WifiDirectNegotiation.P2pModule)
                {events.Add(new {kind="OtherAuthMessage",module=head.Module,dataType=head.DataType});continue;}
                events.Add(new { kind="InterfaceReplyEnvelope", sequenceNegative=frame.Sequence < 0, serverRole=(frame.Sequence & 1) == 1, lengthWithinBound=frame.Payload.Length <= WifiDirectNegotiation.MaximumJsonBytes + SoftBusSessionCipher.Overhead + SoftBusFrames.HeaderLength });
                byte[] json=WifiDirectNegotiation.Decrypt(frame,key,authSeq);
                try
                {
                    if(captureDirectory is not null)
                    {
                        string file="p2p-"+Guid.NewGuid().ToString("N")+"-private.json";
                        using var capture=new FileStream(Path.Combine(captureDirectory,file),FileMode.CreateNew,FileAccess.Write,FileShare.None);
                        capture.Write(json);
                        events.Add(new {kind="PrivateP2pResponseCaptured",file,bytes=json.Length});
                    }
                    info=WifiDirectNegotiation.ParseInterfaceResponse(json);
                    events.Add(new {kind="P2pInterfaceResponseVerified",elapsedMs=watch.ElapsedMilliseconds,metadata=info.Metadata()});
                    outcome="AuthenticatedP2pInterfaceQueryVerified"; break;
                }
                finally {CryptographicOperations.ZeroMemory(json);}
            }
        }
        catch(OperationCanceledException) when(!cancellationToken.IsCancellationRequested) {outcome="P2pInterfaceDeadline";}
        catch(Exception e) when(e is TimeoutException or EndOfStreamException or InvalidDataException or CryptographicException or JsonException or System.Net.Sockets.SocketException or InvalidOperationException)
        {outcome="P2pInterfaceProbeFailed";events.Add(new {kind="Failure",errorType=e.GetType().Name,hresult=e.HResult});}
        finally {lifetime.Cancel();if(read is not null) {try {await read;} catch {}}}
        return new(info is not null,sent,info is not null,info?.MacPresent==true,info?.Ipv4Present==true,outcome,false,events);
    }
}
