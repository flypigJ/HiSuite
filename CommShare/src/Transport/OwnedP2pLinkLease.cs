using System.Text.Json;

namespace HwCommShare.Independent;

/// <summary>Retains the existing owned local link lifetime for its authenticated peer; it never creates a group or fakes a link.</summary>
public sealed class OwnedP2pLinkLease : IDisposable
{
    private readonly P2pAuthenticatedContext peer;private readonly string ownMac,peerMac;private readonly Func<bool> ownedLinkAlive;
    private int disposed,remoteUse;
    public OwnedP2pLinkLease(P2pAuthenticatedContext peer,string actualLocalMac,Func<bool> ownedLinkAlive)
    {
        if(!Mac(actualLocalMac)||!Mac(peer.PeerP2pMac??""))throw new InvalidDataException("Owned link and authenticated peer MACs are required.");
        this.peer=peer;ownMac=actualLocalMac.ToLowerInvariant();peerMac=peer.PeerP2pMac!.ToLowerInvariant();this.ownedLinkAlive=ownedLinkAlive;EnsureOwned();
    }
    public bool RemoteUseRetained=>Volatile.Read(ref disposed)==0&&Volatile.Read(ref remoteUse)==1&&ownedLinkAlive();
    private static bool Mac(string value)=>value.Length==17&&value.Split(':').All(x=>x.Length==2&&x.All(char.IsAsciiHexDigit))&&value!="00:00:00:00:00:00"&&!value.Equals("FF:FF:FF:FF:FF:FF",StringComparison.OrdinalIgnoreCase);
    private void EnsureOwned()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed)!=0,this);
        _=peer.Key;if(!ownedLinkAlive())throw new InvalidOperationException("The owned link is no longer live.");
    }
    internal bool TryHandle(JsonElement message, out byte[]? reply)
    {
        reply = null;
        if (Volatile.Read(ref disposed) != 0 || !ownedLinkAlive() ||
            !message.TryGetProperty("KEY_MAC", out var mac) || mac.ValueKind != JsonValueKind.String ||
            !string.Equals(mac.GetString(), peerMac, StringComparison.OrdinalIgnoreCase)) return false;
        _ = peer.Key;
        int command=message.GetProperty("KEY_COMMAND_TYPE").GetInt32();
        if(command==12)
        {
            // Windows keeps this group or station association strongly owned until every application session stops.
            // Repeated retains are idempotent; we do not call an unrelated OS group or drop the base owner.
            Volatile.Write(ref remoteUse,1);
            reply = JsonSerializer.SerializeToUtf8Bytes(new{KEY_COMMAND_TYPE=19,KEY_RESULT=0,KEY_MAC=ownMac});
            return true;
        }
        if(command==5){Volatile.Write(ref remoteUse,0);return true;}
        throw new NotSupportedException("Unsupported owned-link lease operation.");
    }
    public void Dispose(){Interlocked.Exchange(ref disposed,1);Volatile.Write(ref remoteUse,0);}
}
