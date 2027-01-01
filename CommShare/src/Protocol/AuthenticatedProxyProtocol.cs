using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HwCommShare.Independent.Protocol;

// OpenHarmony APP_TYPE_NORMAL: authenticated control and separately encrypted SDK data.
// No channel capabilities beyond the legacy base format are advertised.
public static class AuthenticatedProxyProtocol
{
    public const string AutoHandshakeSession = "com.huawei.boosterd.autohandshake";
    public const string SignalSession = "com.huawei.boosterd.signal";
    // BusinessType and SessionPktType are different native enums.
    public const int MessageBusinessType = 1;
    public const int ByteBusinessType = 2;
    public const int LocalApplicationMtu = 65535;
    private const int SliceSize = 4096;
    private const int MaximumBusinessLength = 1024 * 1024;
    public sealed record IncomingHandshake(short PeerChannelId, string Identity, string SourceSession,
        string TargetSession, byte[] SessionKey32, int Mtu, int BusinessType, int TransFlags)
    {
        public int AdvertisedMtu { get; init; }
    }
    public sealed record BusinessPacket(int Sequence, int Flags, byte[] Payload);

    public static byte[] CreateHandshake(short localId, string identity, string ownUuid, string ownPackage,
        string sourceSession, string targetSession, ReadOnlySpan<byte> appSessionKey32,
        ReadOnlySpan<byte> authKey, long authSeq, int pid, int uid, int businessType = 1)
    {
        CheckIdentity(identity); CheckString(ownUuid); CheckString(ownPackage);
        CheckString(sourceSession); CheckString(targetSession); CheckKey(appSessionKey32);
        if (localId < 0 || businessType is not (MessageBusinessType or ByteBusinessType)) throw new ArgumentException("Invalid channel or business type.");
        var fields = NormalFields(ownUuid, ownPackage, pid, uid);
        fields["TYPE"] = 1; fields["IDENTITY"] = identity;
        fields["SRC_BUS_NAME"] = sourceSession; fields["DST_BUS_NAME"] = targetSession;
        fields["API_VERSION"] = 2; fields["GROUP_ID"] = "";
        fields["SESSION_KEY"] = Convert.ToBase64String(appSessionKey32);
        fields["BUSINESS_TYPE"] = businessType; fields["TRANS_FLAGS"] = 0;
        fields["MY_HANDLE_ID"] = -1; fields["PEER_HANDLE_ID"] = -1;
        fields["ACCOUNT_ID"] = "";
        fields["SOURCE_ACL_TOKEN_ID"] = 0; fields["SOURCE_ACL_EXTRA_INFO"] = "";
        fields["CALLING_TOKEN_ID"] = 0;
        return EncryptControl(1, 0x11, localId, -1, fields, authKey, authSeq);
    }

    public static JsonDocument DecryptControl(DeviceManagerProtocol.Packet packet, ReadOnlySpan<byte> authKey, long authSeq)
    {
        // The server-side bit identifies which prior AuthManager owns the key. It is not CS_MODE.
        if (packet.Type is < 1 or > 5 || (packet.Cipher & 1) == 0 || (packet.Cipher & ~0x13) != 0 || packet.Reserved != 0)
            throw new InvalidDataException("Unsupported authenticated proxy control header.");
        if (packet.Type != 1 && (packet.Cipher & 0x10) != 0)
            throw new InvalidDataException("CS_MODE is only valid on a handshake.");
        var plain = AuthDecrypt(authKey, authSeq, packet.Payload);
        try
        {
            if (plain.Length < 2 || plain[^1] != 0) throw new InvalidDataException("Control JSON must end in NUL.");
            var reader = new Utf8JsonReader(plain.AsSpan(0, plain.Length - 1));
            var document = JsonDocument.ParseValue(ref reader);
            try
            {
                if (reader.Read() || document.RootElement.ValueKind != JsonValueKind.Object)
                    throw new InvalidDataException("Expected exactly one control JSON object.");
                var fields = new HashSet<string>(StringComparer.Ordinal);
                foreach (var field in document.RootElement.EnumerateObject())
                    if (!fields.Add(field.Name)) throw new InvalidDataException("Duplicate control JSON field.");
                return document;
            }
            catch { document.Dispose(); throw; }
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }

    public static short ValidateHandshakeAck(DeviceManagerProtocol.Packet packet, JsonElement json,
        short localId, string identity, string peerUuid)
    {
        if (packet.Type != 2 || packet.ReceiverChannelId != localId || packet.SenderChannelId < 0)
            throw new InvalidDataException("Handshake ACK channel direction mismatch.");
        if (TryGetHandshakeError(json, out var errorCode))
        {
            var exception = new InvalidDataException($"Peer rejected normal session: {errorCode}.");
            exception.Data["PeerErrorCode"] = errorCode;
            throw exception;
        }
        if (GetString(json,"IDENTITY") != identity || GetString(json,"DEVICE_ID") != peerUuid)
            throw new InvalidDataException("Handshake ACK identity/UUID mismatch.");
        if (GetInt(json,"TRANS_CAPABILITY",0) != 0)
            throw new NotSupportedException("Peer selected an unadvertised channel capability.");
        CheckCipherOptions(json);
        if (GetInt(json,"FIRST_DATA_SIZE",0) != 0) throw new NotSupportedException("Handshake fast data is not implemented.");
        return packet.SenderChannelId;
    }

    // Safe structured diagnostic; never includes keys, session contents or peer identifiers.
    public static bool TryGetHandshakeError(JsonElement json, out int errorCode)
    {
        errorCode = 0;
        if (!json.TryGetProperty("ERR_CODE", out var error) && !json.TryGetProperty("ERROR_CODE", out error)) return false;
        if (!error.TryGetInt32(out errorCode)) throw new InvalidDataException("Malformed peer session error code.");
        return true;
    }

    public static IncomingHandshake ParseIncomingHandshake(DeviceManagerProtocol.Packet packet, JsonElement json,
        string peerUuid, string expectedLocalSession)
    {
        if (packet.Type != 1 || packet.ReceiverChannelId != -1 || packet.SenderChannelId < 0 || (packet.Cipher & 0x10) == 0)
            throw new InvalidDataException("Unexpected incoming handshake header.");
        if (GetInt(json,"TYPE",-1) != 1 || GetString(json,"DEVICE_ID") != peerUuid ||
            GetString(json,"DST_BUS_NAME") != expectedLocalSession)
            throw new InvalidDataException("Unexpected incoming session, type or authenticated peer UUID.");
        var identity=GetString(json,"IDENTITY"); CheckIdentity(identity);
        CheckCipherOptions(json);
        if (GetInt(json,"FIRST_DATA_SIZE",0) != 0) throw new NotSupportedException("Incoming fast data is not implemented.");
        // Capabilities are intersected with our zero capability set in the ACK.
        var key=Convert.FromBase64String(GetString(json,"SESSION_KEY"));
        try
        {
            CheckKey(key);
            var business=GetInt(json,"BUSINESS_TYPE",12);
            if (business is not (MessageBusinessType or ByteBusinessType)) throw new NotSupportedException("Only byte/message sessions are implemented.");
            // This field is a peer capability, not an allocation request. Official BYTE
            // default is4MiB; TransProxyFillDataConfig negotiates MIN(local,peer).
            // Zero/absent uses the receiver's legacy local default.
            var advertisedMtu=GetInt(json,"MTU_SIZE",0);
            if (advertisedMtu < 0)
            {
                var error=new InvalidDataException("Invalid negative application MTU.");
                error.Data["ProxyValidationReason"]="NegativeApplicationMtu";
                throw error;
            }
            var mtu=advertisedMtu==0?LocalApplicationMtu:Math.Min(advertisedMtu,LocalApplicationMtu);
            return new(packet.SenderChannelId,identity,GetString(json,"SRC_BUS_NAME"),expectedLocalSession,key,mtu,business,GetInt(json,"TRANS_FLAGS",0))
                { AdvertisedMtu=advertisedMtu };
        }
        catch { CryptographicOperations.ZeroMemory(key); throw; }
    }

    public static byte[] CreateHandshakeAck(short localId, IncomingHandshake incoming, string ownUuid, string ownPackage,
        int pid, ReadOnlySpan<byte> authKey, long authSeq, int uid)
    {
        if (localId < 0) throw new ArgumentOutOfRangeException(nameof(localId));
        var fields=NormalFields(ownUuid,ownPackage,pid,uid);
        fields["IDENTITY"]=incoming.Identity; fields["MTU_SIZE"]=Math.Min(incoming.Mtu,LocalApplicationMtu);
        fields["SRC_BUS_NAME"]=incoming.TargetSession; fields["DST_BUS_NAME"]=incoming.SourceSession;
        fields["MY_HANDLE_ID"]=-1;
        return EncryptControl(2,1,localId,incoming.PeerChannelId,fields,authKey,authSeq);
    }

    public static byte[] CreateControl(byte type, short localId, short remoteId, string identity,
        ReadOnlySpan<byte> authKey, long authSeq)
    {
        if (type is < 3 or > 5 || localId < 0 || remoteId < 0) throw new ArgumentException("Invalid proxy control.");
        CheckIdentity(identity);
        return EncryptControl(type,1,localId,remoteId,new() { ["IDENTITY"]=identity },authKey,authSeq);
    }

    private static Dictionary<string,object> NormalFields(string uuid,string package,int pid,int uid)
    {
        CheckString(uuid); CheckString(package);
        // GetJsonObjectNumberItem (not its Signed variant) rejects negative UID/PID.
        // UID is the caller-supplied local Windows SID RID mapping, never a phone UID.
        if (uid < 0 || pid <= 0) throw new ArgumentOutOfRangeException(nameof(uid), "Normal proxy UID must be nonnegative and PID must be positive.");
        return new() { ["DEVICE_ID"]=uuid,["PKG_NAME"]=package,["UID"]=uid,["PID"]=pid,
            ["MTU_SIZE"]=65535,["TRANS_CAPABILITY"]=0,["HAS_PRIORITY"]=true,
            ["ENCRYPT"]=1,["ALGORITHM"]=0,["CRC"]=1,["FIRST_DATA_SIZE"]=0 };
    }

    private static byte[] EncryptControl(byte type,byte cipher,short localId,short remoteId,
        Dictionary<string,object> fields,ReadOnlySpan<byte> authKey,long authSeq)
    {
        var json=JsonSerializer.SerializeToUtf8Bytes(fields); var plain=new byte[json.Length+1]; json.CopyTo(plain,0);
        try { return Frame(type,cipher,localId,remoteId,AuthEncrypt(authKey,authSeq,plain)); }
        finally { CryptographicOperations.ZeroMemory(json); CryptographicOperations.ZeroMemory(plain); }
    }

    // AuthEncrypt format = uint32 keyIndex LE || IV12 || ciphertext || GCMtag16, no AAD.
    private static byte[] AuthEncrypt(ReadOnlySpan<byte> key,long authSeq,ReadOnlySpan<byte> plain)
    {
        CheckKey(key); var result=new byte[plain.Length+32];
        BinaryPrimitives.WriteUInt32LittleEndian(result,unchecked((uint)authSeq));
        EncryptGcm(key,unchecked((int)authSeq),plain).CopyTo(result,4); return result;
    }
    private static byte[] AuthDecrypt(ReadOnlySpan<byte> key,long authSeq,ReadOnlySpan<byte> data)
    {
        if (data.Length<=32 || BinaryPrimitives.ReadUInt32LittleEndian(data)!=unchecked((uint)authSeq))
            throw new InvalidDataException("Auth control envelope key index mismatch or invalid length.");
        return DecryptGcm(key,data[4..]);
    }
    private static byte[] EncryptGcm(ReadOnlySpan<byte> key,int seq,ReadOnlySpan<byte> plain)
    {
        CheckKey(key); var data=new byte[plain.Length+28]; RandomNumberGenerator.Fill(data.AsSpan(0,12));
        BinaryPrimitives.WriteInt32LittleEndian(data,seq);
        using var aes=new AesGcm(key,16); aes.Encrypt(data.AsSpan(0,12),plain,data.AsSpan(12,plain.Length),data.AsSpan(12+plain.Length,16)); return data;
    }
    private static byte[] DecryptGcm(ReadOnlySpan<byte> key,ReadOnlySpan<byte> data)
    {
        CheckKey(key); if(data.Length<=28) throw new InvalidDataException("Truncated session GCM envelope.");
        var plain=new byte[data.Length-28];
        try { using var aes=new AesGcm(key,16); aes.Decrypt(data[..12],data.Slice(12,plain.Length),data[^16..],plain); return plain; }
        catch { CryptographicOperations.ZeroMemory(plain); throw; }
    }

    public static byte[][] CreateBusinessFrames(short localId,short remoteId,ReadOnlySpan<byte> appKey32,
        int sequence,int flags,ReadOnlySpan<byte> payload)
    {
        if(localId<0 || remoteId<0 || payload.Length is <1 or >MaximumBusinessLength || flags is <0 or >2)
            throw new ArgumentException("Unsupported business packet.");
        var encrypted=EncryptGcm(appKey32,sequence,payload); var packet=new byte[16+encrypted.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(packet,0xBABEFACE);
        BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(4),sequence);
        BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(8),flags);
        BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(12),encrypted.Length); encrypted.CopyTo(packet,16);
        var count=(packet.Length+SliceSize-1)/SliceSize; var frames=new byte[count][];
        for(int i=0;i<count;i++)
        {
            var length=Math.Min(SliceSize,packet.Length-i*SliceSize); var slice=new byte[16+length];
            BinaryPrimitives.WriteInt32LittleEndian(slice,flags==0?1:0);
            BinaryPrimitives.WriteInt32LittleEndian(slice.AsSpan(4),count); BinaryPrimitives.WriteInt32LittleEndian(slice.AsSpan(8),i);
            packet.AsSpan(i*SliceSize,length).CopyTo(slice.AsSpan(16)); frames[i]=Frame(0,0,localId,remoteId,slice);
        }
        return frames;
    }

    public sealed class BusinessAssembler : IDisposable
    {
        private readonly short localId,remoteId;
        private readonly byte[] key;
        private readonly Dictionary<int,Assembly> pending=new();
        private bool disposed;
        private sealed class Assembly { public int Count,Next; public DateTime Started=DateTime.UtcNow; public MemoryStream Buffer=new(); }
        public BusinessAssembler(short localId,short remoteId,ReadOnlySpan<byte> appKey32)
        { CheckKey(appKey32); this.localId=localId; this.remoteId=remoteId; key=appKey32.ToArray(); }
        public BusinessPacket? Accept(DeviceManagerProtocol.Packet packet)
        {
            if(disposed) throw new ObjectDisposedException(nameof(BusinessAssembler));
            if(packet.Type!=0 || packet.Cipher!=0 || packet.SenderChannelId!=remoteId || packet.ReceiverChannelId!=localId || packet.Reserved!=0)
                throw new InvalidDataException("Business proxy header/channel mismatch.");
            var data=packet.Payload.AsSpan();
            if(data.Length<=16 || data.Length>16+SliceSize) throw new InvalidDataException("Invalid SDK slice length.");
            int priority=BinaryPrimitives.ReadInt32LittleEndian(data),count=BinaryPrimitives.ReadInt32LittleEndian(data[4..]),index=BinaryPrimitives.ReadInt32LittleEndian(data[8..]);
            if(priority is <0 or >1 || count<1 || count>257 || index<0 || index>=count || BinaryPrimitives.ReadInt32LittleEndian(data[12..])!=0)
                throw new InvalidDataException("Unsupported SDK slice header.");
            if(index<count-1 && data.Length!=16+SliceSize) throw new InvalidDataException("Short non-final SDK slice.");
            if(index==0)
            {
                if(pending.ContainsKey(priority)) throw new InvalidDataException("Overlapping business packets.");
                pending.Add(priority,new() { Count=count });
            }
            if(!pending.TryGetValue(priority,out var assembly) || assembly.Count!=count || assembly.Next!=index || DateTime.UtcNow-assembly.Started>TimeSpan.FromSeconds(30))
                throw new InvalidDataException("Missing, reordered or expired business slice.");
            assembly.Buffer.Write(data[16..]); assembly.Next++;
            if(assembly.Buffer.Length>MaximumBusinessLength+44) throw new InvalidDataException("Business packet too large.");
            if(index!=count-1) return null;
            pending.Remove(priority); var complete=assembly.Buffer.ToArray(); assembly.Buffer.Dispose();
            if(complete.Length<45 || BinaryPrimitives.ReadUInt32LittleEndian(complete)!=0xBABEFACE ||
                BinaryPrimitives.ReadInt32LittleEndian(complete.AsSpan(12))!=complete.Length-16)
                throw new InvalidDataException("Invalid SDK packet header.");
            int seq=BinaryPrimitives.ReadInt32LittleEndian(complete.AsSpan(4)),flags=BinaryPrimitives.ReadInt32LittleEndian(complete.AsSpan(8));
            if(flags is <0 or >2 || (flags==0?1:0)!=priority) throw new NotSupportedException("Unsupported business packet flag or priority.");
            // Caller owns sequence replay detection and may ACK a valid retransmission.
            var plain=DecryptGcm(key,complete.AsSpan(16));
            return new(seq,flags,plain);
        }
        public void Dispose() { disposed=true; CryptographicOperations.ZeroMemory(key); foreach(var entry in pending.Values) entry.Buffer.Dispose(); pending.Clear(); }
    }

    private static byte[] Frame(byte type,byte cipher,short local,short remote,ReadOnlySpan<byte> payload)
    {
        var data=new byte[8+payload.Length]; data[0]=(byte)(0x10|type); data[1]=cipher;
        BinaryPrimitives.WriteInt16BigEndian(data.AsSpan(2),local); BinaryPrimitives.WriteInt16BigEndian(data.AsSpan(4),remote); payload.CopyTo(data.AsSpan(8)); return data;
    }
    private static void CheckCipherOptions(JsonElement root)
    { if(GetInt(root,"ALGORITHM",0)!=0 || GetInt(root,"ENCRYPT",1)!=1) throw new NotSupportedException("Only AES-GCM-256 sessions are implemented."); }
    private static void CheckKey(ReadOnlySpan<byte> key) { if(key.Length!=32) throw new ArgumentException("A 32-byte authenticated/application key is required."); }
    private static void CheckIdentity(string identity) { if(identity.Length!=32 || identity.Contains('\0')) throw new ArgumentException("Expected 32-character channel identity."); }
    private static void CheckString(string text) { if(string.IsNullOrWhiteSpace(text) || text.Contains('\0') || Encoding.UTF8.GetByteCount(text)>=256) throw new ArgumentException("Invalid native string field."); }
    private static string GetString(JsonElement root,string name) => root.GetProperty(name).GetString() ?? throw new InvalidDataException("Missing string field.");
    private static int GetInt(JsonElement root,string name,int fallback) => root.TryGetProperty(name,out var value)?value.GetInt32():fallback;
}
