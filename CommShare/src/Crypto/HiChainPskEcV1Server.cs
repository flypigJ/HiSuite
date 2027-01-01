using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace HwCommShare.Independent.Protocol;

/// <summary>Server half of the existing paired-device PSK + EC-PAKE-v1 exchange. Never creates or edits a trust binding.</summary>
public sealed class HiChainPskEcV1Server : IDisposable
{
    private readonly byte[] ownAuthId, peerAuthId;
    private readonly string groupId;
    private byte[] psk, ephemeral=[],salt=[],challenge=[];
    private int state,keyLength;
    public bool PeerProofVerified => state==2;
    public sealed record VerifiedReply(byte[] Confirm,byte[] SessionKey);
    public HiChainPskEcV1Server(ReadOnlySpan<byte> ownSeed,ReadOnlySpan<byte> peerPublicKey,
        ReadOnlySpan<byte> ownAuthId,ReadOnlySpan<byte> peerAuthId,string groupId)
    {
        if(ownAuthId.Length is <1 or >256 || peerAuthId.Length is <1 or >256 || ownAuthId.SequenceEqual(peerAuthId))throw new ArgumentException("Invalid paired identities.");
        ArgumentException.ThrowIfNullOrWhiteSpace(groupId);
        this.ownAuthId=ownAuthId.ToArray();this.peerAuthId=peerAuthId.ToArray();this.groupId=groupId;
        psk=HiChainPskEcV1Client.DerivePairedPsk(ownSeed,peerPublicKey);
    }
    private readonly HashSet<string> alternatives = new(StringComparer.Ordinal);
    private bool declinedAccount;

    // deviceauth includes only the NEXT candidate in "alternative". Decline
    // unsupported groups without ever using an offered ID as a credential.
    public byte[]? DeclineUnsupportedGroup(JsonElement root)
    {
        int form = root.GetProperty("authForm").GetInt32();
        string? offered = null;
        if (form == 1)
        {
            Require(0);
            int step = root.TryGetProperty("step", out var stepProp) && stepProp.TryGetInt32(out int parsedStep) ? parsedStep : -1;
            if (declinedAccount || alternatives.Count != 0 || (step != 0 && step != 0x0030))
                throw new InvalidDataException("Unexpected account authentication step.");
            declinedAccount = true;
        }
        else if (form == 0 && root.GetProperty("message").GetInt32() == 0x11)
        {
            Require(0);
            var payload = root.GetProperty("payload");
            offered = payload.GetProperty("serviceType").GetString();
            if (offered == groupId) return null;
            if (!ValidGroup(offered) || payload.TryGetProperty("errorCode", out _))
                throw new InvalidDataException("Invalid paired group request.");
        }
        else return null;

        string? next = root.TryGetProperty("alternative", out var alternative) ? alternative.GetString() : null;
        if (!ValidGroup(next) || next == offered || !alternatives.Add(next!))
            throw new PairedGroupUnavailableException();

        // Identical-account errors carry a step. Unrelated-device errors do not.
        var reply = new Dictionary<string, object>
        {
            ["authForm"] = form, ["message"] = 0x8080, ["groupErrorMsg"] = 0x8080,
            ["payload"] = new { version = new { minVersion = "1.0.0", currentVersion = "1.0.0" }, errorCode = -1 }
        };
        if (form == 1) reply["step"] = 0x8080;
        return Encoding.UTF8.GetBytes(JsonSerializer.Serialize(reply) + "\0");

        static bool ValidGroup(string? value) => !string.IsNullOrWhiteSpace(value) && value.Length <= 512 && !value.Contains('\0');
    }

    public sealed class PairedGroupUnavailableException() : NotSupportedException("No further paired group available.");
    public byte[] ProcessClientRequest(JsonElement root)
    {
        byte[] nonce=[],temp=[],ascii=[],secret=[];
        try
        {
            Require(0);var p=Validate(root,0x11);
            keyLength=p.GetProperty("keyLength").GetInt32();
            if(p.GetProperty("serviceType").GetString()!=groupId || p.GetProperty("pkgName").GetString()!=HiChainPakeV1Client.GroupSession ||
                p.GetProperty("operationCode").GetInt32()!=2 || keyLength is not (16 or 32) ||
                p.GetProperty("peerUserType").GetInt32()!=0 || !CryptographicOperations.FixedTimeEquals(Hex(p,"peerAuthId"),peerAuthId))
                throw new CryptographicException("Request is not bound to the existing paired identity and group.");
            salt=RandomNumberGenerator.GetBytes(16);nonce=RandomNumberGenerator.GetBytes(32);challenge=RandomNumberGenerator.GetBytes(16);
            temp=Kdf(psk,nonce,"hichain_tmp_auth_enc_key",32);CryptographicOperations.ZeroMemory(psk);psk=[];
            ascii=new byte[64];ReadOnlySpan<byte> digits="0123456789abcdef"u8;
            for(int i=0;i<32;i++){ascii[2*i]=digits[temp[i]>>4];ascii[2*i+1]=digits[temp[i]&15];}
            secret=Kdf(ascii,salt,"hichain_speke_base_info",32);ephemeral=HiChainEcMath.NewEphemeralPrivate();
            byte[] epk=HiChainEcMath.Agree(ephemeral,HiChainEcMath.HashToPoint(secret));
            state=1;
            return Wrap(0x8011,new(){["salt"]=Convert.ToHexString(salt),["nonce"]=Convert.ToHexString(nonce),
                ["challenge"]=Convert.ToHexString(challenge),["epk"]=Convert.ToHexString(epk),["peerAuthId"]=Convert.ToHexString(ownAuthId),["peerUserType"]=0});
        }
        catch{Dispose();throw;}
        finally{foreach(var b in new[]{nonce,temp,ascii,secret})CryptographicOperations.ZeroMemory(b);}
    }
    public VerifiedReply ProcessClientConfirm(JsonElement root)
    {
        byte[] shared=[],union=[],hmac=[],clientChallenge=[],proof=[],expected=[],key=[];
        try
        {
            Require(1);var p=Validate(root,0x12);
            clientChallenge=Hex(p,"challenge",16);proof=Hex(p,"kcfData",32);
            shared=HiChainEcMath.Agree(ephemeral,Hex(p,"epk",32));union=Kdf(shared,salt,"hichain_speke_sessionkey_info",48);hmac=union[16..];
            expected=HMACSHA256.HashData(hmac,clientChallenge.Concat(challenge).ToArray());
            if(!CryptographicOperations.FixedTimeEquals(expected,proof))throw new CryptographicException("Paired client proof verification failed.");
            byte[] confirmProof=HMACSHA256.HashData(hmac,challenge.Concat(clientChallenge).ToArray());
            byte[] secret=union[..16];
            try{key=Kdf(secret,salt,"hichain_return_key",keyLength);}finally{CryptographicOperations.ZeroMemory(secret);}
            byte[] response;
            try{response=Wrap(0x8012,new(){["kcfData"]=Convert.ToHexString(confirmProof)});}finally{CryptographicOperations.ZeroMemory(confirmProof);}
            Erase();state=2;return new(response,key);
        }
        catch{CryptographicOperations.ZeroMemory(key);Dispose();throw;}
        finally{foreach(var b in new[]{shared,union,hmac,clientChallenge,proof,expected})CryptographicOperations.ZeroMemory(b);}
    }
    private static JsonElement Validate(JsonElement root,int message)
    {
        if(root.GetProperty("message").GetInt32()!=message || root.GetProperty("authForm").GetInt32()!=0)throw new InvalidDataException("Unexpected paired authentication message.");
        var p=root.GetProperty("payload");
        if(p.TryGetProperty("errorCode",out _))throw new InvalidDataException("Peer rejected paired authentication.");
        var versions=p.GetProperty("version");
        if(versions.GetProperty("minVersion").GetString()!="1.0.0")throw new NotSupportedException("Unsupported minimum paired authentication version.");
        string? version=versions.GetProperty("currentVersion").GetString();
        // das_version_util.c: third version component is an algorithm mask; 26 adds ISO to EC/PSK(10).
        // Select only implemented EC/PSK(10), and require the confirm to carry that negotiated version.
        if(version!=HiChainPskEcV1Client.ProtocolVersion && !(message==0x11 && version=="2.0.26"))
            throw new NotSupportedException("Unsupported paired authentication version.");
        return p;
    }
    private static byte[] Wrap(int message,Dictionary<string,object> payload)
    {
        payload["version"]=new{minVersion="1.0.0",currentVersion=HiChainPskEcV1Client.ProtocolVersion};
        byte[] data=JsonSerializer.SerializeToUtf8Bytes(new{message,authForm=0,payload});byte[] terminated=new byte[data.Length+1];data.CopyTo(terminated,0);return terminated;
    }
    private static byte[] Hex(JsonElement p,string key,int size=-1)
    {
        string text=p.GetProperty(key).GetString()??throw new InvalidDataException("Missing hex field.");
        if(text.Length>1024 || text.Length%2!=0)throw new InvalidDataException("Invalid hex field length.");
        byte[] b=Convert.FromHexString(text);if(size>=0 && b.Length!=size)throw new InvalidDataException("Invalid field length.");return b;
    }
    private static byte[] Kdf(byte[] key,byte[] salt,string info,int length)=>HKDF.DeriveKey(HashAlgorithmName.SHA256,key,length,salt,Encoding.ASCII.GetBytes(info));
    private void Require(int expected){if(state!=expected)throw new InvalidOperationException("Paired authentication state mismatch.");}
    private void Erase(){foreach(var b in new[]{psk,ephemeral,salt,challenge})CryptographicOperations.ZeroMemory(b);}
    public void Dispose(){Erase();state=99;}
}
