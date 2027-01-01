using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HwCommShare.Independent;

/// <summary>Legacy SDK TCP data: 16-byte header and AES-256-GCM nonce/cipher/tag (no auth-key index).</summary>
public static class TcpDirectDataCodec
{
    public const int HeaderLength=16,Overhead=28,MaximumPayload=65535;
    public sealed record Packet(int Sequence,int Flag,byte[] Payload);
    private static int Length(ReadOnlySpan<byte> header)
    {
        if(header.Length!=HeaderLength||BinaryPrimitives.ReadUInt32LittleEndian(header)!=SoftBusFrames.Magic)throw new InvalidDataException("Invalid TCP data header.");
        int flag=BinaryPrimitives.ReadInt32LittleEndian(header[8..]);int length=BinaryPrimitives.ReadInt32LittleEndian(header[12..]);
        if(flag is <0 or >2||length<=Overhead||length>MaximumPayload+Overhead)throw new InvalidDataException("Unsupported TCP data flag or length.");
        return length;
    }
    public static byte[] Encode(ReadOnlySpan<byte> key,int sequence,int flag,ReadOnlySpan<byte> payload)
    {
        if(key.Length!=32||flag is <0 or >2||payload.IsEmpty||payload.Length>MaximumPayload||(flag==1&&payload.Length!=4))throw new ArgumentException("Invalid legacy TCP data.");
        var result=new byte[HeaderLength+payload.Length+Overhead];BinaryPrimitives.WriteUInt32LittleEndian(result,SoftBusFrames.Magic);
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(4),sequence);BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(8),flag);BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(12),payload.Length+Overhead);
        var nonce=result.AsSpan(HeaderLength,12);RandomNumberGenerator.Fill(nonce);BinaryPrimitives.WriteInt32LittleEndian(nonce,sequence);
        using var aes=new AesGcm(key,16);aes.Encrypt(nonce,payload,result.AsSpan(HeaderLength+12,payload.Length),result.AsSpan(result.Length-16));return result;
    }
    public static Packet Decode(ReadOnlySpan<byte> key,ReadOnlySpan<byte> packet)
    {
        if(key.Length!=32)throw new ArgumentException("Expected independent application key.");
        if(packet.Length<HeaderLength)throw new InvalidDataException("Truncated TCP data header.");
        int length=Length(packet[..HeaderLength]);if(packet.Length!=HeaderLength+length)throw new InvalidDataException("TCP data length mismatch.");
        int sequence=BinaryPrimitives.ReadInt32LittleEndian(packet[4..]),flag=BinaryPrimitives.ReadInt32LittleEndian(packet[8..]);
        if(BinaryPrimitives.ReadInt32LittleEndian(packet[HeaderLength..])!=sequence)throw new InvalidDataException("TCP data sequence differs from authenticated nonce.");
        byte[] plain=new byte[length-Overhead];
        try{using var aes=new AesGcm(key,16);aes.Decrypt(packet.Slice(HeaderLength,12),packet.Slice(HeaderLength+12,plain.Length),packet[^16..],plain);
            if(flag==1&&(plain.Length!=4||BinaryPrimitives.ReadInt32BigEndian(plain)!=sequence))throw new InvalidDataException("Invalid TCP data ACK.");
            return new(sequence,flag,plain);}
        catch{CryptographicOperations.ZeroMemory(plain);throw;}
    }
    public static async Task<Packet> ReadAsync(Stream stream,ReadOnlyMemory<byte> key,CancellationToken token)
    {
        byte[] header=new byte[HeaderLength];await stream.ReadExactlyAsync(header,token);int length=Length(header);
        byte[] packet=new byte[HeaderLength+length];header.CopyTo(packet,0);
        try{await stream.ReadExactlyAsync(packet.AsMemory(HeaderLength),token);return Decode(key.Span,packet);}finally{CryptographicOperations.ZeroMemory(packet);}
    }
}
