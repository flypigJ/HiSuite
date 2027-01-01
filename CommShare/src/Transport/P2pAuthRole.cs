using System.Buffers.Binary;
using System.Security.Cryptography;
namespace HwCommShare.Independent;

public enum P2pAuthRole { Client=0, Server=1 }
internal static class P2pAuthSequence
{
    internal static bool IsOwn(P2pAuthRole role,long sequence)
    {
        if(role is not(P2pAuthRole.Client or P2pAuthRole.Server))throw new ArgumentOutOfRangeException(nameof(role));
        // GenSeq stores a network-ID hash in the high bits; its sign varies by device.
        return sequence!=0&&(sequence&1)==(int)role;
    }
    internal static bool IsPeer(P2pAuthRole role,long sequence)=>IsOwn(role==P2pAuthRole.Client?P2pAuthRole.Server:role==P2pAuthRole.Server?P2pAuthRole.Client:throw new ArgumentOutOfRangeException(nameof(role)),sequence);
    internal static long New(P2pAuthRole role)
    {
        _=IsOwn(role,2);long sequence=(BinaryPrimitives.ReadInt64LittleEndian(RandomNumberGenerator.GetBytes(8))&0x3FFFFFFFFFFFFFFE)|(long)(byte)role;return sequence==0?2:sequence;
    }
}
