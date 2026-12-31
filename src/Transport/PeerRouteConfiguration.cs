using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;

namespace HwCommShare.Independent;

/// <summary>Actual assigned source on the live owned P2P interface, not the cellular address reported by RIL.</summary>
public abstract class AssignedSharingSource
{
    private protected AssignedSharingSource(Guid interfaceId,IPAddress address,int index){InterfaceId=interfaceId;Address=address;InterfaceIndex=index;}
    public Guid InterfaceId{get;}public IPAddress Address{get;}public int InterfaceIndex{get;}
}
public sealed class AssignedP2pSource : AssignedSharingSource
{
    internal AssignedP2pSource(Guid interfaceId,IPAddress address,int index):base(interfaceId,address,index){}
    public static AssignedP2pSource FromCurrentInterface(Guid interfaceId,IPAddress actualGoAddress)
    {
        TcpDirectProtocol.ValidateAddress(actualGoAddress);
        var nic=NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n=>Guid.TryParse(n.Id,out var id)&&id==interfaceId);
        if(nic is null||nic.OperationalStatus!=OperationalStatus.Up||!NativeWlanReadOnly.IsWifiDirectGroupOwner(nic)||
            !nic.GetIPProperties().UnicastAddresses.Any(a=>a.Address.Equals(actualGoAddress)))throw new InvalidOperationException("The owned P2P source address is not actually assigned.");
        return new(interfaceId,actualGoAddress,nic.GetIPProperties().GetIPv4Properties().Index);
    }
}
/// <summary>Actual preferred Internet source on the specifically owned, authenticated WLAN association.</summary>
public sealed class AssignedStationSource : AssignedSharingSource
{
    private AssignedStationSource(Guid id,IPAddress address,int index):base(id,address,index){}
    public static AssignedStationSource FromOwnedAssociation(Guid id,IPAddress address,IPAddress authenticatedOwner,string expectedMac,Func<bool> ownedAssociation)
    {
        TcpDirectProtocol.ValidateAddress(address);TcpDirectProtocol.ValidateAddress(authenticatedOwner);
        if(!ownedAssociation())throw new InvalidOperationException("The owned station association is no longer active.");
        var nic=NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(x=>Guid.TryParse(x.Id,out var guid)&&guid==id);
        if(nic is null||nic.OperationalStatus!=OperationalStatus.Up||nic.NetworkInterfaceType!=NetworkInterfaceType.Wireless80211||nic.Description.Contains("Wi-Fi Direct",StringComparison.Ordinal)||!Convert.ToHexString(nic.GetPhysicalAddress().GetAddressBytes()).Equals(expectedMac.Replace(":",""),StringComparison.OrdinalIgnoreCase)||!address.GetAddressBytes().Take(3).SequenceEqual(authenticatedOwner.GetAddressBytes().Take(3))||!nic.GetIPProperties().UnicastAddresses.Any(x=>x.Address.Equals(address)&&x.PrefixLength==24&&x.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Preferred))throw new InvalidOperationException("Internet source is not preferred on the owned station group.");
        return new(id,address,nic.GetIPProperties().GetIPv4Properties().Index);
    }
}
public static class PeerRouteConfiguration
{
    public sealed record Reply(int CallbackArgument,int Result){public bool Accepted=>Result==0;}
    public static byte[] CreateRequest(IPAddress actualAssignedSource)
    {
        TcpDirectProtocol.ValidateAddress(actualAssignedSource);byte[] bytes=new byte[344];BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(12),4);BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(16),324);
        var p=bytes.AsSpan(20);BinaryPrimitives.WriteUInt16LittleEndian(p[2..],5502);string text=actualAssignedSource.ToString();BinaryPrimitives.WriteInt32LittleEndian(p[268..],text.Length);
        Encoding.ASCII.GetBytes("rmnet0",p.Slice(272,20));Encoding.ASCII.GetBytes(text,p.Slice(292,30));return bytes;
    }
    public static Reply ParseReply(ReadOnlySpan<byte> message,string expectedLocalNetworkId)
    {
        if(expectedLocalNetworkId.Length!=64||!expectedLocalNetworkId.All(char.IsAsciiHexDigit))throw new ArgumentException("A full local LNN network ID is required.");
        if(message.Length!=94||BinaryPrimitives.ReadInt32LittleEndian(message[12..])!=3||BinaryPrimitives.ReadInt32LittleEndian(message[16..])!=74||BinaryPrimitives.ReadUInt16LittleEndian(message[20..])!=1)
            throw new InvalidDataException("Invalid compact IPv4 route reply.");
        var p=message[20..];if(p[65]!=0||Encoding.ASCII.GetString(p.Slice(2,63))!=expectedLocalNetworkId[..63])throw new InvalidDataException("Route reply is not for the current owned LNN context.");
        return new(BinaryPrimitives.ReadInt32LittleEndian(p[66..]),BinaryPrimitives.ReadInt32LittleEndian(p[70..]));
    }
}
public interface ISharedNetworkControl
{
    DataCallSetup.Response? Configuration{get;}
    Task<DataCallSetup.Response> WaitForConfigurationAsync(CancellationToken token);
    Task<PeerRouteConfiguration.Reply> ConfigurePeerRouteAsync(AssignedSharingSource source,CancellationToken token);
}
