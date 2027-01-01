using System.Net;
using System.Text;
using System.Text.Json;
namespace HwCommShare.Independent;
public static class WifiDirectGoCodec
{
    public static byte[] Connect(string ssid,string password,string ownMac,string peerMac,IPAddress ownIp,int frequency,int listeningPort)
    {
        if(ssid.Length is <1 or >32 || password.Length is <8 or >63 || ssid.Concat(password).Any(c=>c<' ' || c>'~') ||
            !Mac(ownMac)||!Mac(peerMac)||ownIp.AddressFamily!=System.Net.Sockets.AddressFamily.InterNetwork ||
            ownIp.Equals(IPAddress.Any)||IPAddress.IsLoopback(ownIp)||listeningPort is <1 or >65535 ||
            !((frequency>=2412 && frequency<=2484)||(frequency>=5000 && frequency<=5885)))throw new ArgumentException("Invalid actual GO configuration.");
        // SP12 LinkManager compares MAC strings case-sensitively against lower-case driver callbacks.
        ownMac=ownMac.ToLowerInvariant();peerMac=peerMac.ToLowerInvariant();
        return JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string,object>{
            ["KEY_VERSION"]=2,["KEY_COMMAND_TYPE"]=8,["KEY_CONTENT_TYPE"]=1,["KEY_ROLE"]=2,["KEY_EXPECTED_ROLE"]=2,
            ["KEY_GC_MAC"]=peerMac,["KEY_BRIDGE_SUPPORTED"]=false,["KEY_SELF_WIFI_CONFIG"]="",["KEY_GC_IP"]="",
            ["KEY_MAC"]=ownMac,["KEY_GROUP_CONFIG"]=$"{ssid}\n{ownMac}\n{password}\n{frequency}\n1",
            ["KEY_GO_MAC"]=ownMac,["KEY_GO_IP"]=ownIp.ToString(),["KEY_GO_PORT"]=listeningPort});
    }
    public static byte[] Disconnect(string ownMac)
    {if(!Mac(ownMac))throw new ArgumentException("Invalid own group MAC.");return JsonSerializer.SerializeToUtf8Bytes(new{KEY_COMMAND_TYPE=5,KEY_MAC=ownMac.ToLowerInvariant()});}
    public static int Frequency(uint channel)=>channel switch{>=1 and <=13=>2407+(int)channel*5,14=>2484,>=32 and <=177=>5000+(int)channel*5,_=>throw new NotSupportedException("Unimplemented GO band/channel.")};
    private static bool Mac(string value)=>value.Length==17 && value.Split(':').All(x=>x.Length==2 && x.All(char.IsAsciiHexDigit)) && value!="00:00:00:00:00:00" && value!="FF:FF:FF:FF:FF:FF";
}
