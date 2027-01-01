namespace HmsDiscovery;

public class HmsAccountException(string message, Exception? inner = null) : IOException(message, inner)
{
    public bool TimedOut { get; init; }

    // Only the dedicated worker result carries a login status. Generic process
    // exits and localized error descriptions must never be treated as a login.
    internal const int LoginFailure = 3;
    internal static HmsAccountException FromWorker(int exitCode, string error)
    {
        if (exitCode == LoginFailure && uint.TryParse(error, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out uint status) && status != 0)
            return new HmsLoginStatusException(status);
        return new HmsAccountException(error.StartsWith("HMS ", StringComparison.Ordinal)
            ? error : "HMS SDK 不可用，请检查运行环境和账号登录状态。");
    }
}

public sealed class HmsLoginStatusException(uint status) : HmsAccountException(
    $"HMS 官方 SDK {HmsRuntime.SdkVersion} 返回 {status}，本机账号未核验。仍可手动连接手机。")
{
    public uint Status { get; } = status;
}
