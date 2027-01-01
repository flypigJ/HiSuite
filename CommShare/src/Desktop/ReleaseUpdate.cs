using System.Net;
using System.Net.Http;

namespace CommShare.Desktop;

internal sealed class ReleaseUpdate
{
    private const string Releases = "https://github.com/flypigJ/HiSuite/releases/";
    private const string TagPage = Releases + "tag/";
    internal const string Installer = "HiSuite-Setup.exe";

    internal Version Version { get; }
    internal string Page { get; }
    internal bool Available { get; }

    private ReleaseUpdate(Version version, string tag, bool available)
    {
        Version = version;
        Page = TagPage + tag;
        Available = available;
    }

    internal static async Task<ReleaseUpdate?> CheckAsync(Version installed, CancellationToken token,
        HttpMessageHandler? handler = null)
    {
        try
        {
            using var client = new HttpClient(handler ?? new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
            client.DefaultRequestHeaders.UserAgent.ParseAdd("HiSuite/" + installed);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));

            // The public "latest" link names the stable tag without using the shared REST API quota.
            // Read only the headers. Never follow a redirect or run a downloaded file.
            using var latest = await HeadAsync(client, Releases + "latest", timeout.Token).ConfigureAwait(false);
            if (!IsRedirect(latest) || latest.Headers.Location?.OriginalString is not { } target ||
                !target.StartsWith(TagPage, StringComparison.OrdinalIgnoreCase)) return null;

            string tag = target[TagPage.Length..];
            if (tag.Length is 0 or > 44) return null;
            string number = tag[0] is 'v' or 'V' ? tag[1..] : tag;
            if (number.Any(c => !char.IsAsciiDigit(c) && c != '.') || !Version.TryParse(number, out var version)) return null;
            if (Normalize(version) <= Normalize(installed)) return new ReleaseUpdate(version, tag, available: false);

            // Both tray apps update together through the installer for this exact tag.
            using var asset = await HeadAsync(client, Releases + "download/" + tag + "/" + Installer, timeout.Token)
                .ConfigureAwait(false);
            if (!IsRedirect(asset) || asset.Headers.Location is not
                { IsAbsoluteUri: true, Scheme: "https", IsDefaultPort: true, UserInfo: "",
                  Host: "release-assets.githubusercontent.com" or "objects.githubusercontent.com" }) return null;

            return new ReleaseUpdate(version, tag, available: true);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException or IOException or FormatException)
        {
            // Missing connectivity or an unavailable release must not interrupt sharing.
            return null;
        }
    }

    private static async Task<HttpResponseMessage> HeadAsync(HttpClient client, string url, CancellationToken token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Head, url);
        return await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
    }

    private static bool IsRedirect(HttpResponseMessage response) =>
        response.StatusCode is HttpStatusCode.Found or HttpStatusCode.MovedPermanently or
            HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect or HttpStatusCode.SeeOther;

    // GitHub uses v1.1 while the Windows assembly reports 1.1.0.0.
    private static Version Normalize(Version v) => new(v.Major, v.Minor, Math.Max(0, v.Build), Math.Max(0, v.Revision));
}
