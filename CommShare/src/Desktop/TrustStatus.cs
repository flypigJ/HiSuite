using System.Text.Json;

namespace CommShare.Desktop;

internal static class TrustStatus
{
    internal static string? Failure(JsonElement? report)
    {
        if (report is not { ValueKind: JsonValueKind.Object } root) return null;
        if (Value(root, "failureStage") is "local-binding" or "proof-failed" or "group-unavailable") return Value(root, "failureStage");
        if (!root.TryGetProperty("authentication", out var auth) || auth.ValueKind != JsonValueKind.Object)
            return null;
        return Value(auth, "outcome") switch
        {
            "PeerIdentityMismatch" => "identity-mismatch",
            "PhoneRejectedReauthentication" => "trust",
            "AuthenticationValidationFailed" when Value(auth, "errorType") == "CryptographicException" &&
                Value(auth, "lastStage") is "HiChainServerChallenge" or "HiChainServerProof" => "proof-failed",
            _ => null
        };
    }

    private static string? Value(JsonElement data, string key) =>
        data.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
}
