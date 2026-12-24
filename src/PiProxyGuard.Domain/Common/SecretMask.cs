namespace PiProxyGuard.Domain.Common;

/// <summary>Previews of stored secrets that are safe to send to a client.</summary>
public static class SecretMask
{
    private const int VisibleCharacters = 4;

    // Below this length four visible characters would give away too much of the secret.
    private const int MinLengthForTail = 12;

    /// <summary>
    /// Dots plus the last four characters, so the user recognizes which key is stored.
    /// Short secrets are hidden completely; null when nothing is stored.
    /// </summary>
    public static string? Preview(string? secret)
    {
        if (string.IsNullOrWhiteSpace(secret))
        {
            return null;
        }

        var trimmed = secret.Trim();
        var tail = trimmed.Length >= MinLengthForTail ? trimmed[^VisibleCharacters..] : string.Empty;
        return $"\u2022\u2022\u2022{tail}";
    }
}
