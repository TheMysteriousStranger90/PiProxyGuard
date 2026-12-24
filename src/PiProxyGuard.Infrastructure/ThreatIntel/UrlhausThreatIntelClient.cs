using System.Globalization;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;

namespace PiProxyGuard.Infrastructure.ThreatIntel;

/// <summary>
/// Looks a host up against abuse.ch URLhaus, a free feed of malware-distribution URLs
/// that requires a personal Auth-Key. A host is flagged when URLhaus knows one or more
/// malicious URLs for it.
/// </summary>
public class UrlhausThreatIntelClient : HttpThreatIntelClient
{
    private static readonly Uri Endpoint = new("https://urlhaus-api.abuse.ch/v1/host/");

    public UrlhausThreatIntelClient(
        IHttpClientFactory httpClientFactory,
        ISecuritySettingsStore settings,
        ILogger<UrlhausThreatIntelClient> logger)
        : base(httpClientFactory, settings, logger)
    {
    }

    public override string Source => "URLhaus";

    public override bool IsEnabled => Settings.Current.UrlhausConfigured;

    protected override async Task<ThreatVerdict> LookUpAsync(string domain, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint);
        request.Headers.Add("Auth-Key", Settings.Current.UrlhausAuthKey);
        request.Content = new FormUrlEncodedContent([new KeyValuePair<string, string>("host", domain)]);

        using var response = await SendAsync(request, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return Refused(domain, response.StatusCode);
        }

        using var document = await ReadJsonAsync(response, cancellationToken);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("query_status", out var status))
        {
            return UnexpectedAnswer(domain);
        }

        return status.GetString() switch
        {
            "no_results" => ThreatVerdict.Clean(domain, Source),
            "ok" => FromUrls(domain, root),
            _ => UnexpectedAnswer(domain)
        };
    }

    private ThreatVerdict FromUrls(string domain, JsonElement root)
    {
        var urlCount = 0;
        if (root.TryGetProperty("url_count", out var count))
        {
            // Sent as a string today; accept a number as well.
            _ = int.TryParse(count.ToString(), NumberStyles.Integer, CultureInfo.InvariantCulture, out urlCount);
        }

        if (urlCount <= 0)
        {
            return ThreatVerdict.Clean(domain, Source);
        }

        var threat = root.TryGetProperty("urls", out var urls)
                     && urls.ValueKind == JsonValueKind.Array
                     && urls.GetArrayLength() > 0
                     && urls[0].TryGetProperty("threat", out var firstThreat)
            ? firstThreat.GetString()
            : "malware";

        return ThreatVerdict.Malicious(domain, Source, $"{urlCount} known-malicious URL(s); threat={threat}");
    }
}
