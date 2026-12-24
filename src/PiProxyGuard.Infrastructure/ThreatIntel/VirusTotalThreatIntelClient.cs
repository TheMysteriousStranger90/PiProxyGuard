using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;

namespace PiProxyGuard.Infrastructure.ThreatIntel;

/// <summary>
/// Looks a domain up through the VirusTotal v3 API (<c>GET /api/v3/domains/{domain}</c>).
/// A host is flagged when one or more engines report it malicious or suspicious.
/// Active once an API key is configured.
/// </summary>
public class VirusTotalThreatIntelClient : HttpThreatIntelClient
{
    private const string Endpoint = "https://www.virustotal.com/api/v3/domains/";

    public VirusTotalThreatIntelClient(
        IHttpClientFactory httpClientFactory,
        ISecuritySettingsStore settings,
        ILogger<VirusTotalThreatIntelClient> logger)
        : base(httpClientFactory, settings, logger)
    {
    }

    public override string Source => "VirusTotal";

    public override bool IsEnabled => Settings.Current.VirusTotalConfigured;

    protected override async Task<ThreatVerdict> LookUpAsync(string domain, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(Endpoint + Uri.EscapeDataString(domain)));
        request.Headers.Add("x-apikey", Settings.Current.VirusTotalApiKey);
        request.Headers.Add("Accept", "application/json");

        using var response = await SendAsync(request, cancellationToken);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return ThreatVerdict.Clean(domain, Source, "no report for this domain");
        }

        if (!response.IsSuccessStatusCode)
        {
            return Refused(domain, response.StatusCode);
        }

        using var document = await ReadJsonAsync(response, cancellationToken);
        if (document.RootElement.ValueKind != JsonValueKind.Object
            || !document.RootElement.TryGetProperty("data", out var data)
            || !data.TryGetProperty("attributes", out var attributes)
            || !attributes.TryGetProperty("last_analysis_stats", out var stats))
        {
            return UnexpectedAnswer(domain);
        }

        var malicious = ReadInt(stats, "malicious");
        var suspicious = ReadInt(stats, "suspicious");
        return malicious > 0 || suspicious > 0
            ? ThreatVerdict.Malicious(
                domain, Source, $"{malicious} engine(s) flagged malicious, {suspicious} suspicious")
            : ThreatVerdict.Clean(domain, Source);
    }

    private static int ReadInt(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value)
        && value.ValueKind == JsonValueKind.Number
        && value.TryGetInt32(out var parsed)
            ? parsed
            : 0;
}
