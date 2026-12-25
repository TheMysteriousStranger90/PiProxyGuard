using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;

namespace PiProxyGuard.Infrastructure.ThreatIntel;

/// <summary>
/// Looks a domain up through AbuseIPDB. AbuseIPDB scores IP addresses rather than host
/// names, so the domain is first resolved via DNS and the resulting address is checked
/// against <c>GET /api/v2/check</c>. A host is flagged when the abuse-confidence score
/// meets the configured threshold. Active once an API key is configured.
/// </summary>
public class AbuseIpDbThreatIntelClient : HttpThreatIntelClient
{
    private const string Endpoint = "https://api.abuseipdb.com/api/v2/check";

    private readonly ILogger<AbuseIpDbThreatIntelClient> _logger;

    public AbuseIpDbThreatIntelClient(
        IHttpClientFactory httpClientFactory,
        ISecuritySettingsStore settings,
        ILogger<AbuseIpDbThreatIntelClient> logger)
        : base(httpClientFactory, settings, logger) => _logger = logger;

    public override string Source => "AbuseIPDB";

    public override bool IsEnabled => Settings.Current.AbuseIpDbConfigured;

    protected override async Task<ThreatVerdict> LookUpAsync(string domain, CancellationToken cancellationToken)
    {
        var snapshot = Settings.Current;
        var ip = await ResolveAsync(domain, cancellationToken);
        if (ip is null)
        {
            return ThreatVerdict.Unknown(domain, Source, "the domain does not resolve to an address");
        }

        var url = $"{Endpoint}?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90";
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(url));
        request.Headers.Add("Key", snapshot.AbuseIpDbApiKey);
        request.Headers.Add("Accept", "application/json");

        using var response = await SendAsync(request, cancellationToken);
        if (!response.IsSuccessStatusCode)
        {
            return Refused(domain, response.StatusCode);
        }

        using var document = await ReadJsonAsync(response, cancellationToken);
        if (document.RootElement.ValueKind != JsonValueKind.Object
            || !document.RootElement.TryGetProperty("data", out var data)
            || !data.TryGetProperty("abuseConfidenceScore", out var scoreElement)
            || scoreElement.ValueKind != JsonValueKind.Number
            || !scoreElement.TryGetInt32(out var score))
        {
            return UnexpectedAnswer(domain);
        }

        var threshold = Math.Clamp(snapshot.AbuseIpDbScoreThreshold, 1, 100);
        if (score < threshold)
        {
            return ThreatVerdict.Clean(domain, Source);
        }

        var reports = data.TryGetProperty("totalReports", out var reportsElement)
                      && reportsElement.ValueKind == JsonValueKind.Number
                      && reportsElement.TryGetInt32(out var count)
            ? count
            : 0;

        return ThreatVerdict.Malicious(domain, Source,
            $"{ip} abuse-confidence {score}% (>= {threshold}%), {reports} report(s)");
    }

    private async Task<string?> ResolveAsync(string domain, CancellationToken cancellationToken)
    {
        try
        {
            // Prefer IPv4, fall back to the first address returned.
            var addresses = await Dns.GetHostAddressesAsync(domain, cancellationToken);
            var preferred = Array.Find(addresses, a => a.AddressFamily == AddressFamily.InterNetwork)
                            ?? addresses.FirstOrDefault();
            return preferred?.ToString();
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            _logger.LogDebug(ex, "DNS resolution for {Domain} failed", domain);
            return null;
        }
    }
}
