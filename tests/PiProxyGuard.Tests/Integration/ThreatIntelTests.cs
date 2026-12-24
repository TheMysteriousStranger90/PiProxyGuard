using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Infrastructure.ThreatIntel;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>
/// Domain checks through the API. "Could not check" must never look like "clean":
/// that is how a missing URLhaus key went unnoticed.
/// </summary>
public sealed class ThreatIntelTests : IDisposable
{
    private const string UrlhausClean = """{ "query_status": "no_results" }""";
    private const string UrlhausMalicious =
        """{ "query_status": "ok", "url_count": "3", "urls": [ { "threat": "malware_download" } ] }""";
    private const string VirusTotalClean =
        """{ "data": { "attributes": { "last_analysis_stats": { "malicious": 0, "suspicious": 0 } } } }""";
    private const string VirusTotalMalicious =
        """{ "data": { "attributes": { "last_analysis_stats": { "malicious": 7, "suspicious": 1 } } } }""";

    private readonly ApiFactory _factory = new();
    private readonly HttpClient _client;

    public ThreatIntelTests() => _client = _factory.CreateClient();

    [Fact]
    public async Task Without_any_key_the_domain_is_reported_as_unchecked()
    {
        var requests = 0;
        _factory.ThreatIntelResponse = _ =>
        {
            requests++;
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        };

        var verdict = await CheckAsync();

        AssertVerdict(verdict, "Unknown", malicious: false, "not configured");
        Assert.Equal(0, requests);
    }

    [Theory]
    [InlineData(UrlhausClean, "Clean", false)]
    [InlineData(UrlhausMalicious, "Malicious", true)]
    public async Task Urlhaus_is_asked_with_the_stored_key(string answer, string status, bool malicious)
    {
        await SaveKeysAsync(urlhaus: "my-auth-key");
        string? sentKey = null;
        _factory.ThreatIntelResponse = request =>
        {
            sentKey = request.Headers.GetValues("Auth-Key").Single();
            return StubHttpMessageHandler.Text(answer);
        };

        var verdict = await CheckAsync();

        AssertVerdict(verdict, status, malicious, details: null);
        Assert.Equal("my-auth-key", sentKey);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, "key was rejected")]
    [InlineData(HttpStatusCode.Forbidden, "key was rejected")]
    [InlineData(HttpStatusCode.TooManyRequests, "request limit")]
    [InlineData(HttpStatusCode.InternalServerError, "HTTP 500")]
    public async Task Provider_that_refuses_is_not_a_clean_verdict(HttpStatusCode answer, string reason)
    {
        await SaveKeysAsync(urlhaus: "my-auth-key");
        _factory.ThreatIntelResponse = _ => new HttpResponseMessage(answer);

        AssertVerdict(await CheckAsync(), "Unknown", malicious: false, reason);
    }

    [Theory]
    [InlineData("timeout")]
    [InlineData("<html>maintenance</html>")]
    [InlineData("""{ "query_status": "invalid_host" }""")]
    [InlineData("[]")]
    public async Task Unusable_answer_is_not_a_clean_verdict(string answer)
    {
        await SaveKeysAsync(urlhaus: "my-auth-key");
        _factory.ThreatIntelResponse = _ => answer == "timeout"
            ? throw new TaskCanceledException("The request timed out.")
            : StubHttpMessageHandler.Text(answer);

        AssertVerdict(await CheckAsync(), "Unknown", malicious: false, "URLhaus");
    }

    [Theory]
    [InlineData(VirusTotalMalicious, "Malicious", true)]
    [InlineData(VirusTotalClean, "Clean", false)]
    public async Task One_working_provider_decides_and_the_failed_one_is_named(
        string virusTotalAnswer, string status, bool malicious)
    {
        await SaveKeysAsync(urlhaus: "expired-key", virusTotal: "vt-key");
        _factory.ThreatIntelResponse = request => IsVirusTotal(request)
            ? StubHttpMessageHandler.Text(virusTotalAnswer)
            : new HttpResponseMessage(HttpStatusCode.Forbidden);

        var verdict = await CheckAsync();

        AssertVerdict(verdict, status, malicious, malicious ? "7 engine(s)" : "URLhaus: ");
        Assert.Equal("VirusTotal", verdict.GetProperty("source").GetString());
    }

    [Fact]
    public async Task Domain_unknown_to_virustotal_is_clean()
    {
        await SaveKeysAsync(virusTotal: "vt-key");
        _factory.ThreatIntelResponse = _ => new HttpResponseMessage(HttpStatusCode.NotFound);

        AssertVerdict(await CheckAsync(), "Clean", malicious: false, details: null);
    }

    [Theory]
    [InlineData(80, ThreatStatus.Malicious)]
    [InlineData(10, ThreatStatus.Clean)]
    public async Task Abuseipdb_score_is_compared_with_the_threshold(int score, ThreatStatus expected)
    {
        await SaveKeysAsync(abuseIpDb: "abuse-key");
        _factory.ThreatIntelResponse = _ => StubHttpMessageHandler.Text(
            $$"""{ "data": { "abuseConfidenceScore": {{score}}, "totalReports": 4 } }""");

        // A literal address, so the lookup needs no DNS server.
        var verdict = await _factory.Services.GetRequiredService<AbuseIpDbThreatIntelClient>()
            .CheckDomainAsync("203.0.113.66");

        Assert.Equal(expected, verdict.Status);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private static bool IsVirusTotal(HttpRequestMessage request) =>
        request.RequestUri!.Host.Contains("virustotal", StringComparison.Ordinal);

    private Task<JsonElement> CheckAsync() =>
        _client.GetFromJsonAsync<JsonElement>("/api/threat-intel/check?domain=suspect.example.com");

    private async Task SaveKeysAsync(string? urlhaus = null, string? virusTotal = null, string? abuseIpDb = null)
    {
        using var response = await _client.PutAsJsonAsync("/api/security/settings",
            new { urlhausAuthKey = urlhaus, virusTotalApiKey = virusTotal, abuseIpDbApiKey = abuseIpDb });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static void AssertVerdict(JsonElement verdict, string status, bool malicious, string? details)
    {
        Assert.Equal(status, verdict.GetProperty("status").GetString());
        Assert.Equal(malicious, verdict.GetProperty("isMalicious").GetBoolean());
        if (details is not null)
        {
            Assert.Contains(details, verdict.GetProperty("details").GetString(), StringComparison.Ordinal);
        }
    }
}
