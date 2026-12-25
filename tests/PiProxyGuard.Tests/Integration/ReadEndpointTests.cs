using System.Net;
using System.Net.Http.Json;
using Microsoft.Data.Sqlite;
using PiProxyGuard.Api.Contracts;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;
using PiProxyGuard.Infrastructure;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Statistics, alerts, reports, health and the dashboard shell over a small fixed data set.</summary>
public sealed class ReadEndpointTests : IClassFixture<ReadEndpointTests.SeededApi>
{
    private readonly ApiFactory _factory;
    private readonly HttpClient _client;

    public ReadEndpointTests(SeededApi api)
    {
        _factory = api.Factory;
        _client = _factory.CreateClient();
    }

    [Fact]
    public async Task Summary_counts_requests_bytes_denials_clients_and_hosts()
    {
        var summary = await _client.GetFromJsonAsync<TrafficSummaryDto>("/api/stats/summary");

        Assert.NotNull(summary);
        Assert.Equal(3, summary.TotalRequests);
        Assert.Equal(3000, summary.TotalBytes);
        Assert.Equal(1, summary.DeniedRequests);
        Assert.Equal(2, summary.UniqueClients);
        Assert.Equal(2, summary.UniqueHosts);
    }

    [Fact]
    public async Task Summary_respects_the_requested_range()
    {
        var summary = await _client.GetFromJsonAsync<TrafficSummaryDto>(
            "/api/stats/summary?fromUtc=2020-01-01T00:00:00Z&toUtc=2020-01-02T00:00:00Z");

        Assert.Equal(0, summary!.TotalRequests);
    }

    [Fact]
    public async Task Top_hosts_are_ordered_by_requests()
    {
        var hosts = await _client.GetFromJsonAsync<List<TopHostDto>>("/api/stats/top-hosts");

        Assert.Equal(["www.youtube.com", "ads.example.com"], hosts!.Select(h => h.Host));
    }

    [Theory]
    [InlineData("/api/stats/top-clients")]
    [InlineData("/api/stats/countries")]
    [InlineData("/api/stats/timeline")]
    [InlineData("/api/stats/timeline?interval=day")]
    [InlineData("/api/stats/status-codes")]
    [InlineData("/api/stats/methods")]
    [InlineData("/api/stats/content-types")]
    [InlineData("/api/stats/result-codes")]
    [InlineData("/api/stats/performance?minRequests=1")]
    [InlineData("/api/stats/categories")]
    public async Task Statistics_endpoint_returns_rows(string path)
    {
        var rows = await _client.GetFromJsonAsync<List<Dictionary<string, object>>>(path);

        Assert.NotEmpty(rows!);
    }

    [Fact]
    public async Task Acknowledged_alert_is_no_longer_open()
    {
        var open = await _client.GetFromJsonAsync<List<AlertDto>>("/api/alerts?onlyUnacknowledged=true");
        var alert = Assert.Single(open!);

        using var acknowledged = await _client.PostAsync($"/api/alerts/{alert.Id}/acknowledge", content: null);
        using var unknown = await _client.PostAsync("/api/alerts/999999/acknowledge", content: null);

        Assert.Equal(HttpStatusCode.NoContent, acknowledged.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, unknown.StatusCode);
        Assert.Empty((await _client.GetFromJsonAsync<List<AlertDto>>("/api/alerts?onlyUnacknowledged=true"))!);
        Assert.Single((await _client.GetFromJsonAsync<List<AlertDto>>("/api/alerts"))!);
    }

    [Theory]
    [InlineData("day", "daily")]
    [InlineData("week", "weekly")]
    [InlineData("month", "monthly")]
    public async Task Digest_covers_the_requested_period(string period, string expectedTitle)
    {
        var digest = await _client.GetFromJsonAsync<DigestReportDto>($"/api/reports/digest?period={period}");

        Assert.Contains(expectedTitle, digest!.Title, StringComparison.Ordinal);
        Assert.Contains("Requests:  3", digest.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/traffic")]
    [InlineData("/blocklist")]
    [InlineData("/allowlist")]
    [InlineData("/tunnel")]
    [InlineData("/alerts")]
    [InlineData("/diagnostics")]
    [InlineData("/settings")]
    public async Task Dashboard_page_renders(string path)
    {
        var html = await _client.GetStringAsync(path);

        Assert.Contains("<h1", html, StringComparison.Ordinal);
        Assert.Contains("_framework/blazor.web.js", html, StringComparison.Ordinal);
        Assert.Contains($"v{AppVersion.Current}<", html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/_framework/blazor.web.js")]
    [InlineData("/_content/PiProxyGuard.Web/css/app.css")]
    public async Task Dashboard_asset_is_served(string path)
    {
        // The host has no .razor file of its own, so losing RequiresAspNetWebAssets
        // would drop the Blazor script and leave a dashboard that cannot be clicked.
        using var response = await _client.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Invalid_domain_is_rejected_by_the_threat_check()
    {
        using var response = await _client.GetAsync("/api/threat-intel/check?domain=not%20a%20domain");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Database_runs_in_wal_mode()
    {
        using var probe = await _client.GetAsync("/api/alerts");

        await using var connection = new SqliteConnection($"Data Source={_factory.DatabasePath};Pooling=False");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA journal_mode;";

        Assert.Equal("wal", await command.ExecuteScalarAsync());
    }

    /// <summary>Seeds the shared data set once, before the first test of the class.</summary>
    public sealed class SeededApi : IAsyncLifetime
    {
        public ApiFactory Factory { get; } = new();

        public Task InitializeAsync()
        {
            var now = DateTime.UtcNow;
            return Factory.SeedAsync(
                Entry(now, "192.168.1.10", "www.youtube.com", denied: false),
                Entry(now, "192.168.1.11", "www.youtube.com", denied: false),
                Entry(now, "192.168.1.10", "ads.example.com", denied: true),
                new SuspiciousActivityAlert
                {
                    ClientIp = "192.168.1.10",
                    Type = AlertType.RepeatedDeniedRequests,
                    Description = "21 denied requests",
                    WindowStartUtc = now.AddMinutes(-5),
                    WindowEndUtc = now,
                    DetectedAtUtc = now
                });
        }

        public async Task DisposeAsync() => await Factory.DisposeAsync();

        private static ProxyLogEntry Entry(DateTime now, string client, string host, bool denied) => new()
        {
            TimestampUtc = now.AddMinutes(-1),
            ElapsedMs = 120,
            ClientIp = client,
            ResultCode = denied ? "TCP_DENIED" : "TCP_MISS",
            StatusCode = denied ? 403 : 200,
            Bytes = 1000,
            Method = "GET",
            Url = $"http://{host}/",
            Host = host,
            ContentType = "text/html",
            WasDenied = denied
        };
    }
}
