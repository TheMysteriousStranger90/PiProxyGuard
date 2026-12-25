using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Infrastructure.Persistence;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Dates, damaged input, unexpected failures and invalid configuration.</summary>
public sealed class ApiInputTests : IDisposable
{
    private readonly ApiFactory _factory = new();
    private readonly HttpClient _client;

    public ApiInputTests() => _client = _factory.CreateClient();

    [Fact]
    public async Task Every_stored_date_is_returned_as_utc()
    {
        var now = DateTime.UtcNow;
        await _factory.SeedAsync(
            new BlockedDomain { Domain = "a.example.com", CreatedAtUtc = now, ExpiresAtUtc = now.AddHours(1) },
            new SuspiciousActivityAlert { DetectedAtUtc = now, WindowStartUtc = now, WindowEndUtc = now },
            new LogIngestionState { FilePath = "/x", UpdatedAtUtc = now },
            new ProxyLogEntry { TimestampUtc = now.AddMinutes(-1), Host = "a.example.com" });

        foreach (var path in new[] { "/api/blocklist", "/api/alerts", "/api/stats/ingestion", "/api/stats/timeline" })
        {
            var row = Assert.Single((await _client.GetFromJsonAsync<List<JsonElement>>(path))!);
            var dates = row.EnumerateObject().Where(p => p.Name.EndsWith("Utc", StringComparison.Ordinal)).ToList();

            Assert.NotEmpty(dates);
            Assert.All(dates, date => Assert.EndsWith("Z", date.Value.GetString(), StringComparison.Ordinal));
        }
    }

    [Theory]
    [InlineData("2026-05-01T10:00:00")]
    [InlineData("2026-05-01T10:00:00Z")]
    [InlineData("2026-05-01T12:00:00%2B02:00")]
    public async Task Range_without_a_time_zone_means_utc(string from)
    {
        var summary = await _client.GetFromJsonAsync<JsonElement>(
            $"/api/stats/summary?fromUtc={from}&toUtc=2026-06-01T00:00:00Z");

        Assert.Equal("2026-05-01T10:00:00Z", summary.GetProperty("fromUtc").GetString());
    }

    [Fact]
    public async Task Damaged_backup_imports_what_is_usable()
    {
        var past = DateTime.UtcNow.AddDays(-1).ToString("O");
        using var response = await ImportAsync($$"""
            {
              "version": "1.2.0", "exportedAtUtc": "2026-01-01T00:00:00Z",
              "blockedDomains": [
                { "domain": "a.example.com", "source": "Manual", "isActive": true },
                { "domain": "A.example.com.", "source": "Auto", "isActive": true },
                { "domain": "b.example.com", "source": "77", "isActive": true },
                { "domain": "c.example.com", "source": "Feed", "isActive": true },
                { "domain": "old.example.com", "source": "Manual", "isActive": true, "expiresAtUtc": "{{past}}" },
                { "domain": null, "source": null }, { "domain": "not a domain", "source": "Manual" }, null
              ],
              "allowedDomains": [ { "domain": "ok.example.com" }, { "domain": "ok.example.com" }, null ]
            }
            """);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(3, result.GetProperty("blockedImported").GetInt32());
        Assert.Equal(1, result.GetProperty("allowedImported").GetInt32());
        Assert.Equal(7, result.GetProperty("skipped").GetInt32());

        // Only the feeds may own "Feed" entries, otherwise the next update would drop them.
        var blocked = await _client.GetFromJsonAsync<List<JsonElement>>("/api/blocklist");
        Assert.All(blocked!, entry => Assert.Equal("Manual", entry.GetProperty("source").GetString()));
    }

    [Fact]
    public async Task Imported_expiry_with_an_offset_is_stored_as_utc()
    {
        using var response = await ImportAsync("""
            {
              "version": "1.2.0", "exportedAtUtc": "2026-01-01T00:00:00Z", "allowedDomains": [],
              "blockedDomains": [ { "domain": "a.example.com", "source": "Manual", "isActive": true,
                                    "expiresAtUtc": "2099-01-01T05:00:00+05:00" } ]
            }
            """);

        var entry = Assert.Single((await _client.GetFromJsonAsync<List<JsonElement>>("/api/blocklist"))!);
        Assert.Equal("2099-01-01T00:00:00Z", entry.GetProperty("expiresAtUtc").GetString());
    }

    [Fact]
    public async Task Backup_contains_the_tunneled_domains()
    {
        using var added = await _client.PostAsJsonAsync("/api/tunnel", new { domain = "vpn.example.com", reason = "work" });
        var backup = await _client.GetStringAsync("/api/backup/export");

        using var target = new ApiFactory();
        using var targetClient = target.CreateClient();
        using var content = new StringContent(backup, Encoding.UTF8, "application/json");
        using var imported = await targetClient.PostAsync("/api/backup/import", content);

        Assert.Equal(HttpStatusCode.OK, imported.StatusCode);
        var tunneled = Assert.Single((await targetClient.GetFromJsonAsync<List<JsonElement>>("/api/tunnel"))!);
        Assert.Equal("work", tunneled.GetProperty("reason").GetString());
        Assert.Equal(["vpn.example.com"], await ApiFactory.ReadAclAsync(target.TunnelAclPath));
    }

    [Theory]
    [InlineData("POST", "/api/blocklist", """{ "domain": "a.example.com", "expiresInHours": 2147483647 }""")]
    [InlineData("POST", "/api/blocklist", """{ "domain": "a.example.com", "expiresInHours": -5 }""")]
    [InlineData("POST", "/api/blocklist", """{ "reason": "no domain" }""")]
    [InlineData("POST", "/api/blocklist", "{ broken")]
    [InlineData("POST", "/api/blocklist", "")]
    [InlineData("GET", "/api/blocklist?source=Nonsense", null)]
    [InlineData("GET", "/api/blocklist?source=77", null)]
    [InlineData("GET", "/api/stats/summary?fromUtc=yesterday", null)]
    [InlineData("PUT", "/api/notifications/settings", """{ "minimumSeverity": "99" }""")]
    [InlineData("PUT", "/api/notifications/settings", """{ "minimumSeverity": "Info", "emailPort": 70000 }""")]
    public async Task Invalid_input_is_a_bad_request_with_an_error_text(string method, string path, string? json)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (json is not null)
        {
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        using var response = await _client.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("error").GetString()));
    }

    [Theory]
    [InlineData("DELETE", "/api/blocklist/999", HttpStatusCode.NotFound)]
    [InlineData("DELETE", "/api/allowlist/999", HttpStatusCode.NotFound)]
    [InlineData("DELETE", "/api/tunnel/999", HttpStatusCode.NotFound)]
    [InlineData("POST", "/api/alerts/999/acknowledge", HttpStatusCode.NotFound)]
    [InlineData("GET", "/api/no-such-endpoint", HttpStatusCode.NotFound)]
    [InlineData("DELETE", "/api/stats/summary", HttpStatusCode.MethodNotAllowed)]
    [InlineData("POST", "/api/blocklist", HttpStatusCode.UnsupportedMediaType)]
    public async Task Request_that_leads_nowhere_is_answered_with_an_error_text(
        string method, string path, HttpStatusCode expected)
    {
        using var request = new HttpRequestMessage(new HttpMethod(method), path);
        if (expected == HttpStatusCode.UnsupportedMediaType)
        {
            request.Content = new StringContent("domain=a.example.com", Encoding.UTF8, "text/plain");
        }

        using var response = await _client.SendAsync(request);

        Assert.Equal(expected, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.False(string.IsNullOrWhiteSpace(body.GetProperty("error").GetString()));
    }

    [Theory]
    [InlineData("/api/alerts", "application/json")]
    [InlineData("/alerts", "text/plain")]
    public async Task Unexpected_failure_is_answered_without_internals(string path, string expectedType)
    {
        using var production = _factory.WithWebHostBuilder(builder => builder.UseEnvironment("Production"));
        using var client = production.CreateClient();
        using (var scope = production.Services.CreateScope())
        {
            await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database
                .ExecuteSqlRawAsync("DROP TABLE Alerts");
        }

        using var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal(expectedType, response.Content.Headers.ContentType?.MediaType);
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("Sqlite", body, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("error", body, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("Blocklist:UpdateIntervalHours", "0")]
    [InlineData("AccessLog:PollIntervalSeconds", "0")]
    [InlineData("AccessLog:BatchSize", "0")]
    [InlineData("Detection:IntervalMinutes", "0")]
    [InlineData("Detection:WindowMinutes", "-5")]
    public void Invalid_configuration_stops_the_start_and_names_the_setting(string key, string value)
    {
        using var broken = _factory.WithWebHostBuilder(builder => builder.UseSetting(key, value));

        var exception = Assert.Throws<OptionsValidationException>(() => broken.CreateClient());

        Assert.Contains(key, exception.Message, StringComparison.Ordinal);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private Task<HttpResponseMessage> ImportAsync(string json) =>
        _client.PostAsync("/api/backup/import", new StringContent(json, Encoding.UTF8, "application/json"));
}
