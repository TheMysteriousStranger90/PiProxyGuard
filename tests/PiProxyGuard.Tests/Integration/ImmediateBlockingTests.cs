using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PiProxyGuard.Api.Contracts;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;
using PiProxyGuard.Infrastructure.Detection;
using PiProxyGuard.Infrastructure.Persistence;
using PiProxyGuard.Web.Services;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>
/// A block has to be in the Squid ACL as soon as it exists and out of it as soon as
/// it expires, without downloading the feeds again. Every test boots its own host.
/// </summary>
public sealed class ImmediateBlockingTests : IDisposable
{
    private const string DgaHost = "kq3v9z7xj2m8p1ld.com";

    private readonly ApiFactory _factory = new();
    private readonly HttpClient _client;
    private int _feedDownloads;

    public ImmediateBlockingTests()
    {
        _client = _factory.CreateClient();
        _factory.FeedResponse = _ =>
        {
            Interlocked.Increment(ref _feedDownloads);
            return StubHttpMessageHandler.Text($"0.0.0.0 {ApiFactory.FeedDomain}\n");
        };
    }

    [Fact]
    public async Task Editing_rules_through_the_api_does_not_download_feeds()
    {
        var blocked = await PostAsync<BlockedDomainDto>("/api/blocklist", "one.example.com");
        await PostAsync<BlockedDomainDto>("/api/blocklist", "two.example.com");
        using var deleted = await _client.DeleteAsync($"/api/blocklist/{blocked.Id}");
        await PostAsync<AllowedDomainDto>("/api/allowlist", "safe.example.com");
        using var imported = await _client.PostAsJsonAsync("/api/backup/import", new BackupDto(
            "1.2.0", DateTime.UtcNow, [new BackupBlockedDomainDto("three.example.com", "Manual", null, true, null)], []));

        Assert.Equal(HttpStatusCode.OK, imported.StatusCode);
        Assert.Equal(["three.example.com", "two.example.com"], await ReadAclAsync());
        Assert.Equal(0, _feedDownloads);
    }

    [Fact]
    public async Task Editing_rules_in_the_dashboard_does_not_download_feeds()
    {
        var dashboard = _factory.Services.GetRequiredService<DashboardService>();

        await dashboard.AddBlockedAsync("one.example.com", null, null);
        await dashboard.AddBlockedAsync("two.example.com", null, null);
        await dashboard.AddAllowedAsync("two.example.com", null);
        var one = Assert.Single(await dashboard.GetBlockedAsync(null, "one.", 10));
        await dashboard.RemoveBlockedAsync(one.Id);

        Assert.Empty(await ReadAclAsync());
        Assert.Equal(0, _feedDownloads);
    }

    [Fact]
    public async Task Feed_domain_is_blocked_again_as_soon_as_it_leaves_the_allowlist()
    {
        // Removing a feed entry in the dashboard deletes the row and allowlists the
        // domain, so taking it off the allowlist has to bring the row back.
        var dashboard = _factory.Services.GetRequiredService<DashboardService>();
        await dashboard.RefreshFeedsAsync();
        var entry = Assert.Single(await dashboard.GetBlockedAsync("Feed", null, 10));
        await dashboard.RemoveBlockedAsync(entry.Id);
        var whileAllowed = await ReadAclAsync();

        var allowed = Assert.Single(await dashboard.GetAllowedAsync(null, 10));
        await dashboard.RemoveAllowedAsync(allowed.Id);

        Assert.Empty(whileAllowed);
        Assert.Equal([ApiFactory.FeedDomain], await ReadAclAsync());
    }

    [Theory]
    [InlineData(BlockSource.Manual)]
    [InlineData(BlockSource.Auto)]
    public async Task Expired_block_is_released(BlockSource source)
    {
        var now = DateTime.UtcNow;
        await _factory.SeedAsync(
            Block("expired.example.com", source, expiresAtUtc: now.AddMinutes(-1)),
            Block("running.example.com", source, expiresAtUtc: now.AddHours(1)),
            Block("permanent.example.com", source, expiresAtUtc: null));

        await PostAsync<BlockedDomainDto>("/api/blocklist", "trigger.example.com");

        Assert.Equal(
            ["permanent.example.com", "running.example.com", "trigger.example.com"], await ReadAclAsync());
        var listed = await _client.GetFromJsonAsync<List<BlockedDomainDto>>("/api/blocklist");
        Assert.DoesNotContain(listed!, d => d.Domain == "expired.example.com");
    }

    [Fact]
    public async Task Detector_puts_an_auto_block_into_the_acl_at_once()
    {
        await _factory.SeedAsync(Contact("192.168.1.40", DgaHost));

        await AnalyzeAsync();

        Assert.Equal([DgaHost], await ReadAclAsync());
        Assert.Equal(0, _feedDownloads);
    }

    [Fact]
    public async Task Auto_block_is_kept_when_its_alert_is_suppressed_as_a_repeat()
    {
        await _factory.SeedAsync(
            Contact("192.168.1.40", DgaHost),
            new SuspiciousActivityAlert
            {
                ClientIp = "192.168.1.40",
                Type = AlertType.SuspiciousDomain,
                Description = "an earlier generated domain",
                WindowStartUtc = DateTime.UtcNow.AddMinutes(-20),
                WindowEndUtc = DateTime.UtcNow.AddMinutes(-15),
                DetectedAtUtc = DateTime.UtcNow.AddMinutes(-15)
            });

        var raised = await AnalyzeAsync();

        Assert.Equal(0, raised);
        Assert.Equal([DgaHost], await ReadAclAsync());
    }

    [Fact]
    public async Task Same_domain_with_and_without_a_trailing_dot_is_blocked_once()
    {
        await _factory.SeedAsync(Contact("192.168.1.40", DgaHost), Contact("192.168.1.40", $"{DgaHost}."));

        await AnalyzeAsync();

        Assert.Equal([DgaHost], await ReadAclAsync());
    }

    [Fact]
    public async Task Host_that_squid_cannot_match_by_name_is_reported_but_not_blocked()
    {
        await _factory.SeedAsync(Contact("192.168.1.40", "[2001:db8:85a3:4c9f:7e21:8a2e:370:b6d4]"));

        await AnalyzeAsync();

        Assert.Equal(AlertType.SuspiciousDomain, Assert.Single(await AlertsAsync()).Type);
        Assert.Empty(await _client.GetFromJsonAsync<List<BlockedDomainDto>>("/api/blocklist") ?? []);
    }

    [Fact]
    public async Task Contact_with_a_subdomain_of_a_blocked_domain_raises_an_alert()
    {
        // Squid blocks ".evil.example.com", so the alert has to follow the same rule.
        await _factory.SeedAsync(
            Block("evil.example.com", BlockSource.Manual, null),
            Contact("192.168.1.70", "a.evil.example.com"),
            Contact("192.168.1.70", "b.evil.example.com"),
            Contact("192.168.1.71", "notevil.example.com"));

        await AnalyzeAsync();

        var alert = Assert.Single(await AlertsAsync());
        Assert.Equal((AlertType.BlockedDomainContact, "192.168.1.70"), (alert.Type, alert.ClientIp));
        Assert.Contains("evil.example.com (2x)", alert.Description, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Contact_with_an_allowlisted_domain_raises_no_alert()
    {
        await _factory.SeedAsync(
            Block("cdn.shop.example.com", BlockSource.Manual, null),
            new AllowedDomain { Domain = "shop.example.com", CreatedAtUtc = DateTime.UtcNow },
            Contact("192.168.1.70", "cdn.shop.example.com"));

        await AnalyzeAsync();

        Assert.Empty(await AlertsAsync());
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private Task<IReadOnlyList<string>> ReadAclAsync() => ApiFactory.ReadAclAsync(_factory.BlocklistAclPath);

    private async Task<T> PostAsync<T>(string path, string domain)
    {
        using var response = await _client.PostAsJsonAsync(path, new { domain });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<T>())!;
    }

    private async Task<int> AnalyzeAsync()
    {
        using var host = _factory.WithWebHostBuilder(builder =>
            builder.UseSetting("Detection:AutoBlockSuspiciousHosts", "true"));
        using var scope = host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<SuspiciousActivityDetector>()
            .AnalyzeAsync(DateTime.UtcNow, CancellationToken.None);
    }

    private async Task<List<SuspiciousActivityAlert>> AlertsAsync()
    {
        using var scope = _factory.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().Alerts.ToListAsync();
    }

    private static BlockedDomain Block(string domain, BlockSource source, DateTime? expiresAtUtc) => new()
    {
        Domain = domain,
        Source = source,
        CreatedAtUtc = DateTime.UtcNow.AddHours(-2),
        ExpiresAtUtc = expiresAtUtc
    };

    private static ProxyLogEntry Contact(string clientIp, string host) => new()
    {
        TimestampUtc = DateTime.UtcNow.AddSeconds(-30),
        ClientIp = clientIp,
        ResultCode = "TCP_MISS",
        StatusCode = 200,
        Bytes = 100,
        Method = "GET",
        Url = $"http://{host}/",
        Host = host
    };
}
