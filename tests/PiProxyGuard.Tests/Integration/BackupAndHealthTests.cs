using System.Net;
using System.Net.Http.Json;
using PiProxyGuard.Api.Contracts;
using PiProxyGuard.Domain.Entities;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Scenarios that need a database of their own, so each test boots its own host.</summary>
public sealed class BackupAndHealthTests
{
    [Fact]
    public async Task Backup_restores_manual_rules_on_a_fresh_install()
    {
        using var source = new ApiFactory();
        using var sourceClient = source.CreateClient();
        await sourceClient.PostAsJsonAsync(
            "/api/blocklist", new AddBlockedDomainRequest("blocked.example.com", "kept", null));
        await sourceClient.PostAsJsonAsync("/api/allowlist", new AddAllowedDomainRequest("allowed.example.com", null));
        var backup = await sourceClient.GetStringAsync("/api/backup/export");

        using var target = new ApiFactory();
        using var targetClient = target.CreateClient();
        var first = await ImportAsync(targetClient, backup);
        var second = await ImportAsync(targetClient, backup);

        // Feed entries re-download themselves and must not travel in the backup.
        Assert.DoesNotContain(ApiFactory.FeedDomain, backup, StringComparison.Ordinal);
        Assert.Equal(new RestoreResultDto(1, 1, 0, 0), first);
        Assert.Equal(new RestoreResultDto(0, 0, 2, 0), second);
        Assert.Contains("blocked.example.com", await ApiFactory.ReadAclAsync(target.BlocklistAclPath));
    }

    [Fact]
    public async Task Readiness_fails_when_log_ingestion_is_stale()
    {
        using var factory = new ApiFactory();
        using var client = factory.CreateClient();
        using var before = await client.GetAsync("/health/ready");
        await factory.SeedAsync(new LogIngestionState
        {
            FilePath = "/var/log/squid/access.log",
            UpdatedAtUtc = DateTime.UtcNow.AddHours(-1)
        });

        using var ready = await client.GetAsync("/health/ready");
        using var diagnostics = await client.GetAsync("/api/diagnostics");
        using var live = await client.GetAsync("/health");

        Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, diagnostics.StatusCode);
        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
    }

    private static async Task<RestoreResultDto?> ImportAsync(HttpClient client, string backup)
    {
        using var content = new StringContent(backup, System.Text.Encoding.UTF8, "application/json");
        using var response = await client.PostAsync("/api/backup/import", content);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<RestoreResultDto>();
    }
}
