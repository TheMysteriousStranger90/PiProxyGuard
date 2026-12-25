using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;
using PiProxyGuard.Infrastructure.Persistence;
using PiProxyGuard.Infrastructure.ThreatIntel;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>One scan pass against a fake provider, checked down to the Squid ACL file.</summary>
public sealed class ThreatIntelScannerTests : IDisposable
{
    private readonly ApiFactory _factory = new();
    private readonly FakeThreatIntelClient _provider = new();

    [Fact]
    public async Task Malicious_host_is_blocked_in_squid_at_once()
    {
        await _factory.SeedAsync(Contact("bad.example.com"), Contact("good.example.com"));

        var found = await ScanAsync(autoBlock: true, ttlHours: 24);

        Assert.Equal(1, found);
        Assert.Equal(["bad.example.com"], await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
        var blocked = Assert.Single(await BlockedAsync());
        Assert.Equal(BlockSource.Auto, blocked.Source);
        Assert.NotNull(blocked.ExpiresAtUtc);
    }

    [Fact]
    public async Task Hosts_covered_by_block_or_allow_entries_are_not_looked_up()
    {
        await _factory.SeedAsync(
            new BlockedDomain { Domain = "blocked.example.com", CreatedAtUtc = DateTime.UtcNow },
            new AllowedDomain { Domain = "allowed.example.com", CreatedAtUtc = DateTime.UtcNow },
            Contact("bad.blocked.example.com"), Contact("bad.allowed.example.com"), Contact("good.example.com"));

        await ScanAsync(autoBlock: true, ttlHours: 0);

        Assert.Equal(["good.example.com"], _provider.Checked);
    }

    [Fact]
    public async Task Same_domain_with_and_without_a_trailing_dot_is_blocked_once()
    {
        await _factory.SeedAsync(Contact("bad.example.com"), Contact("bad.example.com."));

        await ScanAsync(autoBlock: true, ttlHours: 0);

        Assert.Single(await BlockedAsync());
    }

    [Fact]
    public async Task Malicious_ip_address_is_reported_but_not_blocked()
    {
        await _factory.SeedAsync(Contact("203.0.113.66"));

        var found = await ScanAsync(autoBlock: true, ttlHours: 0);

        Assert.Equal(1, found);
        Assert.Empty(await BlockedAsync());
    }

    [Fact]
    public async Task Hosts_that_could_not_be_checked_are_logged_not_blocked()
    {
        using var logs = new CapturingLoggerProvider();
        _factory.Services.GetRequiredService<ILoggerFactory>().AddProvider(logs);
        await _factory.SeedAsync(Contact("unknown.example.com"), Contact("good.example.com"));

        var found = await ScanAsync(autoBlock: true, ttlHours: 0);

        Assert.Equal(0, found);
        Assert.Empty(await BlockedAsync());
        Assert.Contains(logs.Lines, line =>
            line.Contains("1 of 2 host(s) could not be checked", StringComparison.Ordinal)
            && line.Contains("the API key was rejected", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Nothing_is_blocked_when_auto_block_is_off()
    {
        await _factory.SeedAsync(Contact("bad.example.com"));

        var found = await ScanAsync(autoBlock: false, ttlHours: 0);

        Assert.Equal(1, found);
        Assert.Empty(await BlockedAsync());
    }

    public void Dispose() => _factory.Dispose();

    private async Task<int> ScanAsync(bool autoBlock, int ttlHours)
    {
        using var scope = _factory.Services.CreateScope();
        var settings = await scope.ServiceProvider.GetRequiredService<ISecuritySettingsStore>().GetAsync();
        var scanner = ActivatorUtilities.CreateInstance<ThreatIntelScanner>(
            scope.ServiceProvider, (IThreatIntelClient)_provider);
        return await scanner.ScanAsync(
            settings with { ScanAutoBlock = autoBlock, ScanAutoBlockTtlHours = ttlHours, ScanRequestDelayMs = 0 },
            CancellationToken.None);
    }

    private async Task<List<BlockedDomain>> BlockedAsync()
    {
        using var scope = _factory.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().BlockedDomains.ToListAsync();
    }

    private static ProxyLogEntry Contact(string host) => new()
    {
        TimestampUtc = DateTime.UtcNow.AddMinutes(-1),
        ClientIp = "192.168.1.10",
        ResultCode = "TCP_MISS",
        StatusCode = 200,
        Method = "GET",
        Url = $"http://{host}/",
        Host = host
    };

    /// <summary>Flags hosts that start with "bad." and one well-known test address.</summary>
    private sealed class FakeThreatIntelClient : IThreatIntelClient
    {
        public List<string> Checked { get; } = [];

        public string Source => "Fake";

        public bool IsEnabled => true;

        public Task<ThreatVerdict> CheckDomainAsync(string domain, CancellationToken cancellationToken = default)
        {
            Checked.Add(domain);
            var malicious = domain.StartsWith("bad.", StringComparison.Ordinal) || domain == "203.0.113.66";
            return Task.FromResult(malicious
                ? ThreatVerdict.Malicious(domain, Source, "test")
                : domain.StartsWith("unknown.", StringComparison.Ordinal)
                    ? ThreatVerdict.Unknown(domain, Source, "the API key was rejected")
                    : ThreatVerdict.Clean(domain, Source));
        }
    }
}
