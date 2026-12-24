using System.Net;
using System.Net.Http.Json;
using PiProxyGuard.Api.Contracts;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>
/// The blocklist, allowlist and tunnel endpoints, checked down to the Squid ACL
/// file. Tests share one database, so each uses its own domains.
/// </summary>
public sealed class DomainListEndpointTests : IClassFixture<ApiFactory>
{
    private readonly ApiFactory _factory;
    private readonly HttpClient _client;

    public DomainListEndpointTests(ApiFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient();
    }

    [Fact]
    public async Task Blocked_domain_is_normalized_listed_and_written_to_the_acl()
    {
        using var response = await _client.PostAsJsonAsync(
            "/api/blocklist", new AddBlockedDomainRequest(" *.Ads.Example.COM. ", "noisy", null));

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var created = await response.Content.ReadFromJsonAsync<BlockedDomainDto>();
        Assert.NotNull(created);
        Assert.Equal("ads.example.com", created.Domain);
        Assert.Equal("Manual", created.Source);

        var listed = await _client.GetFromJsonAsync<List<BlockedDomainDto>>(
            "/api/blocklist?source=manual&search=ads.example");
        Assert.Equal("noisy", Assert.Single(listed!).Reason);
        Assert.Contains("ads.example.com", await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
    }

    [Fact]
    public async Task Removed_block_disappears_from_the_acl()
    {
        var created = await AddAsync<BlockedDomainDto>("/api/blocklist", "removed.example.com");

        using var removed = await _client.DeleteAsync($"/api/blocklist/{created.Id}");
        using var again = await _client.DeleteAsync($"/api/blocklist/{created.Id}");

        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, again.StatusCode);
        Assert.DoesNotContain("removed.example.com", await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
    }

    [Fact]
    public async Task Allowlist_overrides_a_blocked_parent_until_it_is_removed()
    {
        await AddAsync<BlockedDomainDto>("/api/blocklist", "cdn.trusted.example.org");

        var allowed = await AddAsync<AllowedDomainDto>("/api/allowlist", "trusted.example.org");
        var whileAllowed = await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath);
        using var removed = await _client.DeleteAsync($"/api/allowlist/{allowed.Id}");
        var afterRemoval = await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath);

        Assert.DoesNotContain("cdn.trusted.example.org", whileAllowed);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        Assert.Contains("cdn.trusted.example.org", afterRemoval);
    }

    [Fact]
    public async Task Tunneled_domain_goes_to_its_own_acl()
    {
        var created = await AddAsync<TunneledDomainDto>("/api/tunnel", "tunnel.example.com");
        var whileTunneled = await ApiFactory.ReadAclAsync(_factory.TunnelAclPath);
        using var removed = await _client.DeleteAsync($"/api/tunnel/{created.Id}");

        Assert.Contains("tunnel.example.com", whileTunneled);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        Assert.DoesNotContain("tunnel.example.com", await ApiFactory.ReadAclAsync(_factory.TunnelAclPath));
    }

    [Fact]
    public async Task Refresh_imports_the_feed_domains()
    {
        using var response = await _client.PostAsync("/api/blocklist/refresh", content: null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var fromFeed = await _client.GetFromJsonAsync<List<BlockedDomainDto>>("/api/blocklist?source=Feed");
        Assert.Equal(ApiFactory.FeedDomain, Assert.Single(fromFeed!).Domain);
        Assert.Contains(ApiFactory.FeedDomain, await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
    }

    [Theory]
    [InlineData("/api/blocklist")]
    [InlineData("/api/allowlist")]
    [InlineData("/api/tunnel")]
    public async Task Duplicate_domain_is_a_conflict(string path)
    {
        await AddAsync<AllowedDomainDto>(path, "twice.example.com");

        using var response = await _client.PostAsJsonAsync(path, new { domain = "TWICE.example.com" });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
    }

    [Theory]
    [InlineData("/api/blocklist", "")]
    [InlineData("/api/blocklist", "not a domain")]
    [InlineData("/api/blocklist", "192.168.1.1")]
    [InlineData("/api/allowlist", "localhost")]
    [InlineData("/api/tunnel", "http://example.com/path")]
    public async Task Invalid_domain_is_a_bad_request(string path, string domain)
    {
        using var response = await _client.PostAsJsonAsync(path, new { domain });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Theory]
    [InlineData("/api/blocklist/999999")]
    [InlineData("/api/allowlist/999999")]
    [InlineData("/api/tunnel/999999")]
    public async Task Removing_an_unknown_entry_is_not_found(string path)
    {
        using var response = await _client.DeleteAsync(path);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    private async Task<T> AddAsync<T>(string path, string domain)
    {
        using var response = await _client.PostAsJsonAsync(path, new { domain });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<T>())!;
    }
}
