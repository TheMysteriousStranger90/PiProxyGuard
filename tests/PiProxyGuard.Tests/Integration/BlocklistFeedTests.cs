using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Api.Contracts;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>
/// Feed synchronization through the refresh endpoint. A feed that cannot be read
/// must never remove protection that is already in place. Every test boots its
/// own host because each needs a different feed history.
/// </summary>
public sealed class BlocklistFeedTests : IDisposable
{
    private readonly ApiFactory _factory = new();
    private readonly HttpClient _client;

    public BlocklistFeedTests() => _client = _factory.CreateClient();

    public static TheoryData<string> BrokenFeeds => ["gone", "timeout", "connection", "empty", "html"];

    [Theory]
    [MemberData(nameof(BrokenFeeds))]
    public async Task Broken_feed_keeps_its_domains_blocked(string failure)
    {
        Publish(first: "a.example.com", second: "b.example.com");
        await RefreshAsync();

        _factory.FeedResponse = request => request.RequestUri!.Host == ApiFactory.FirstFeedHost
            ? Hosts("a2.example.com")
            : Broken(failure);
        var result = await RefreshAsync();

        // Nothing is removed while a feed is missing: the updater cannot tell which
        // feed an entry came from, but domains from the healthy feed still arrive.
        var acl = await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath);
        Assert.Equal(["a.example.com", "a2.example.com", "b.example.com"], acl);
        Assert.Equal(3, result.GetProperty("totalActiveDomains").GetInt32());
        var failed = Assert.Single(result.GetProperty("failedFeeds").EnumerateArray());
        Assert.Contains(ApiFactory.SecondFeedHost, failed.GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Total_outage_keeps_the_whole_blocklist()
    {
        Publish(first: "a.example.com", second: "b.example.com");
        await RefreshAsync();

        _factory.FeedResponse = _ => Broken("connection");
        var result = await RefreshAsync();

        Assert.Equal(["a.example.com", "b.example.com"], await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
        Assert.Equal(2, result.GetProperty("failedFeeds").GetArrayLength());
    }

    [Fact]
    public async Task Domain_dropped_by_healthy_feeds_is_released()
    {
        Publish(first: "a.example.com", second: "b.example.com");
        await RefreshAsync();

        Publish(first: "a.example.com", second: "c.example.com");
        var result = await RefreshAsync();

        Assert.Equal(["a.example.com", "c.example.com"], await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
        Assert.Equal(0, result.GetProperty("failedFeeds").GetArrayLength());
    }

    [Fact]
    public async Task Key_in_a_feed_url_reaches_neither_the_response_nor_the_logs()
    {
        using var logs = new CapturingLoggerProvider();
        _factory.Services.GetRequiredService<ILoggerFactory>().AddProvider(logs);

        await RefreshAsync();
        _factory.FeedResponse = _ => Broken("gone");
        var result = await RefreshAsync();

        Assert.Contains(logs.Lines, line => line.Contains(ApiFactory.SecondFeedHost, StringComparison.Ordinal));
        Assert.DoesNotContain(logs.Lines, line => line.Contains("feed-auth-key", StringComparison.Ordinal));
        Assert.DoesNotContain("feed-auth-key", result.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Manual_and_allowlisted_domains_win_over_feeds()
    {
        await _client.PostAsJsonAsync("/api/blocklist", new AddBlockedDomainRequest("a.example.com", "mine", null));
        await _client.PostAsJsonAsync("/api/allowlist", new AddAllowedDomainRequest("b.example.com", null));

        Publish(first: "a.example.com", second: "b.example.com");
        await RefreshAsync();

        var entries = await _client.GetFromJsonAsync<List<BlockedDomainDto>>("/api/blocklist?search=example.com");
        var entry = Assert.Single(entries!);
        Assert.Equal(("a.example.com", "Manual", "mine"), (entry.Domain, entry.Source, entry.Reason));
    }

    [Fact]
    public async Task Feed_with_a_blank_url_is_switched_off()
    {
        Publish(first: "a.example.com", second: "b.example.com");
        await RefreshAsync();

        // Lists in appsettings cannot be shortened by an environment variable, only blanked.
        using var host = _factory.WithWebHostBuilder(builder => builder.UseSetting("Blocklist:Feeds:1:Url", ""));
        using var client = host.CreateClient();
        using var response = await client.PostAsync("/api/blocklist/refresh", content: null);

        var result = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(0, result.GetProperty("failedFeeds").GetArrayLength());
        Assert.Equal(["a.example.com"], await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
    }

    [Fact]
    public async Task Entries_stay_when_every_feed_is_switched_off()
    {
        Publish(first: "a.example.com", second: "b.example.com");
        await RefreshAsync();

        using var host = _factory.WithWebHostBuilder(builder => builder
            .UseSetting("Blocklist:Feeds:0:Url", "").UseSetting("Blocklist:Feeds:1:Url", ""));
        using var client = host.CreateClient();
        using var response = await client.PostAsync("/api/blocklist/refresh", content: null);

        Assert.Equal(["a.example.com", "b.example.com"], await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
    }

    [Fact]
    public async Task Large_feed_is_imported_and_released_completely()
    {
        // Several write batches plus a remainder, in both directions.
        const int count = 12_345;
        var large = string.Join('\n', Enumerable.Range(0, count).Select(i => $"0.0.0.0 host{i}.example.com"));
        _factory.FeedResponse = _ => StubHttpMessageHandler.Text(large);
        await RefreshAsync();
        var imported = await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath);

        _factory.FeedResponse = _ => Hosts("only.example.com");
        await RefreshAsync();

        Assert.Equal(count, imported.Count);
        Assert.Equal(["only.example.com"], await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private void Publish(string first, string second) =>
        _factory.FeedResponse = request =>
            Hosts(request.RequestUri!.Host == ApiFactory.FirstFeedHost ? first : second);

    private async Task<JsonElement> RefreshAsync()
    {
        using var response = await _client.PostAsync("/api/blocklist/refresh", content: null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static HttpResponseMessage Hosts(string domain) => StubHttpMessageHandler.Text($"0.0.0.0 {domain}\n");

    private static HttpResponseMessage Broken(string failure) => failure switch
    {
        "gone" => new HttpResponseMessage(HttpStatusCode.Gone),
        // What HttpClient throws when its own timeout elapses while reading the body.
        "timeout" => throw new TaskCanceledException("The request timed out."),
        "connection" => throw new InvalidOperationException("Connection refused."),
        "empty" => StubHttpMessageHandler.Text(string.Empty),
        "html" => StubHttpMessageHandler.Text("<html><body>Please sign in to the Wi-Fi</body></html>"),
        _ => throw new ArgumentOutOfRangeException(nameof(failure))
    };
}
