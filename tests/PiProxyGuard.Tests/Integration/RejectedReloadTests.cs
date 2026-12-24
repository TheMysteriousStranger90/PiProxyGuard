using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using PiProxyGuard.Api.Contracts;
using PiProxyGuard.Web.Services;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>
/// What the user learns when Squid does not take a change. The rule is saved, the ACL
/// is rolled back so the proxy keeps running, and the answer says it is not active.
/// </summary>
public sealed class RejectedReloadTests : IDisposable
{
    private const string LiveAcl = "# live\n.live.example.com\n";

    private readonly ApiFactory _factory = new();
    private readonly WebApplicationFactory<Program> _rejecting;
    private readonly HttpClient _client;

    public RejectedReloadTests()
    {
        _rejecting = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Blocklist:ReloadCommand", "exit 1");
            builder.UseSetting("Tunnel:ReloadCommand", "exit 1");
        });
        _client = _rejecting.CreateClient();
        File.WriteAllText(_factory.BlocklistAclPath, LiveAcl);
        File.WriteAllText(_factory.TunnelAclPath, LiveAcl);
    }

    [Theory]
    [InlineData("/api/blocklist")]
    [InlineData("/api/tunnel")]
    public async Task Rejected_change_is_saved_reported_and_rolled_back(string path)
    {
        using var added = await _client.PostAsJsonAsync(path, new { domain = "new.example.com" });

        await AssertNotAppliedAsync(added);
        Assert.Equal(LiveAcl, await File.ReadAllTextAsync(AclPathFor(path)));
        var saved = Assert.Single((await _client.GetFromJsonAsync<List<AllowedDomainDto>>(path))!);
        Assert.Equal("new.example.com", saved.Domain);

        using var removed = await _client.DeleteAsync($"{path}/{saved.Id}");
        await AssertNotAppliedAsync(removed);
        Assert.Empty((await _client.GetFromJsonAsync<List<AllowedDomainDto>>(path))!);
    }

    [Fact]
    public async Task Rejected_refresh_is_reported_with_its_details()
    {
        using var response = await _client.PostAsync("/api/blocklist/refresh", content: null);

        var body = await AssertNotAppliedAsync(response);
        Assert.False(body.GetProperty("aclRewritten").GetBoolean());
        Assert.Equal(1, body.GetProperty("feedDomains").GetInt32());
    }

    [Fact]
    public async Task Rejected_allowlist_and_import_are_reported()
    {
        using var allowed = await _client.PostAsJsonAsync("/api/allowlist", new { domain = "ok.example.com" });
        using var imported = await _client.PostAsJsonAsync("/api/backup/import", new BackupDto(
            "1.2.0", DateTime.UtcNow, [new BackupBlockedDomainDto("b.example.com", "Manual", null, true, null)], []));

        await AssertNotAppliedAsync(allowed);
        await AssertNotAppliedAsync(imported);
    }

    [Theory]
    [InlineData("/api/blocklist")]
    [InlineData("/api/tunnel")]
    public async Task Unwritable_acl_is_reported_like_a_rejected_reload(string path)
    {
        // A directory in place of the file fails to open on every platform, like an
        // ACL file that belongs to another user does on the Pi.
        using var broken = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("Blocklist:AclFilePath", Path.GetDirectoryName(_factory.DatabasePath)!);
            builder.UseSetting("Tunnel:AclFilePath", Path.GetDirectoryName(_factory.DatabasePath)!);
        });
        using var client = broken.CreateClient();

        using var response = await client.PostAsJsonAsync(path, new { domain = "new.example.com" });

        await AssertNotAppliedAsync(response);
    }

    [Fact]
    public async Task Dashboard_warns_about_a_rejected_change()
    {
        var dashboard = _rejecting.Services.GetRequiredService<DashboardService>();

        var added = await dashboard.AddBlockedAsync("new.example.com", null, null);
        var entry = Assert.Single(await dashboard.GetBlockedAsync(null, null, 10));
        var removed = await dashboard.RemoveBlockedAsync(entry.Id);

        Assert.True(added.Success);
        Assert.NotNull(added.Warning);
        Assert.NotNull(removed.Warning);
    }

    [Fact]
    public async Task Saved_change_becomes_active_once_squid_accepts_again()
    {
        using var rejected = await _client.PostAsJsonAsync("/api/blocklist", new { domain = "first.example.com" });

        using var healthy = _factory.CreateClient();
        using var accepted = await healthy.PostAsJsonAsync("/api/blocklist", new { domain = "second.example.com" });

        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);
        Assert.Equal(
            ["first.example.com", "second.example.com"], await ApiFactory.ReadAclAsync(_factory.BlocklistAclPath));
    }

    public void Dispose()
    {
        _client.Dispose();
        _rejecting.Dispose();
        _factory.Dispose();
    }

    private string AclPathFor(string path) =>
        path == "/api/tunnel" ? _factory.TunnelAclPath : _factory.BlocklistAclPath;

    private static async Task<JsonElement> AssertNotAppliedAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Contains("not active", body.GetProperty("error").GetString(), StringComparison.Ordinal);
        return body;
    }
}
