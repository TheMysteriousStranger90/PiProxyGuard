using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Who may call what: the optional API key and the optional rate limit.</summary>
public sealed class ApiAccessTests : IClassFixture<ApiFactory>
{
    private const string ApiKey = "test-api-key";

    private readonly ApiFactory _factory;

    public ApiAccessTests(ApiFactory factory) => _factory = factory;

    [Fact]
    public async Task Api_is_open_when_no_key_is_configured()
    {
        using var client = _factory.CreateClient();

        using var response = await client.GetAsync("/api/alerts");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("wrong")]
    [InlineData("TEST-API-KEY")]
    public async Task Api_rejects_a_missing_or_wrong_key(string? provided)
    {
        using var factory = WithSetting("Api:ApiKey", ApiKey);
        using var client = factory.CreateClient();
        if (provided is not null)
        {
            client.DefaultRequestHeaders.Add("X-Api-Key", provided);
        }

        using var response = await client.GetAsync("/api/alerts");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("\"error\"", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Api_accepts_the_configured_key()
    {
        using var factory = WithSetting("Api:ApiKey", ApiKey);
        using var client = factory.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", ApiKey);

        using var response = await client.GetAsync("/api/alerts");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/health")]
    [InlineData("/health/ready")]
    [InlineData("/metrics")]
    [InlineData("/swagger/v1/swagger.json")]
    public async Task Everything_outside_the_api_stays_open_with_a_key_configured(string path)
    {
        using var factory = WithSetting("Api:ApiKey", ApiKey);
        using var client = factory.CreateClient();

        using var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Rate_limit_answers_429_and_covers_the_api_only()
    {
        using var factory = WithSetting("Api:RateLimitPerMinute", "2");
        using var client = factory.CreateClient();

        var statuses = new List<HttpStatusCode>();
        var lastBody = string.Empty;
        for (var i = 0; i < 3; i++)
        {
            using var response = await client.GetAsync("/api/alerts");
            statuses.Add(response.StatusCode);
            lastBody = await response.Content.ReadAsStringAsync();
        }

        using var health = await client.GetAsync("/health");

        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.TooManyRequests], statuses);
        Assert.Contains("\"error\"", lastBody, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
    }

    [Fact]
    public async Task Form_token_keys_are_stored_in_the_configured_directory()
    {
        var keys = Path.Combine(Path.GetDirectoryName(_factory.DatabasePath)!, "keys");
        using var factory = WithSetting("Api:DataProtectionKeysPath", keys);
        using var client = factory.CreateClient();

        using var page = await client.GetAsync("/");

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Single(Directory.GetFiles(keys, "key-*.xml"));
    }

    private WebApplicationFactory<Program> WithSetting(string key, string value) =>
        _factory.WithWebHostBuilder(builder => builder.UseSetting(key, value));
}
