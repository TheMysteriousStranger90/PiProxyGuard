using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using PiProxyGuard.Api.Contracts;
using PiProxyGuard.Domain.Abstractions;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Runtime settings: secrets are write-only and a blank secret keeps the stored one.</summary>
public sealed class SettingsEndpointTests : IClassFixture<ApiFactory>
{
    private readonly ApiFactory _factory;
    private readonly HttpClient _client;

    public SettingsEndpointTests(ApiFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient();
    }

    [Fact]
    public async Task Notification_secrets_are_never_returned_and_survive_a_blank_update()
    {
        const string token = "123456:telegram-secret-token";
        const string password = "smtp-secret-password";

        using var saved = await PutNotificationsAsync(token, password);
        using var updated = await PutNotificationsAsync(token: null, password: " ");
        var body = await _client.GetStringAsync("/api/notifications/settings");

        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        foreach (var text in new[] { await saved.Content.ReadAsStringAsync(), body })
        {
            Assert.DoesNotContain("telegram-secret", text, StringComparison.Ordinal);
            Assert.DoesNotContain(password, text, StringComparison.Ordinal);
        }

        var stored = await _factory.Services.GetRequiredService<INotificationSettingsStore>().GetAsync();
        Assert.Equal(token, stored.TelegramBotToken);
        Assert.Equal(password, stored.EmailPassword);
    }

    [Fact]
    public async Task Api_keys_are_never_returned_and_survive_a_blank_update()
    {
        const string urlhausKey = "urlhaus-secret-key";
        const string virusTotalKey = "virustotal-secret-key";
        const string abuseIpDbKey = "abuseipdb-secret-key";

        using var saved = await _client.PutAsJsonAsync("/api/security/settings", new UpdateSecuritySettingsRequest
        {
            UrlhausAuthKey = urlhausKey,
            VirusTotalApiKey = virusTotalKey,
            AbuseIpDbApiKey = abuseIpDbKey
        });
        using var updated = await _client.PutAsJsonAsync("/api/security/settings", new UpdateSecuritySettingsRequest());
        var body = await _client.GetStringAsync("/api/security/settings");

        Assert.Equal(HttpStatusCode.OK, updated.StatusCode);
        foreach (var text in new[] { await saved.Content.ReadAsStringAsync(), body })
        {
            Assert.DoesNotContain(urlhausKey, text, StringComparison.Ordinal);
            Assert.DoesNotContain(virusTotalKey, text, StringComparison.Ordinal);
            Assert.DoesNotContain(abuseIpDbKey, text, StringComparison.Ordinal);
        }

        var stored = await _factory.Services.GetRequiredService<ISecuritySettingsStore>().GetAsync();
        Assert.Equal(urlhausKey, stored.UrlhausAuthKey);
        Assert.Equal(virusTotalKey, stored.VirusTotalApiKey);
        Assert.Equal(abuseIpDbKey, stored.AbuseIpDbApiKey);
    }

    [Fact]
    public async Task Out_of_range_security_values_are_clamped()
    {
        using var response = await _client.PutAsJsonAsync("/api/security/settings", new UpdateSecuritySettingsRequest
        {
            AbuseIpDbScoreThreshold = 500,
            DailyReportHour = 99,
            ScanIntervalHours = 0
        });

        var settings = await response.Content.ReadFromJsonAsync<SecuritySettingsDto>();
        Assert.NotNull(settings);
        Assert.Equal(100, settings.AbuseIpDbScoreThreshold);
        Assert.Equal(23, settings.DailyReportHour);
        Assert.Equal(1, settings.ScanIntervalHours);
    }

    [Theory]
    [InlineData("""{ "minimumSeverity": "Loud" }""")]
    [InlineData("""{ "minimumSeverity": "Info", "emailEnabled": true, "emailHost": "smtp.example.com" }""")]
    public async Task Invalid_notification_settings_are_rejected(string json)
    {
        using var content = new StringContent(json, System.Text.Encoding.UTF8, "application/json");

        using var response = await _client.PutAsync("/api/notifications/settings", content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Test_message_to_an_unknown_channel_is_rejected()
    {
        using var response = await _client.PostAsJsonAsync(
            "/api/notifications/test", new SendTestNotificationRequest("Pager"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private Task<HttpResponseMessage> PutNotificationsAsync(string? token, string? password) =>
        _client.PutAsJsonAsync("/api/notifications/settings", new UpdateNotificationSettingsRequest(
            "Warning",
            TelegramEnabled: true, token, TelegramChatId: "42",
            EmailEnabled: true, "smtp.example.com", 587, EmailUseSsl: true, "user", password,
            "from@example.com", "to@example.com"));
}
