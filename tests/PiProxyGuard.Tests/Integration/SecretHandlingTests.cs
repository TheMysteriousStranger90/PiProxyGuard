using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Api.Contracts;
using PiProxyGuard.Web.Services;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Secrets must not leave the server through logs or previews.</summary>
public sealed class SecretHandlingTests : IDisposable
{
    private readonly ApiFactory _factory = new();
    private readonly HttpClient _client;

    public SecretHandlingTests() => _client = _factory.CreateClient();

    [Theory]
    [InlineData(HttpStatusCode.OK, HttpStatusCode.OK)]
    [InlineData(HttpStatusCode.InternalServerError, HttpStatusCode.BadGateway)]
    public async Task Telegram_message_is_sent_once_and_its_token_is_not_logged(
        HttpStatusCode telegram, HttpStatusCode expected)
    {
        const string token = "123456:very-secret-token";
        var requests = new List<string>();
        _factory.NotificationResponse = request =>
        {
            requests.Add(request.RequestUri!.AbsoluteUri);
            return new HttpResponseMessage(telegram);
        };
        using var logs = new CapturingLoggerProvider();
        _factory.Services.GetRequiredService<ILoggerFactory>().AddProvider(logs);
        await SaveTokenAsync(token);

        using var response = await _client.PostAsJsonAsync(
            "/api/notifications/test", new SendTestNotificationRequest("Telegram"));

        Assert.Equal(expected, response.StatusCode);

        // A repeated POST could deliver the same message several times.
        Assert.Contains(token, Assert.Single(requests), StringComparison.Ordinal);
        Assert.DoesNotContain(logs.Lines, line => line.Contains("very-secret", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("abcd")]
    [InlineData("12345678")]
    public async Task Short_secret_is_masked_completely(string token)
    {
        await SaveTokenAsync(token);

        var body = await _client.GetStringAsync("/api/notifications/settings");
        var dashboard = await _factory.Services.GetRequiredService<DashboardService>().GetNotificationSettingsAsync();

        Assert.DoesNotContain(token[^4..], body, StringComparison.Ordinal);
        Assert.DoesNotContain(token[^4..], dashboard.TelegramTokenPreview, StringComparison.Ordinal);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private async Task SaveTokenAsync(string token)
    {
        using var response = await _client.PutAsJsonAsync("/api/notifications/settings",
            new { minimumSeverity = "Info", telegramEnabled = true, telegramBotToken = token, telegramChatId = "42" });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
