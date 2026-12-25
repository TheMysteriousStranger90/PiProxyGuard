using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Infrastructure.Notifications;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Reports, notification channels and GeoIP under awkward conditions.</summary>
public sealed class DeliveryTests : IDisposable
{
    private readonly ApiFactory _factory = new();
    private readonly HttpClient _client;

    public DeliveryTests() => _client = _factory.CreateClient();

    [Fact]
    public async Task Digest_counts_every_open_alert()
    {
        var now = DateTime.UtcNow;
        await _factory.SeedAsync(Enumerable.Range(0, 250)
            .Select(object (_) => new SuspiciousActivityAlert { ClientIp = "192.168.1.10", DetectedAtUtc = now })
            .ToArray());

        var digest = await _client.GetFromJsonAsync<JsonElement>("/api/reports/digest");

        Assert.Contains("Open alerts: 250", digest.GetProperty("text").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Long_telegram_message_is_shortened_to_the_allowed_length()
    {
        await SaveChannelsAsync(new { minimumSeverity = "Info", telegramEnabled = true, telegramBotToken = "123456:token-for-tests", telegramChatId = "42" });
        string? text = null;
        _factory.NotificationResponse = request =>
        {
            using var body = JsonDocument.Parse(request.Content!.ReadAsStream());
            text = body.RootElement.GetProperty("text").GetString();
            return new HttpResponseMessage(HttpStatusCode.OK);
        };

        // An emoji is two characters long; cutting it in half would make the text invalid.
        var message = new NotificationMessage(
            "Title", string.Concat(Enumerable.Repeat("a\U0001F6E1", 3000)), NotificationSeverity.Critical);
        var delivered = await Sender("Telegram").SendAsync(message);

        Assert.True(delivered);
        Assert.NotNull(text);

        // Telegram counts the length without the markup: here the two asterisks of the title.
        Assert.InRange(text.Replace("*", "", StringComparison.Ordinal).Length, 3000, 4096);
        Assert.False(char.IsHighSurrogate(text[^2]), "the text was cut inside a character");
    }

    [Fact]
    public async Task Silent_mail_server_does_not_block_the_sender()
    {
        // Accepts the connection and never says a word.
        using var server = new TcpListener(IPAddress.Loopback, 0);
        server.Start();
        await SaveChannelsAsync(new
        {
            minimumSeverity = "Info", emailEnabled = true, emailHost = "127.0.0.1",
            emailPort = ((IPEndPoint)server.LocalEndpoint).Port, emailFrom = "a@example.com", emailTo = "b@example.com"
        });
        var elapsed = Stopwatch.StartNew();

        var sender = new EmailNotificationSender(
            _factory.Services.GetRequiredService<INotificationSettingsStore>(),
            NullLogger<EmailNotificationSender>.Instance) { Timeout = TimeSpan.FromSeconds(1) };
        var sending = sender.SendAsync(new NotificationMessage("T", "B", NotificationSeverity.Critical));
        var finished = await Task.WhenAny(sending, Task.Delay(TimeSpan.FromSeconds(15)));

        Assert.True(finished == sending, $"still waiting after {elapsed.Elapsed.TotalSeconds:F0} s");
        Assert.False(await sending);
    }

    [Fact]
    public async Task Damaged_geoip_database_is_ignored()
    {
        var path = Path.Combine(Path.GetDirectoryName(_factory.DatabasePath)!, "broken.mmdb");
        await File.WriteAllTextAsync(path, "this is not a MaxMind database");
        await _factory.SeedAsync(new ProxyLogEntry { TimestampUtc = DateTime.UtcNow.AddMinutes(-1), ClientIp = "8.8.8.8", Host = "a.example.com" });

        using var saved = await _client.PutAsJsonAsync("/api/security/settings", new { geoIpCountryDatabasePath = path, geoIpAsnDatabasePath = path });
        using var clients = await _client.GetAsync("/api/stats/top-clients");

        Assert.Equal(HttpStatusCode.OK, clients.StatusCode);
        Assert.False(_factory.Services.GetRequiredService<IGeoIpResolver>().IsEnabled);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private INotificationSender Sender(string channel) =>
        _factory.Services.GetServices<INotificationSender>().Single(s => s.Channel == channel);

    private async Task SaveChannelsAsync(object settings)
    {
        using var response = await _client.PutAsJsonAsync("/api/notifications/settings", settings);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
