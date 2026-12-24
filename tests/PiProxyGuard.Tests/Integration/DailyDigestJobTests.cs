using System.Net;
using System.Net.Http.Json;
using Microsoft.Extensions.DependencyInjection;
using PiProxyGuard.Infrastructure.Reports;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>The digest schedule. Every run uses a new scope, like a restarted worker would.</summary>
public sealed class DailyDigestJobTests : IDisposable
{
    private static readonly DateTimeOffset Today = new(2026, 12, 24, 8, 5, 0, TimeSpan.FromHours(2));

    private readonly ApiFactory _factory = new();
    private readonly HttpClient _client;
    private HttpStatusCode _telegram = HttpStatusCode.OK;
    private int _sent;

    public DailyDigestJobTests()
    {
        _client = _factory.CreateClient();
        _factory.NotificationResponse = _ =>
        {
            _sent++;
            return new HttpResponseMessage(_telegram);
        };
    }

    [Fact]
    public async Task Digest_is_sent_once_a_day_even_after_a_restart()
    {
        await ConfigureAsync(hour: 8);

        Assert.Equal(DigestOutcome.NotDue, await RunAsync(Today.AddHours(-1)));
        Assert.Equal(DigestOutcome.Delivered, await RunAsync(Today));
        Assert.Equal(DigestOutcome.NotDue, await RunAsync(Today.AddMinutes(20)));
        Assert.Equal(DigestOutcome.NotDue, await RunAsync(Today.AddHours(1)));
        Assert.Equal(DigestOutcome.Delivered, await RunAsync(Today.AddDays(1)));
        Assert.Equal(2, _sent);
    }

    [Fact]
    public async Task Local_day_decides_not_the_utc_day()
    {
        // 01:05 at UTC+2 is still the previous day in UTC.
        await ConfigureAsync(hour: 1);
        var night = new DateTimeOffset(2026, 12, 24, 1, 5, 0, TimeSpan.FromHours(2));

        Assert.Equal(DigestOutcome.Delivered, await RunAsync(night));
        Assert.Equal(DigestOutcome.NotDue, await RunAsync(night.AddMinutes(30)));
        Assert.Equal(DigestOutcome.Delivered, await RunAsync(night.AddDays(1)));
    }

    [Fact]
    public async Task Failed_delivery_is_tried_again()
    {
        await ConfigureAsync(hour: 8);

        _telegram = HttpStatusCode.BadRequest;
        Assert.Equal(DigestOutcome.NotDelivered, await RunAsync(Today));
        _telegram = HttpStatusCode.OK;
        Assert.Equal(DigestOutcome.Delivered, await RunAsync(Today.AddMinutes(10)));
    }

    [Fact]
    public async Task Disabled_digest_is_never_due()
    {
        await ConfigureAsync(hour: 8, enabled: false);

        Assert.Equal(DigestOutcome.NotDue, await RunAsync(Today));
    }

    [Fact]
    public async Task Digest_without_a_channel_counts_as_not_delivered()
    {
        await SaveAsync("/api/security/settings", new { dailyDigestEnabled = true, dailyReportHour = 8 });

        Assert.Equal(DigestOutcome.NotDelivered, await RunAsync(Today));
        Assert.Equal(0, _sent);
    }

    public void Dispose()
    {
        _client.Dispose();
        _factory.Dispose();
    }

    private async Task ConfigureAsync(int hour, bool enabled = true)
    {
        await SaveAsync("/api/security/settings", new { dailyDigestEnabled = enabled, dailyReportHour = hour });
        await SaveAsync("/api/notifications/settings", new
        {
            minimumSeverity = "Info", telegramEnabled = true, telegramBotToken = "123456:token-for-tests", telegramChatId = "42"
        });
    }

    private async Task SaveAsync(string path, object settings)
    {
        using var response = await _client.PutAsJsonAsync(path, settings);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private async Task<DigestOutcome> RunAsync(DateTimeOffset localNow)
    {
        using var scope = _factory.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<DailyDigestJob>()
            .RunIfDueAsync(localNow, CancellationToken.None);
    }
}
