using Microsoft.Extensions.DependencyInjection;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Web.Models;
using PiProxyGuard.Web.Realtime;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>The dashboard heartbeat: quiet without viewers, exact with them.</summary>
public sealed class LiveMonitorTests : IDisposable
{
    private readonly ApiFactory _factory = new();
    private readonly LiveUpdateNotifier _notifier;
    private readonly LiveMonitorBackgroundService _monitor;
    private readonly List<AlertDto> _announced = [];

    public LiveMonitorTests()
    {
        _notifier = _factory.Services.GetRequiredService<LiveUpdateNotifier>();
        _monitor = ActivatorUtilities.CreateInstance<LiveMonitorBackgroundService>(_factory.Services);
    }

    [Fact]
    public async Task Only_alerts_raised_while_someone_watches_are_announced()
    {
        await AddAlertAsync("before");
        await _monitor.TickAsync(CancellationToken.None);

        _notifier.AlertRaised += _announced.Add;
        await _monitor.TickAsync(CancellationToken.None);
        await AddAlertAsync("while watching");
        await _monitor.TickAsync(CancellationToken.None);
        await _monitor.TickAsync(CancellationToken.None);

        _notifier.AlertRaised -= _announced.Add;
        await _monitor.TickAsync(CancellationToken.None);
        await AddAlertAsync("while away");
        _notifier.AlertRaised += _announced.Add;
        await _monitor.TickAsync(CancellationToken.None);

        Assert.Equal(["while watching"], _announced.Select(a => a.Description));
    }

    [Fact]
    public async Task Pages_are_refreshed_only_while_they_are_open()
    {
        var refreshes = 0;
        void OnChanged() => refreshes++;

        await _monitor.TickAsync(CancellationToken.None);
        Assert.False(_notifier.HasListeners);

        _notifier.DataChanged += OnChanged;
        await _monitor.TickAsync(CancellationToken.None);
        _notifier.DataChanged -= OnChanged;
        await _monitor.TickAsync(CancellationToken.None);

        Assert.Equal(1, refreshes);
    }

    public void Dispose()
    {
        _monitor.Dispose();
        _factory.Dispose();
    }

    private Task AddAlertAsync(string description) => _factory.SeedAsync(new SuspiciousActivityAlert
    {
        ClientIp = "192.168.1.10", Description = description, DetectedAtUtc = DateTime.UtcNow
    });
}
