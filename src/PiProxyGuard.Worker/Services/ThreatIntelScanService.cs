using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Infrastructure.ThreatIntel;

namespace PiProxyGuard.Worker.Services;

/// <summary>
/// Periodically runs the <see cref="ThreatIntelScanner"/> — turning the on-demand
/// <c>/api/threat-intel/check</c> lookup into proactive, scheduled protection.
/// Reads its configuration from the runtime
/// <see cref="ISecuritySettingsStore"/> each cycle, so it can be enabled/disabled
/// or retuned from the dashboard without a restart. Disabled by default.
/// </summary>
public class ThreatIntelScanService : BackgroundService
{
    private static readonly TimeSpan DisabledPollInterval = TimeSpan.FromSeconds(60);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ISecuritySettingsStore _settings;
    private readonly ILogger<ThreatIntelScanService> _logger;

    public ThreatIntelScanService(
        IServiceScopeFactory scopeFactory,
        ISecuritySettingsStore settings,
        ILogger<ThreatIntelScanService> logger)
    {
        _scopeFactory = scopeFactory;
        _settings = settings;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Background threat-intel scan service started");

        // Let ingestion and the blocklist seed before the first scan.
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(60), stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            var snapshot = _settings.Current;
            TimeSpan delay;

            if (!snapshot.ScanEnabled)
            {
                delay = DisabledPollInterval;
            }
            else
            {
                try
                {
                    using var scope = _scopeFactory.CreateScope();
                    var scanner = scope.ServiceProvider.GetRequiredService<ThreatIntelScanner>();
                    await scanner.ScanAsync(snapshot, stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Threat-intel scan cycle failed");
                }

                delay = TimeSpan.FromHours(Math.Clamp(snapshot.ScanIntervalHours, 1, 168));
            }

            try
            {
                await Task.Delay(delay, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
