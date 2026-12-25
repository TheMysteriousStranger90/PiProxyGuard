using PiProxyGuard.Infrastructure.Reports;

namespace PiProxyGuard.Worker.Services;

/// <summary>
/// Checks every minute whether the daily digest is due and runs the
/// <see cref="DailyDigestJob"/>. The schedule comes from the runtime settings, so it can
/// be changed from the dashboard without a restart.
/// </summary>
public class ScheduledReportService : BackgroundService
{
    private static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(1);

    // A failing mail server should not be tried every minute.
    private static readonly TimeSpan RetryInterval = TimeSpan.FromMinutes(10);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly ILogger<ScheduledReportService> _logger;

    public ScheduledReportService(IServiceScopeFactory scopeFactory, ILogger<ScheduledReportService> logger)
    {
        _scopeFactory = scopeFactory;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Scheduled digest service started");

        while (!stoppingToken.IsCancellationRequested)
        {
            var delay = PollInterval;
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var job = scope.ServiceProvider.GetRequiredService<DailyDigestJob>();

                // The digest hour is deliberately local time.
                if (await job.RunIfDueAsync(DateTimeOffset.Now, stoppingToken) == DigestOutcome.NotDelivered)
                {
                    delay = RetryInterval;
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                delay = RetryInterval;
                _logger.LogError(ex, "Scheduled digest cycle failed");
            }

            await Task.Delay(delay, stoppingToken);
        }
    }
}
