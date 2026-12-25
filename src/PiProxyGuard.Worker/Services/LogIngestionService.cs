using Microsoft.Extensions.Options;
using PiProxyGuard.Infrastructure.Options;
using PiProxyGuard.Infrastructure.Parsing;

namespace PiProxyGuard.Worker.Services;

/// <summary>
/// Polls the Squid access log and stores new lines through the <see cref="LogIngestor"/>.
/// A backlog (first start, long downtime) is worked off batch by batch, so memory use
/// does not depend on the size of the log.
/// </summary>
public class LogIngestionService : BackgroundService
{
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly AccessLogOptions _options;
    private readonly ILogger<LogIngestionService> _logger;

    public LogIngestionService(
        IServiceScopeFactory scopeFactory,
        IOptions<AccessLogOptions> options,
        ILogger<LogIngestionService> logger)
    {
        _scopeFactory = scopeFactory;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Log ingestion started for {Path}", _options.Path);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await IngestNewLinesAsync(stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Log ingestion cycle failed");
            }

            await Task.Delay(TimeSpan.FromSeconds(_options.PollIntervalSeconds), stoppingToken);
        }
    }

    private async Task IngestNewLinesAsync(CancellationToken cancellationToken)
    {
        var stored = 0;
        var skipped = 0;
        IngestedBatch batch;
        do
        {
            using var scope = _scopeFactory.CreateScope();
            batch = await scope.ServiceProvider.GetRequiredService<LogIngestor>().IngestBatchAsync(cancellationToken);
            stored += batch.Stored;
            skipped += batch.Skipped;
        }
        while (!batch.EndReached);

        if (skipped > 0)
        {
            _logger.LogWarning("Skipped {Count} log line(s) that are not in the Squid native format", skipped);
        }

        if (stored > 0)
        {
            using var scope = _scopeFactory.CreateScope();
            await scope.ServiceProvider.GetRequiredService<LogIngestor>().DeleteExpiredEntriesAsync(cancellationToken);
            _logger.LogInformation("Ingested {Count} log entries", stored);
        }
    }
}
