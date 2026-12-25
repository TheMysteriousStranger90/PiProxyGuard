using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Infrastructure.Options;

namespace PiProxyGuard.Infrastructure.Parsing;

/// <summary>What one batch contributed; <paramref name="EndReached"/> means the reader caught up.</summary>
public sealed record IngestedBatch(int Stored, int Skipped, bool EndReached);

/// <summary>
/// Stores one batch of new access-log lines. The entries and the read position are saved
/// in the same transaction, so a crash or a locked database can neither lose nor repeat
/// lines. Use a fresh DI scope per batch to keep the change tracker small.
/// </summary>
public class LogIngestor
{
    private readonly IUnitOfWork _unitOfWork;
    private readonly IProxyLogParser _parser;
    private readonly AccessLogOptions _options;
    private readonly ILogger<LogIngestor> _logger;

    public LogIngestor(
        IUnitOfWork unitOfWork,
        IProxyLogParser parser,
        IOptions<AccessLogOptions> options,
        ILogger<LogIngestor> logger)
    {
        _unitOfWork = unitOfWork;
        _parser = parser;
        _options = options.Value;
        _logger = logger;
    }

    public async Task<IngestedBatch> IngestBatchAsync(CancellationToken cancellationToken)
    {
        var state = await _unitOfWork.IngestionStates.GetByFilePathAsync(_options.Path, cancellationToken);
        if (state is null)
        {
            state = new LogIngestionState { FilePath = _options.Path };
            _unitOfWork.IngestionStates.Add(state);
        }

        var batch = LogFileTailer.ReadBatch(
            _options.Path, new LogPosition(state.Offset, state.FirstLineFingerprint), Math.Max(1, _options.BatchSize));
        if (batch.PreviousFileMissing)
        {
            _logger.LogWarning(
                "{Path} was rotated and the previous file is gone; its last lines may be missing", _options.Path);
        }

        var entries = new List<ProxyLogEntry>(batch.Lines.Count);
        foreach (var line in batch.Lines)
        {
            if (_parser.TryParse(line, out var entry) && entry is not null)
            {
                entries.Add(entry);
            }
        }

        _unitOfWork.ProxyLogs.AddRange(entries);

        // The heartbeat advances even without new lines, so the diagnostics freshness check
        // sees a live poller and an idle proxy is not reported as an ingestion failure.
        state.Offset = batch.Position.Offset;
        state.FirstLineFingerprint = batch.Position.Fingerprint;
        state.UpdatedAtUtc = DateTime.UtcNow;
        await _unitOfWork.SaveChangesAsync(cancellationToken);

        return new IngestedBatch(entries.Count, batch.Lines.Count - entries.Count, batch.EndReached);
    }

    /// <summary>Deletes entries older than the configured retention.</summary>
    public async Task DeleteExpiredEntriesAsync(CancellationToken cancellationToken)
    {
        if (_options.RetentionDays > 0)
        {
            await _unitOfWork.ProxyLogs.DeleteOlderThanAsync(
                DateTime.UtcNow.AddDays(-_options.RetentionDays), cancellationToken);
        }
    }
}
