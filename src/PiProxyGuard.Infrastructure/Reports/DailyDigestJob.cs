using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Entities;

namespace PiProxyGuard.Infrastructure.Reports;

/// <summary>What one check of the digest schedule led to.</summary>
public enum DigestOutcome
{
    /// <summary>Switched off, outside the scheduled hour or already sent today.</summary>
    NotDue = 0,

    /// <summary>At least one channel delivered the digest.</summary>
    Delivered = 1,

    /// <summary>It was due but no channel delivered it; worth another attempt.</summary>
    NotDelivered = 2
}

/// <summary>
/// Sends the traffic-and-security digest once per local day during the configured hour.
/// The day it was sent is stored in the database, so a restart within that hour does not
/// send it again, and it is stored only after a delivery, so a failure can be retried.
/// </summary>
public class DailyDigestJob
{
    /// <summary>Name of the job in <see cref="JobState"/>.</summary>
    public const string Name = "daily-digest";

    private readonly IUnitOfWork _unitOfWork;
    private readonly DigestReportBuilder _reportBuilder;
    private readonly INotificationDispatcher _notifications;
    private readonly ISecuritySettingsStore _settings;
    private readonly ILogger<DailyDigestJob> _logger;

    public DailyDigestJob(
        IUnitOfWork unitOfWork,
        DigestReportBuilder reportBuilder,
        INotificationDispatcher notifications,
        ISecuritySettingsStore settings,
        ILogger<DailyDigestJob> logger)
    {
        _unitOfWork = unitOfWork;
        _reportBuilder = reportBuilder;
        _notifications = notifications;
        _settings = settings;
        _logger = logger;
    }

    /// <summary>Sends the digest when it is due at the given local time.</summary>
    public async Task<DigestOutcome> RunIfDueAsync(DateTimeOffset localNow, CancellationToken cancellationToken)
    {
        var settings = await _settings.GetAsync(cancellationToken);
        if (!settings.DailyDigestEnabled || localNow.Hour != Math.Clamp(settings.DailyReportHour, 0, 23))
        {
            return DigestOutcome.NotDue;
        }

        var state = await _unitOfWork.JobStates.GetByNameAsync(Name, cancellationToken);
        if (state is not null
            && new DateTimeOffset(state.LastRunUtc).ToOffset(localNow.Offset).Date == localNow.Date)
        {
            return DigestOutcome.NotDue;
        }

        if (!_notifications.HasEnabledChannels)
        {
            _logger.LogWarning("The daily digest is due but no notification channel is enabled");
            return DigestOutcome.NotDelivered;
        }

        var toUtc = localNow.UtcDateTime;
        var report = await _reportBuilder.BuildAsync(
            toUtc.AddHours(-Math.Max(1, settings.DigestWindowHours)), toUtc, settings.DigestTitle, cancellationToken);
        var delivered = await _notifications.DispatchAsync(
            new NotificationMessage(report.Title, report.PlainText, settings.DigestSeverity), cancellationToken);
        if (delivered == 0)
        {
            _logger.LogWarning(
                "The daily digest was not delivered: every channel failed or its severity {Severity} is below the minimum",
                settings.DigestSeverity);
            return DigestOutcome.NotDelivered;
        }

        if (state is null)
        {
            state = new JobState { Name = Name };
            _unitOfWork.JobStates.Add(state);
        }

        state.LastRunUtc = toUtc;
        await _unitOfWork.SaveChangesAsync(cancellationToken);
        _logger.LogInformation("Daily digest delivered to {Count} channel(s)", delivered);
        return DigestOutcome.Delivered;
    }
}
