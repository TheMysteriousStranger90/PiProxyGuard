using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Common;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;
using PiProxyGuard.Infrastructure.Blocklists;

namespace PiProxyGuard.Infrastructure.ThreatIntel;

/// <summary>
/// One pass of the background threat-intel scan: takes the busiest recent hosts,
/// checks each against the enabled providers and (optionally) auto-blocks the
/// malicious ones, effective in Squid right away. Hosts already covered by the
/// blocklist or the allowlist are skipped, a delay between lookups respects the
/// provider rate limits, and findings go to the notification channels.
/// </summary>
public class ThreatIntelScanner
{
    private readonly IUnitOfWork _unitOfWork;
    private readonly IThreatIntelClient _threatIntel;
    private readonly BlocklistUpdater _blocklistUpdater;
    private readonly INotificationDispatcher _notifications;
    private readonly ILogger<ThreatIntelScanner> _logger;

    public ThreatIntelScanner(
        IUnitOfWork unitOfWork,
        IThreatIntelClient threatIntel,
        BlocklistUpdater blocklistUpdater,
        INotificationDispatcher notifications,
        ILogger<ThreatIntelScanner> logger)
    {
        _unitOfWork = unitOfWork;
        _threatIntel = threatIntel;
        _blocklistUpdater = blocklistUpdater;
        _notifications = notifications;
        _logger = logger;
    }

    /// <summary>Runs one scan with the given settings. Returns the number of malicious hosts found.</summary>
    public async Task<int> ScanAsync(SecuritySettingsSnapshot settings, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(settings);

        if (!_threatIntel.IsEnabled)
        {
            _logger.LogWarning("Threat-intel scan skipped: no provider has an API key");
            return 0;
        }

        var toUtc = DateTime.UtcNow;
        var fromUtc = toUtc.AddHours(-Math.Clamp(settings.ScanLookbackHours, 1, 720));
        var topCount = Math.Clamp(settings.ScanTopDomains, 1, 1000);

        var hosts = await _unitOfWork.ProxyLogs.GetTopHostsAsync(fromUtc, toUtc, topCount, cancellationToken);
        if (hosts.Count == 0)
        {
            return 0;
        }

        var covered = (await _unitOfWork.BlockedDomains.GetActiveDomainNamesAsync(cancellationToken))
            .Concat(await _unitOfWork.AllowedDomains.GetAllDomainNamesAsync(cancellationToken))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var findings = new List<string>();
        var attempted = 0;
        var uncheckedCount = 0;
        string? lastFailure = null;
        var blocked = 0;
        var delay = Math.Clamp(settings.ScanRequestDelayMs, 0, 60000);

        foreach (var host in hosts.Where(h => !DomainUtils.IsCoveredBy(h.Host, covered)))
        {
            var verdict = await _threatIntel.CheckDomainAsync(host.Host, cancellationToken);
            attempted++;
            if (verdict.Status == ThreatStatus.Unknown)
            {
                uncheckedCount++;
                lastFailure = verdict.Details;
            }

            if (verdict.IsMalicious)
            {
                findings.Add($"{host.Host} — {verdict.Source}: {verdict.Details}");

                if (settings.ScanAutoBlock
                    && await AutoBlockAsync(
                        host.Host, covered, verdict, settings.ScanAutoBlockTtlHours, cancellationToken))
                {
                    blocked++;
                }
            }

            if (delay > 0)
            {
                await Task.Delay(delay, cancellationToken);
            }
        }

        try
        {
            if (blocked > 0)
            {
                await _unitOfWork.SaveChangesAsync(cancellationToken);
                _logger.LogWarning("Threat-intel scan auto-blocked {Count} malicious host(s)", blocked);
                await _blocklistUpdater.RebuildAclAsync(cancellationToken);
            }
        }
        finally
        {
            // The user must hear about the findings even when the ACL cannot be written.
            if (findings.Count > 0)
            {
                await NotifyAsync(findings, blocked, cancellationToken);
            }
        }

        _logger.LogInformation(
            "Threat-intel scan completed: {Checked} host(s) checked, {Malicious} malicious",
            attempted - uncheckedCount, findings.Count);
        if (uncheckedCount > 0)
        {
            _logger.LogWarning(
                "{Unchecked} of {Total} host(s) could not be checked, last reason: {Reason}",
                uncheckedCount, attempted, lastFailure);
        }

        return findings.Count;
    }

    private async Task<bool> AutoBlockAsync(
        string host, HashSet<string> covered, ThreatVerdict verdict, int ttlHours,
        CancellationToken cancellationToken)
    {
        // Normalizing drops IP literals, which a dstdomain ACL cannot express, and merges
        // spellings such as "example.com" and "example.com.".
        if (DomainUtils.NormalizeDomain(host) is not { } domain
            || !covered.Add(domain)
            || await _unitOfWork.BlockedDomains.FindByDomainAsync(domain, cancellationToken) is not null)
        {
            return false;
        }

        var now = DateTime.UtcNow;
        _unitOfWork.BlockedDomains.Add(new BlockedDomain
        {
            Domain = domain,
            Source = BlockSource.Auto,
            Reason = $"Threat-intel ({verdict.Source}): {verdict.Details}",
            CreatedAtUtc = now,
            IsActive = true,
            ExpiresAtUtc = ttlHours > 0 ? now.AddHours(ttlHours) : null
        });

        return true;
    }

    private async Task NotifyAsync(List<string> findings, int blocked, CancellationToken cancellationToken)
    {
        if (!_notifications.HasEnabledChannels)
        {
            return;
        }

        var lines = findings.Take(20).Select(f => $"• {f}");
        var more = findings.Count > 20 ? $"\n… and {findings.Count - 20} more" : string.Empty;
        var blockedNote = blocked > 0 ? $" ({blocked} auto-blocked)" : string.Empty;

        var message = new NotificationMessage(
            $"Threat-intel scan: {findings.Count} malicious host(s){blockedNote}",
            string.Join('\n', lines) + more,
            NotificationSeverity.Critical);

        await _notifications.DispatchAsync(message, cancellationToken);
    }
}
