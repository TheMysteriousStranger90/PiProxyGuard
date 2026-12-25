using PiProxyGuard.Web.Models;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Common;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;
using PiProxyGuard.Domain.Statistics;
using PiProxyGuard.Infrastructure.Blocklists;
using PiProxyGuard.Infrastructure.Diagnostics;
using PiProxyGuard.Infrastructure.Squid;
using PiProxyGuard.Infrastructure.Tunneling;

namespace PiProxyGuard.Web.Services;

/// <summary>
/// Facade the Blazor dashboard calls instead of injecting scoped repositories
/// straight into components. Each method opens its own DI scope (and therefore
/// its own <see cref="IUnitOfWork"/>/DbContext), runs one operation and disposes
/// it — so a Blazor Server circuit never shares a non-thread-safe DbContext
/// across overlapping renders.
/// </summary>
public sealed class DashboardService
{
    // Ten years, like the REST API; far larger values would overflow the date.
    private const int MaxExpiryHours = 87_600;

    private readonly IServiceScopeFactory _scopeFactory;

    public DashboardService(IServiceScopeFactory scopeFactory) => _scopeFactory = scopeFactory;

    // ---- statistics -------------------------------------------------------

    public Task<TrafficSummary> GetSummaryAsync(DateTime fromUtc, DateTime toUtc, CancellationToken ct = default) =>
        WithUnitOfWork(uow => uow.ProxyLogs.GetTrafficSummaryAsync(fromUtc, toUtc, ct));

    public Task<IReadOnlyList<HostTraffic>> GetTopHostsAsync(DateTime fromUtc, DateTime toUtc, int count,
        CancellationToken ct = default) =>
        WithUnitOfWork(uow => uow.ProxyLogs.GetTopHostsAsync(fromUtc, toUtc, count, ct));

    public Task<IReadOnlyList<ClientTraffic>> GetTopClientsAsync(DateTime fromUtc, DateTime toUtc, int count,
        CancellationToken ct = default) =>
        WithUnitOfWork(uow => uow.ProxyLogs.GetTopClientsAsync(fromUtc, toUtc, count, ct));

    public Task<IReadOnlyList<TimelineBucket>> GetTimelineAsync(DateTime fromUtc, DateTime toUtc,
        TimelineInterval interval, CancellationToken ct = default) =>
        WithUnitOfWork(uow => uow.ProxyLogs.GetTimelineAsync(fromUtc, toUtc, interval, ct));

    public Task<IReadOnlyList<StatusCodeCount>> GetStatusCodesAsync(DateTime fromUtc, DateTime toUtc,
        CancellationToken ct = default) =>
        WithUnitOfWork(uow => uow.ProxyLogs.GetStatusCodeBreakdownAsync(fromUtc, toUtc, ct));

    public async Task<List<CategoryTrafficDto>> GetCategoriesAsync(DateTime fromUtc, DateTime toUtc, int sampleHosts,
        CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var categorizer = scope.ServiceProvider.GetRequiredService<IDomainCategorizer>();
        var hosts = await uow.ProxyLogs.GetTopHostsAsync(fromUtc, toUtc, sampleHosts, ct).ConfigureAwait(false);
        return hosts
            .GroupBy(h => categorizer.Categorize(h.Host))
            .Select(g => new CategoryTrafficDto(g.Key.ToString(), g.Sum(x => x.Requests), g.Sum(x => x.Bytes)))
            .OrderByDescending(c => c.Requests)
            .ToList();
    }

    // ---- blocklist --------------------------------------------------------

    public async Task<List<BlockedDomainDto>> GetBlockedAsync(string? source, string? search, int count,
        CancellationToken ct = default)
    {
        BlockSource? parsed = null;
        if (!string.IsNullOrEmpty(source) && Enum.TryParse<BlockSource>(source, true, out var value))
        {
            parsed = value;
        }

        return await WithUnitOfWork(async uow =>
        {
            var domains = await uow.BlockedDomains.SearchAsync(parsed, search, count, ct).ConfigureAwait(false);
            return domains
                .Select(d => new BlockedDomainDto(d.Id, d.Domain, d.Source.ToString(), d.Reason, d.CreatedAtUtc,
                    d.IsActive, d.ExpiresAtUtc))
                .ToList();
        }).ConfigureAwait(false);
    }

    public async Task<MutationResult> AddBlockedAsync(string rawDomain, string? reason, int? expiresInHours,
        CancellationToken ct = default)
    {
        var domain = DomainUtils.NormalizeDomain(rawDomain);
        if (domain is null)
        {
            return MutationResult.Fail($"'{rawDomain}' is not a valid domain.");
        }

        if (expiresInHours is < 0 or > MaxExpiryHours)
        {
            return MutationResult.Fail($"The TTL must be between 0 and {MaxExpiryHours} hours.");
        }

        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var updater = scope.ServiceProvider.GetRequiredService<BlocklistUpdater>();

        if (await uow.BlockedDomains.FindByDomainAsync(domain, ct).ConfigureAwait(false) is not null)
        {
            return MutationResult.Fail($"'{domain}' is already blocked.");
        }

        uow.BlockedDomains.Add(new BlockedDomain
        {
            Domain = domain,
            Source = BlockSource.Manual,
            Reason = reason,
            CreatedAtUtc = DateTime.UtcNow,
            IsActive = true,
            ExpiresAtUtc = expiresInHours is > 0 ? DateTime.UtcNow.AddHours(expiresInHours.Value) : null
        });
        await uow.SaveChangesAsync(ct).ConfigureAwait(false);
        var update = await updater.RebuildAclAsync(ct).ConfigureAwait(false);
        return MutationResult.Saved(update.Acl);
    }

    public async Task<MutationResult> RemoveBlockedAsync(long id, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var updater = scope.ServiceProvider.GetRequiredService<BlocklistUpdater>();

        var entity = await uow.BlockedDomains.GetByIdAsync(id, ct).ConfigureAwait(false);
        if (entity is null)
        {
            return MutationResult.Fail("This entry no longer exists.");
        }

        var domain = entity.Domain;
        var feedManaged = entity.Source is BlockSource.Feed or BlockSource.Auto;

        uow.BlockedDomains.Remove(entity);

        // Feed/auto entries are re-created on the next feed sync unless we record an
        // explicit "don't block" decision. Allowlisting the domain makes the removal
        // stick (and the domain moves to the Allowlist tab, where it can be undone).
        if (feedManaged &&
            await uow.AllowedDomains.FindByDomainAsync(domain, ct).ConfigureAwait(false) is null)
        {
            uow.AllowedDomains.Add(new AllowedDomain
            {
                Domain = domain,
                Reason = "Removed from blocklist",
                CreatedAtUtc = DateTime.UtcNow
            });
        }

        await uow.SaveChangesAsync(ct).ConfigureAwait(false);
        var update = await updater.RebuildAclAsync(ct).ConfigureAwait(false);
        return MutationResult.Saved(update.Acl);
    }

    public async Task<BlocklistUpdateResult> RefreshFeedsAsync(CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var updater = scope.ServiceProvider.GetRequiredService<BlocklistUpdater>();
        return await updater.UpdateAsync(ct).ConfigureAwait(false);
    }

    // ---- allowlist --------------------------------------------------------

    public async Task<List<AllowedDomainDto>>
        GetAllowedAsync(string? search, int count, CancellationToken ct = default) =>
        await WithUnitOfWork(async uow =>
        {
            var domains = await uow.AllowedDomains.SearchAsync(search, count, ct).ConfigureAwait(false);
            return domains.Select(d => new AllowedDomainDto(d.Id, d.Domain, d.Reason, d.CreatedAtUtc)).ToList();
        }).ConfigureAwait(false);

    public async Task<MutationResult> AddAllowedAsync(string rawDomain, string? reason, CancellationToken ct = default)
    {
        var domain = DomainUtils.NormalizeDomain(rawDomain);
        if (domain is null)
        {
            return MutationResult.Fail($"'{rawDomain}' is not a valid domain.");
        }

        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var updater = scope.ServiceProvider.GetRequiredService<BlocklistUpdater>();

        if (await uow.AllowedDomains.FindByDomainAsync(domain, ct).ConfigureAwait(false) is not null)
        {
            return MutationResult.Fail($"'{domain}' is already allowlisted.");
        }

        uow.AllowedDomains.Add(new AllowedDomain { Domain = domain, Reason = reason, CreatedAtUtc = DateTime.UtcNow });
        await uow.SaveChangesAsync(ct).ConfigureAwait(false);
        var update = await updater.RebuildAclAsync(ct).ConfigureAwait(false);
        return MutationResult.Saved(update.Acl);
    }

    public async Task<MutationResult> RemoveAllowedAsync(long id, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var updater = scope.ServiceProvider.GetRequiredService<BlocklistUpdater>();

        var entity = await uow.AllowedDomains.GetByIdAsync(id, ct).ConfigureAwait(false);
        if (entity is null)
        {
            return MutationResult.Fail("This entry no longer exists.");
        }

        uow.AllowedDomains.Remove(entity);
        await uow.SaveChangesAsync(ct).ConfigureAwait(false);

        // A full update, not just a rebuild: while a domain is allowlisted its feed entry may
        // be missing from the database, and only the feeds can bring the block back.
        var update = await updater.UpdateAsync(ct).ConfigureAwait(false);
        return MutationResult.Saved(update.Acl);
    }

    // ---- upstream tunnel --------------------------------------------------

    public async Task<List<TunneledDomainDto>>
        GetTunneledAsync(string? search, int count, CancellationToken ct = default) =>
        await WithUnitOfWork(async uow =>
        {
            var domains = await uow.TunneledDomains.SearchAsync(search, count, ct).ConfigureAwait(false);
            return domains.Select(d => new TunneledDomainDto(d.Id, d.Domain, d.Reason, d.CreatedAtUtc)).ToList();
        }).ConfigureAwait(false);

    public async Task<MutationResult> AddTunneledAsync(string rawDomain, string? reason, CancellationToken ct = default)
    {
        var domain = DomainUtils.NormalizeDomain(rawDomain);
        if (domain is null)
        {
            return MutationResult.Fail($"'{rawDomain}' is not a valid domain.");
        }

        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var updater = scope.ServiceProvider.GetRequiredService<TunnelAclUpdater>();

        if (await uow.TunneledDomains.FindByDomainAsync(domain, ct).ConfigureAwait(false) is not null)
        {
            return MutationResult.Fail($"'{domain}' is already tunneled.");
        }

        uow.TunneledDomains.Add(new TunneledDomain
            { Domain = domain, Reason = reason, CreatedAtUtc = DateTime.UtcNow });
        await uow.SaveChangesAsync(ct).ConfigureAwait(false);
        var update = await updater.UpdateAsync(ct).ConfigureAwait(false);
        return MutationResult.Saved(update);
    }

    public async Task<MutationResult> RemoveTunneledAsync(long id, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var updater = scope.ServiceProvider.GetRequiredService<TunnelAclUpdater>();

        var entity = await uow.TunneledDomains.GetByIdAsync(id, ct).ConfigureAwait(false);
        if (entity is null)
        {
            return MutationResult.Fail("This entry no longer exists.");
        }

        uow.TunneledDomains.Remove(entity);
        await uow.SaveChangesAsync(ct).ConfigureAwait(false);
        var update = await updater.UpdateAsync(ct).ConfigureAwait(false);
        return MutationResult.Saved(update);
    }

    // ---- alerts -----------------------------------------------------------

    public async Task<List<AlertDto>>
        GetAlertsAsync(bool onlyUnacknowledged, int count, CancellationToken ct = default) =>
        await WithUnitOfWork(async uow =>
        {
            var alerts = await uow.Alerts.GetAlertsAsync(onlyUnacknowledged, count, ct).ConfigureAwait(false);
            return alerts
                .Select(a => new AlertDto(a.Id, a.ClientIp, a.Type.ToString(), a.Description,
                    a.WindowStartUtc, a.WindowEndUtc, a.DetectedAtUtc, a.IsAcknowledged))
                .ToList();
        }).ConfigureAwait(false);

    public async Task<bool> AcknowledgeAlertAsync(long id, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var alert = await uow.Alerts.GetByIdAsync(id, ct).ConfigureAwait(false);
        if (alert is null)
        {
            return false;
        }

        alert.IsAcknowledged = true;
        await uow.SaveChangesAsync(ct).ConfigureAwait(false);
        return true;
    }

    /// <summary>Count of open (unacknowledged) alerts. Backs the nav badge.</summary>
    public async Task<int> GetOpenAlertCountAsync(CancellationToken ct = default) =>
        await WithUnitOfWork(uow => uow.Alerts.GetOpenAlertCountAsync(ct)).ConfigureAwait(false);

    /// <summary>Highest alert id currently stored (0 when there are none). Used by the live monitor.</summary>
    public async Task<long> GetLatestAlertIdAsync(CancellationToken ct = default)
    {
        var latest = await WithUnitOfWork(uow => uow.Alerts.GetAlertsAsync(false, 1, ct)).ConfigureAwait(false);
        return latest.Count > 0 ? latest[0].Id : 0L;
    }

    // ---- diagnostics ------------------------------------------------------

    public async Task<DiagnosticsReport> GetDiagnosticsAsync(CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var diagnostics = scope.ServiceProvider.GetRequiredService<SystemDiagnostics>();
        return await diagnostics.RunAsync(ct).ConfigureAwait(false);
    }

    // ---- notifications ----------------------------------------------------

    public async Task<NotificationSettingsViewModel> GetNotificationSettingsAsync(CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<INotificationSettingsStore>();
        var s = await store.GetAsync(ct).ConfigureAwait(false);

        return new NotificationSettingsViewModel(
            s.MinimumSeverity.ToString(),
            s.TelegramEnabled,
            !string.IsNullOrWhiteSpace(s.TelegramBotToken),
            SecretMask.Preview(s.TelegramBotToken),
            s.TelegramChatId,
            s.EmailEnabled,
            s.EmailHost,
            s.EmailPort,
            s.EmailUseSsl,
            s.EmailUsername,
            !string.IsNullOrWhiteSpace(s.EmailPassword),
            s.EmailFrom,
            s.EmailTo);
    }

    public async Task<MutationResult> SaveNotificationSettingsAsync(NotificationSettingsInput input,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);

        using var scope = _scopeFactory.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<INotificationSettingsStore>();
        var current = await store.GetAsync(ct).ConfigureAwait(false);

        if (input.EmailPort is < 0 or > 65_535)
        {
            return MutationResult.Fail("The e-mail port must be between 1 and 65535.");
        }

        var severity = Enum.TryParse<NotificationSeverity>(input.MinimumSeverity, true, out var parsed)
                       && Enum.IsDefined(parsed)
            ? parsed
            : current.MinimumSeverity;

        // A blank secret means "keep the stored one" — the browser never sees it.
        var token = string.IsNullOrWhiteSpace(input.TelegramBotToken)
            ? current.TelegramBotToken
            : input.TelegramBotToken.Trim();
        var password = string.IsNullOrWhiteSpace(input.EmailPassword)
            ? current.EmailPassword
            : input.EmailPassword.Trim();

        if (input.TelegramEnabled &&
            (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(input.TelegramChatId)))
        {
            return MutationResult.Fail("Telegram needs a bot token and a chat id.");
        }

        if (input.EmailEnabled &&
            (string.IsNullOrWhiteSpace(input.EmailHost) ||
             string.IsNullOrWhiteSpace(input.EmailFrom) ||
             string.IsNullOrWhiteSpace(input.EmailTo)))
        {
            return MutationResult.Fail("E-mail needs a host, a from address and at least one recipient.");
        }

        var snapshot = new NotificationSettingsSnapshot(
            severity,
            input.TelegramEnabled,
            token,
            input.TelegramChatId,
            input.EmailEnabled,
            input.EmailHost,
            input.EmailPort > 0 ? input.EmailPort : 587,
            input.EmailUseSsl,
            input.EmailUsername,
            password,
            input.EmailFrom,
            input.EmailTo);

        await store.SaveAsync(snapshot, ct).ConfigureAwait(false);
        return MutationResult.Ok();
    }

    /// <summary>
    /// Sends a test message through one channel ("Telegram" or "Email") using the
    /// currently saved settings, so the user can verify them from the dashboard.
    /// </summary>
    public async Task<MutationResult> SendTestNotificationAsync(string channel, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var senders = scope.ServiceProvider.GetServices<INotificationSender>();
        var sender = senders.FirstOrDefault(x => string.Equals(x.Channel, channel, StringComparison.OrdinalIgnoreCase));

        if (sender is null)
        {
            return MutationResult.Fail($"Unknown channel '{channel}'.");
        }

        if (!sender.IsEnabled)
        {
            return MutationResult.Fail($"{sender.Channel} is not enabled and configured. Save the settings first.");
        }

        var message = new NotificationMessage(
            "Test notification",
            $"This is a PiProxyGuard test message sent at {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC.",
            NotificationSeverity.Critical);

        var ok = await sender.SendAsync(message, ct).ConfigureAwait(false);
        return ok
            ? MutationResult.Ok()
            : MutationResult.Fail($"{sender.Channel} test failed — check the token/credentials and the server logs.");
    }

    // ---- security / integration settings ---------------------------------

    public async Task<SecuritySettingsViewModel> GetSecuritySettingsAsync(CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<ISecuritySettingsStore>();
        var geoIp = scope.ServiceProvider.GetRequiredService<IGeoIpResolver>();
        var s = await store.GetAsync(ct).ConfigureAwait(false);

        return new SecuritySettingsViewModel(
            s.GeoIpCountryDatabasePath,
            s.GeoIpAsnDatabasePath,
            geoIp.IsEnabled,
            s.UrlhausEnabled,
            !string.IsNullOrWhiteSpace(s.UrlhausAuthKey),
            SecretMask.Preview(s.UrlhausAuthKey),
            s.VirusTotalConfigured,
            SecretMask.Preview(s.VirusTotalApiKey),
            s.AbuseIpDbConfigured,
            SecretMask.Preview(s.AbuseIpDbApiKey),
            s.AbuseIpDbScoreThreshold,
            s.DailyDigestEnabled,
            s.DailyReportHour,
            s.DigestWindowHours,
            s.ScanEnabled,
            s.ScanIntervalHours,
            s.ScanLookbackHours,
            s.ScanTopDomains,
            s.ScanRequestDelayMs,
            s.ScanAutoBlock,
            s.ScanAutoBlockTtlHours);
    }

    public async Task<MutationResult> SaveSecuritySettingsAsync(SecuritySettingsInput input,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(input);

        using var scope = _scopeFactory.CreateScope();
        var store = scope.ServiceProvider.GetRequiredService<ISecuritySettingsStore>();
        var current = await store.GetAsync(ct).ConfigureAwait(false);

        // A blank API key means "keep the stored one" — the browser never sees it.
        var urlhausKey = string.IsNullOrWhiteSpace(input.UrlhausAuthKey)
            ? current.UrlhausAuthKey
            : input.UrlhausAuthKey.Trim();
        var virusTotalKey = string.IsNullOrWhiteSpace(input.VirusTotalApiKey)
            ? current.VirusTotalApiKey
            : input.VirusTotalApiKey.Trim();
        var abuseKey = string.IsNullOrWhiteSpace(input.AbuseIpDbApiKey)
            ? current.AbuseIpDbApiKey
            : input.AbuseIpDbApiKey.Trim();

        // Preserve DigestTitle/DigestSeverity (config-only) via the record copy.
        var snapshot = current with
        {
            GeoIpCountryDatabasePath = NullIfBlank(input.GeoIpCountryDatabasePath),
            GeoIpAsnDatabasePath = NullIfBlank(input.GeoIpAsnDatabasePath),
            UrlhausEnabled = input.UrlhausEnabled,
            UrlhausAuthKey = urlhausKey,
            VirusTotalApiKey = virusTotalKey,
            AbuseIpDbApiKey = abuseKey,
            AbuseIpDbScoreThreshold = Math.Clamp(input.AbuseIpDbScoreThreshold, 1, 100),
            DailyDigestEnabled = input.DailyDigestEnabled,
            DailyReportHour = Math.Clamp(input.DailyReportHour, 0, 23),
            DigestWindowHours = Math.Clamp(input.DigestWindowHours, 1, 720),
            ScanEnabled = input.ScanEnabled,
            ScanIntervalHours = Math.Clamp(input.ScanIntervalHours, 1, 168),
            ScanLookbackHours = Math.Clamp(input.ScanLookbackHours, 1, 720),
            ScanTopDomains = Math.Clamp(input.ScanTopDomains, 1, 1000),
            ScanRequestDelayMs = Math.Clamp(input.ScanRequestDelayMs, 0, 60000),
            ScanAutoBlock = input.ScanAutoBlock,
            ScanAutoBlockTtlHours = Math.Max(0, input.ScanAutoBlockTtlHours)
        };

        await store.SaveAsync(snapshot, ct).ConfigureAwait(false);
        return MutationResult.Ok();
    }

    /// <summary>Top client devices for the window, enriched with their GeoIP country.</summary>
    public async Task<List<ClientTrafficView>> GetTopDevicesAsync(DateTime fromUtc, DateTime toUtc, int count,
        CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var geoIp = scope.ServiceProvider.GetRequiredService<IGeoIpResolver>();

        var clients = await uow.ProxyLogs.GetTopClientsAsync(fromUtc, toUtc, count, ct).ConfigureAwait(false);
        return clients
            .Select(c =>
            {
                var geo = geoIp.Resolve(c.ClientIp);
                return new ClientTrafficView(
                    c.ClientIp, c.Requests, c.Bytes, c.DeniedRequests, geo.CountryIsoCode, geo.CountryName);
            })
            .ToList();
    }

    /// <summary>Traffic grouped by the GeoIP country of the client IPs in the window.</summary>
    public async Task<List<CountryTraffic>> GetCountriesAsync(DateTime fromUtc, DateTime toUtc,
        int sampleClients = 2000, CancellationToken ct = default)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        var geoIp = scope.ServiceProvider.GetRequiredService<IGeoIpResolver>();
        sampleClients = Math.Clamp(sampleClients, 1, 5000);

        var clients = await uow.ProxyLogs.GetTopClientsAsync(fromUtc, toUtc, sampleClients, ct).ConfigureAwait(false);
        return clients
            .GroupBy(c =>
            {
                var geo = geoIp.Resolve(c.ClientIp);
                return (Code: geo.CountryIsoCode ?? "??", Name: geo.CountryName ?? "Unknown");
            })
            .Select(g => new CountryTraffic(
                g.Key.Code,
                g.Key.Name,
                g.Sum(x => x.Requests),
                g.Sum(x => x.Bytes),
                g.Sum(x => x.DeniedRequests),
                g.Select(x => x.ClientIp).Distinct(StringComparer.OrdinalIgnoreCase).Count()))
            .OrderByDescending(c => c.Requests)
            .ToList();
    }

    private static string? NullIfBlank(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    // ---- helpers ----------------------------------------------------------

    private async Task<T> WithUnitOfWork<T>(Func<IUnitOfWork, Task<T>> operation)
    {
        using var scope = _scopeFactory.CreateScope();
        var uow = scope.ServiceProvider.GetRequiredService<IUnitOfWork>();
        return await operation(uow).ConfigureAwait(false);
    }
}

/// <summary>
/// Result of a create/update/delete operation surfaced to the UI. A successful operation
/// can carry a <paramref name="Warning"/>, e.g. a rule that is stored but not active yet.
/// </summary>
public sealed record MutationResult(bool Success, string? Error, string? Warning = null)
{
    /// <summary>What to show in red, if anything.</summary>
    public string? Problem => Error ?? Warning;

    /// <summary>The change is stored; warns when Squid did not take it over.</summary>
    public static MutationResult Saved(AclWriteResult acl) =>
        new(true, null, acl == AclWriteResult.NotApplied ? DomainAclWriter.NotAppliedMessage : null);

    public static MutationResult Ok() => new(true, null);
    public static MutationResult Fail(string error) => new(false, error);
}
