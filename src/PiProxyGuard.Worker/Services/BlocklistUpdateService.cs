using Microsoft.Extensions.Options;
using PiProxyGuard.Infrastructure.Blocklists;
using PiProxyGuard.Infrastructure.Squid;
using PiProxyGuard.Infrastructure.Options;
using PiProxyGuard.Infrastructure.Tunneling;

namespace PiProxyGuard.Worker.Services;

/// <summary>
/// Downloads fresh blocklist feeds on startup and then on the configured interval.
/// In between it regularly reconciles the Squid ACL with the database, which releases
/// expired blocks on time and repairs an ACL that could not be written earlier.
/// </summary>
public class BlocklistUpdateService : BackgroundService
{
    private static readonly TimeSpan ReconcileInterval = TimeSpan.FromMinutes(5);

    private readonly IServiceScopeFactory _scopeFactory;
    private readonly BlocklistOptions _options;
    private readonly ILogger<BlocklistUpdateService> _logger;

    public BlocklistUpdateService(
        IServiceScopeFactory scopeFactory,
        IOptions<BlocklistOptions> options,
        ILogger<BlocklistUpdateService> logger)
    {
        _scopeFactory = scopeFactory;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Blocklist updater started: {FeedCount} feeds, every {Hours} h",
            _options.Feeds.Count, _options.UpdateIntervalHours);

        // Seed an empty ACL immediately so Squid can start (and stay healthy)
        // even before the first feed download completes — otherwise squid.conf
        // references a file that does not exist yet ("Can not open file ...").
        try
        {
            using var seedScope = _scopeFactory.CreateScope();
            var aclWriter = seedScope.ServiceProvider.GetRequiredService<SquidAclWriter>();
            await aclWriter.EnsureAclFileExistsAsync(stoppingToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not seed initial ACL file");
        }

        // Seed the upstream-tunnel ACL and bring it in sync with the database so
        // Squid's cache_peer rules can reference it immediately, even before any
        // dashboard edit. Harmless when the tunnel feature is not enabled.
        try
        {
            using var tunnelScope = _scopeFactory.CreateScope();
            var tunnelWriter = tunnelScope.ServiceProvider.GetRequiredService<TunnelAclWriter>();
            await tunnelWriter.EnsureAclFileExistsAsync(stoppingToken);
            var tunnelUpdater = tunnelScope.ServiceProvider.GetRequiredService<TunnelAclUpdater>();
            await tunnelUpdater.UpdateAsync(stoppingToken);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not seed initial upstream-tunnel ACL file");
        }

        var nextFeedUpdateUtc = DateTime.UtcNow;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = _scopeFactory.CreateScope();
                var updater = scope.ServiceProvider.GetRequiredService<BlocklistUpdater>();
                if (DateTime.UtcNow >= nextFeedUpdateUtc)
                {
                    nextFeedUpdateUtc = DateTime.UtcNow.AddHours(_options.UpdateIntervalHours);
                    await updater.UpdateAsync(stoppingToken);
                }
                else
                {
                    await updater.RebuildAclAsync(stoppingToken);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Blocklist update cycle failed");
            }

            await Task.Delay(ReconcileInterval, stoppingToken);
        }
    }
}
