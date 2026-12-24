using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Common;
using PiProxyGuard.Infrastructure.Options;
using PiProxyGuard.Infrastructure.Squid;

namespace PiProxyGuard.Infrastructure.Blocklists;

/// <summary>
/// Outcome of a blocklist update. <paramref name="FailedFeeds"/> names the feeds that
/// could not be read (without credentials that may be part of their URL).
/// </summary>
public record BlocklistUpdateResult(
    int TotalActiveDomains, int FeedDomains, AclWriteResult Acl, IReadOnlyList<string> FailedFeeds);

/// <summary>Outcome of bringing the Squid ACL in line with the database.</summary>
public record AclRebuildResult(int ActiveDomains, AclWriteResult Acl);

/// <summary>
/// Keeps the Squid ACL in line with the block and allow entries in the database.
/// <see cref="RebuildAclAsync"/> does only that and belongs after every edit;
/// <see cref="UpdateAsync"/> downloads the configured feeds first. An unreadable
/// feed never removes existing entries. Persistence goes through
/// <see cref="IUnitOfWork"/> and the blocklist repository.
/// </summary>
public class BlocklistUpdater
{
    // Two overlapping rebuilds in one process would write the same file at once.
    private static readonly SemaphoreSlim RebuildGate = new(1, 1);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly IUnitOfWork _unitOfWork;
    private readonly SquidAclWriter _aclWriter;
    private readonly BlocklistOptions _options;
    private readonly ILogger<BlocklistUpdater> _logger;

    public BlocklistUpdater(
        IHttpClientFactory httpClientFactory,
        IUnitOfWork unitOfWork,
        SquidAclWriter aclWriter,
        IOptions<BlocklistOptions> options,
        ILogger<BlocklistUpdater> logger)
    {
        _httpClientFactory = httpClientFactory;
        _unitOfWork = unitOfWork;
        _aclWriter = aclWriter;
        _options = options.Value;
        _logger = logger;
    }

    /// <summary>Downloads the feeds, synchronizes them into the database and rebuilds the ACL.</summary>
    public async Task<BlocklistUpdateResult> UpdateAsync(CancellationToken cancellationToken)
    {
        var (feedDomains, failedFeeds) = await DownloadFeedsAsync(cancellationToken);
        await SyncFeedDomainsAsync(feedDomains, failedFeeds, cancellationToken);
        var acl = await RebuildAclAsync(cancellationToken);

        _logger.LogInformation(
            "Blocklist update finished: {Total} active domains ({FromFeeds} from feeds), ACL: {Result}",
            acl.ActiveDomains, feedDomains.Count, acl.Acl);

        return new BlocklistUpdateResult(acl.ActiveDomains, feedDomains.Count, acl.Acl, failedFeeds);
    }

    /// <summary>
    /// Releases expired blocks and rewrites the ACL from the database when it differs.
    /// Never touches the network, so it is cheap enough to run after every edit.
    /// </summary>
    public async Task<AclRebuildResult> RebuildAclAsync(CancellationToken cancellationToken)
    {
        await RebuildGate.WaitAsync(cancellationToken);
        try
        {
            await ReleaseExpiredBlocksAsync(cancellationToken);

            // The allowlist always wins: never emit an allowlisted domain to the ACL.
            var activeDomains = await _unitOfWork.BlockedDomains.GetActiveDomainNamesAsync(cancellationToken);
            var allowlist = (await _unitOfWork.AllowedDomains.GetAllDomainNamesAsync(cancellationToken))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
            var effectiveDomains = activeDomains.Where(d => !DomainUtils.IsCoveredBy(d, allowlist)).ToList();

            var result = await _aclWriter.WriteIfChangedAsync(effectiveDomains, cancellationToken);
            return new AclRebuildResult(effectiveDomains.Count, result);
        }
        finally
        {
            RebuildGate.Release();
        }
    }

    private async Task<(HashSet<string> Domains, List<string> FailedFeeds)> DownloadFeedsAsync(
        CancellationToken cancellationToken)
    {
        var domains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var failedFeeds = new List<string>();
        var client = _httpClientFactory.CreateClient("blocklists");

        foreach (var feed in ActiveFeeds)
        {
            var name = DisplayName(feed.Url);
            try
            {
                var content = await client.GetStringAsync(feed.Url, cancellationToken);
                var extracted = CreateSource(feed).ExtractDomains(content).ToList();
                if (extracted.Count == 0)
                {
                    // An empty body or a sign-in page answers 200 as well; trusting it
                    // would release every domain of the feed.
                    failedFeeds.Add(name);
                    _logger.LogWarning("Feed {Feed} contains no domains; treating it as failed", name);
                    continue;
                }

                var knownBefore = domains.Count;
                domains.UnionWith(extracted);
                _logger.LogInformation("Feed {Feed}: {Count} new domains", name, domains.Count - knownBefore);
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                // One broken feed must not break the whole update cycle. This includes
                // OperationCanceledException: HttpClient reports its own timeout that way.
                failedFeeds.Add(name);
                _logger.LogWarning(ex, "Failed to download or parse feed {Feed}", name);
            }
        }

        return (domains, failedFeeds);
    }

    private IEnumerable<BlocklistFeedOptions> ActiveFeeds =>
        _options.Feeds.Where(feed => !string.IsNullOrWhiteSpace(feed.Url));

    /// <summary>
    /// Host and file name of a feed URL. The path in between is left out because some
    /// providers (abuse.ch exports) carry the personal access key there.
    /// </summary>
    private static string DisplayName(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
            ? $"{uri.Host}/…/{uri.Segments[^1].Trim('/')}"
            : "invalid feed URL";

    private static Domain.Abstractions.IBlocklistSource CreateSource(BlocklistFeedOptions feed) =>
        feed.Format.ToLowerInvariant() switch
        {
            "html" => new HtmlBlocklistSource(
                feed.CssSelector ?? throw new InvalidOperationException(
                    $"Feed {feed.Url} uses the html format but has no CssSelector configured.")),
            _ => new PlainTextBlocklistSource(feed.Format)
        };

    private async Task SyncFeedDomainsAsync(
        HashSet<string> feedDomains, List<string> failedFeeds, CancellationToken cancellationToken)
    {
        if (!ActiveFeeds.Any())
        {
            return;
        }

        var repository = _unitOfWork.BlockedDomains;
        var existing = (await repository.GetFeedDomainNamesAsync(cancellationToken))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Never re-add a domain the user has allowlisted (e.g. one they removed from
        // the blocklist). Without this the feed sync would instantly undo the removal.
        var allowlisted = (await _unitOfWork.AllowedDomains.GetAllDomainNamesAsync(cancellationToken))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        // Add before removing, so an interrupted sync blocks too much rather than too little.
        var added = feedDomains.Where(d => !existing.Contains(d) && !allowlisted.Contains(d)).ToList();
        await repository.AddFeedDomainsAsync(added, DateTime.UtcNow, cancellationToken);

        if (failedFeeds.Count > 0)
        {
            // Entries do not record which feed they came from, so with a feed missing a
            // "stale" entry may simply belong to it. Keep everything until all feeds answer.
            _logger.LogWarning(
                "Keeping all existing feed entries because {Count} feed(s) failed: {Feeds}",
                failedFeeds.Count, string.Join(", ", failedFeeds));
            return;
        }

        var stale = existing.Where(d => !feedDomains.Contains(d)).ToList();
        await repository.RemoveFeedDomainsAsync(stale, cancellationToken);
    }

    private async Task ReleaseExpiredBlocksAsync(CancellationToken cancellationToken)
    {
        var expired = await _unitOfWork.BlockedDomains.GetExpiredBlocksAsync(DateTime.UtcNow, cancellationToken);
        if (expired.Count == 0)
        {
            return;
        }

        _unitOfWork.BlockedDomains.RemoveRange(expired);
        await _unitOfWork.SaveChangesAsync(cancellationToken);
        _logger.LogInformation("Released {Count} expired block(s)", expired.Count);
    }
}
