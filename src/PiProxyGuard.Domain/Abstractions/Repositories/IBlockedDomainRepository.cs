using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;

namespace PiProxyGuard.Domain.Abstractions.Repositories;

/// <summary>
/// Access to the aggregated blocklist (manual, feed and auto entries).
/// </summary>
public interface IBlockedDomainRepository : IRepository<BlockedDomain>
{
    /// <summary>Filtered, paged browse used by the API. Ordered by domain.</summary>
    Task<IReadOnlyList<BlockedDomain>> SearchAsync(
        BlockSource? source, string? search, int count, CancellationToken cancellationToken = default);

    /// <summary>Finds a single entry by its exact (normalized) domain name.</summary>
    Task<BlockedDomain?> FindByDomainAsync(string domain, CancellationToken cancellationToken = default);

    /// <summary>All active domain names, ordered — the source for the Squid ACL file.</summary>
    Task<IReadOnlyList<string>> GetActiveDomainNamesAsync(CancellationToken cancellationToken = default);

    /// <summary>Domain names of the entries that came from feeds (for incremental feed sync).</summary>
    Task<IReadOnlyList<string>> GetFeedDomainNamesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Adds feed entries, skipping domains that are already listed, so manual and
    /// auto entries keep precedence. Writes immediately in short batches instead of
    /// staging: a feed holds ~90k domains, too many to track on a Pi, and one long
    /// write would block the other process.
    /// </summary>
    Task AddFeedDomainsAsync(
        IReadOnlyCollection<string> domains, DateTime createdAtUtc, CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes the feed entries of the given domains; manual and auto entries are left
    /// alone. Writes immediately in short batches, like <see cref="AddFeedDomainsAsync"/>.
    /// </summary>
    Task RemoveFeedDomainsAsync(IReadOnlyCollection<string> domains, CancellationToken cancellationToken = default);

    /// <summary>
    /// Manual and automatic blocks whose <see cref="BlockedDomain.ExpiresAtUtc"/> is on or
    /// before <paramref name="nowUtc"/> — the temporary blocks that should be released.
    /// </summary>
    Task<IReadOnlyList<BlockedDomain>> GetExpiredBlocksAsync(
        DateTime nowUtc, CancellationToken cancellationToken = default);

    /// <summary>
    /// Which of the given names are active block entries (exact match). Lets callers test
    /// a few hosts without loading the whole blocklist.
    /// </summary>
    Task<IReadOnlySet<string>> FindActiveDomainNamesAsync(
        IReadOnlyCollection<string> domains, CancellationToken cancellationToken = default);

    /// <summary>Which of the given names are listed at all, active or not.</summary>
    Task<IReadOnlySet<string>> FindDomainNamesAsync(
        IReadOnlyCollection<string> domains, CancellationToken cancellationToken = default);
}
