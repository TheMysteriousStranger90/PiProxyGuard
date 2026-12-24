using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using PiProxyGuard.Domain.Abstractions.Repositories;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;

namespace PiProxyGuard.Infrastructure.Persistence.Repositories;

/// <summary>EF Core implementation of <see cref="IBlockedDomainRepository"/>.</summary>
public class BlockedDomainRepository : Repository<BlockedDomain>, IBlockedDomainRepository
{
    private const string FeedReason = "blocklist feed";

    // Small enough to keep each write transaction short on an SD card.
    private const int BatchSize = 2000;

    public BlockedDomainRepository(AppDbContext dbContext) : base(dbContext)
    {
    }

    public async Task<IReadOnlyList<BlockedDomain>> SearchAsync(
        BlockSource? source, string? search, int count, CancellationToken cancellationToken = default)
    {
        var query = Set.AsQueryable();

        if (source is { } parsedSource)
        {
            query = query.Where(d => d.Source == parsedSource);
        }

        if (!string.IsNullOrEmpty(search))
        {
            query = query.Where(d => d.Domain.Contains(search));
        }

        return await query
            .OrderBy(d => d.Domain)
            .Take(count)
            .ToListAsync(cancellationToken);
    }

    public async Task<BlockedDomain?> FindByDomainAsync(string domain, CancellationToken cancellationToken = default) =>
        await Set.FirstOrDefaultAsync(d => d.Domain == domain, cancellationToken);

    public async Task<IReadOnlyList<string>> GetActiveDomainNamesAsync(CancellationToken cancellationToken = default) =>
        await Set.Where(d => d.IsActive)
            .Select(d => d.Domain)
            .OrderBy(d => d)
            .ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<string>> GetFeedDomainNamesAsync(CancellationToken cancellationToken = default) =>
        await Set.Where(d => d.Source == BlockSource.Feed)
            .Select(d => d.Domain)
            .ToListAsync(cancellationToken);

    public async Task AddFeedDomainsAsync(
        IReadOnlyCollection<string> domains, DateTime createdAtUtc, CancellationToken cancellationToken = default)
    {
        foreach (var batch in domains.Chunk(BatchSize))
        {
            var json = JsonSerializer.Serialize(batch);

            // ON CONFLICT also covers the Worker and the API syncing at the same time.
            // "WHERE true" is required by SQLite to parse an upsert after a SELECT.
            await DbContext.Database.ExecuteSqlAsync(
                $"""
                INSERT INTO "BlockedDomains" ("Domain", "Source", "Reason", "CreatedAtUtc", "IsActive")
                SELECT value, {(int)BlockSource.Feed}, {FeedReason}, {createdAtUtc}, 1
                FROM json_each({json})
                WHERE true
                ON CONFLICT ("Domain") DO NOTHING
                """,
                cancellationToken);
        }
    }

    public async Task RemoveFeedDomainsAsync(
        IReadOnlyCollection<string> domains, CancellationToken cancellationToken = default)
    {
        foreach (var batch in domains.Chunk(BatchSize))
        {
            var names = batch.ToList();

            // EF.Parameter sends the list as one JSON parameter instead of 2000 of them.
            await Set
                .Where(d => d.Source == BlockSource.Feed && EF.Parameter(names).Contains(d.Domain))
                .ExecuteDeleteAsync(cancellationToken);
        }
    }

    // Naming both sources instead of "not Feed" lets SQLite use the (Source, ExpiresAtUtc)
    // index; this runs on every edit and must not scan ~90k feed rows.
    public async Task<IReadOnlyList<BlockedDomain>> GetExpiredBlocksAsync(
        DateTime nowUtc, CancellationToken cancellationToken = default) =>
        await Set
            .Where(d => (d.Source == BlockSource.Manual || d.Source == BlockSource.Auto)
                        && d.ExpiresAtUtc != null && d.ExpiresAtUtc <= nowUtc)
            .ToListAsync(cancellationToken);

    public Task<IReadOnlySet<string>> FindActiveDomainNamesAsync(
        IReadOnlyCollection<string> domains, CancellationToken cancellationToken = default) =>
        FindNamesAsync(Set.Where(d => d.IsActive), domains, cancellationToken);

    public Task<IReadOnlySet<string>> FindDomainNamesAsync(
        IReadOnlyCollection<string> domains, CancellationToken cancellationToken = default) =>
        FindNamesAsync(Set, domains, cancellationToken);

    private static async Task<IReadOnlySet<string>> FindNamesAsync(
        IQueryable<BlockedDomain> entries, IReadOnlyCollection<string> domains, CancellationToken cancellationToken)
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var batch in domains.Chunk(BatchSize))
        {
            var names = batch.ToList();
            found.UnionWith(await entries
                .Where(d => EF.Parameter(names).Contains(d.Domain))
                .Select(d => d.Domain)
                .ToListAsync(cancellationToken));
        }

        return found;
    }
}
