using Microsoft.AspNetCore.Mvc;
using PiProxyGuard.Api.Contracts;
using PiProxyGuard.Domain.Abstractions;
using PiProxyGuard.Domain.Common;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Domain.Enums;
using PiProxyGuard.Infrastructure.Blocklists;
using PiProxyGuard.Infrastructure.Squid;
using PiProxyGuard.Infrastructure.Tunneling;

namespace PiProxyGuard.Api.Controllers;

/// <summary>
/// Exports and restores the manual configuration (blocklist, allowlist and upstream
/// tunnel) as a portable JSON document, so a Pi can be re-imaged or migrated without
/// losing hand-curated rules. Feed-sourced entries are excluded from the export — they
/// re-download themselves — keeping the backup small and meaningful.
/// </summary>
[ApiController]
[Route("api/backup")]
public class BackupController : ControllerBase
{
    private const string BackupVersion = "2.1.0";
    private const int MaxEntries = 100_000;

    private readonly IUnitOfWork _unitOfWork;
    private readonly BlocklistUpdater _updater;
    private readonly TunnelAclUpdater _tunnelUpdater;

    public BackupController(IUnitOfWork unitOfWork, BlocklistUpdater updater, TunnelAclUpdater tunnelUpdater)
    {
        _unitOfWork = unitOfWork;
        _updater = updater;
        _tunnelUpdater = tunnelUpdater;
    }

    /// <summary>Exports manual/auto blocklist entries, the allowlist and the tunneled domains.</summary>
    [HttpGet("export")]
    public async Task<ActionResult<BackupDto>> Export(CancellationToken cancellationToken)
    {
        // Manual + auto entries only (feeds regenerate themselves).
        var manual = await _unitOfWork.BlockedDomains.SearchAsync(BlockSource.Manual, null, MaxEntries, cancellationToken);
        var auto = await _unitOfWork.BlockedDomains.SearchAsync(BlockSource.Auto, null, MaxEntries, cancellationToken);
        var allowed = await _unitOfWork.AllowedDomains.SearchAsync(null, MaxEntries, cancellationToken);
        var tunneled = await _unitOfWork.TunneledDomains.SearchAsync(null, MaxEntries, cancellationToken);

        return new BackupDto(
            BackupVersion,
            DateTime.UtcNow,
            [.. manual.Concat(auto).Select(d =>
                new BackupBlockedDomainDto(d.Domain, d.Source.ToString(), d.Reason, d.IsActive, d.ExpiresAtUtc))],
            [.. allowed.Select(d => new BackupDomainDto(d.Domain, d.Reason))],
            [.. tunneled.Select(d => new BackupDomainDto(d.Domain, d.Reason))]);
    }

    /// <summary>
    /// Imports a backup, adding entries that do not exist yet, then applies them to Squid.
    /// Unusable, repeated and expired entries are skipped and counted.
    /// </summary>
    [HttpPost("import")]
    public async Task<ActionResult<RestoreResultDto>> Import(
        [FromBody] BackupDto backup, CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;

        var blocked = Usable(backup.BlockedDomains, d => d.Domain)
            .Where(d => d.Item.ExpiresAtUtc is not { } expires || UtcTime.Ensure(expires) > now)
            .ToList();
        var listed = await _unitOfWork.BlockedDomains.FindDomainNamesAsync(
            blocked.ConvertAll(d => d.Domain), cancellationToken);
        var newBlocked = blocked.Where(d => !listed.Contains(d.Domain)).ToList();
        _unitOfWork.BlockedDomains.AddRange(newBlocked.Select(d => new BlockedDomain
        {
            Domain = d.Domain,
            Source = ParseSource(d.Item.Source),
            Reason = d.Item.Reason,
            IsActive = d.Item.IsActive,
            ExpiresAtUtc = d.Item.ExpiresAtUtc,
            CreatedAtUtc = now
        }));

        var allowlisted = await _unitOfWork.AllowedDomains.GetAllDomainNamesAsync(cancellationToken);
        var newAllowed = Usable(backup.AllowedDomains, d => d.Domain).ExceptBy(allowlisted, d => d.Domain).ToList();
        _unitOfWork.AllowedDomains.AddRange(newAllowed.Select(d => new AllowedDomain
        {
            Domain = d.Domain, Reason = d.Item.Reason, CreatedAtUtc = now
        }));

        var tunneled = await _unitOfWork.TunneledDomains.GetAllDomainNamesAsync(cancellationToken);
        var newTunneled = Usable(backup.TunneledDomains, d => d.Domain).ExceptBy(tunneled, d => d.Domain).ToList();
        _unitOfWork.TunneledDomains.AddRange(newTunneled.Select(d => new TunneledDomain
        {
            Domain = d.Domain, Reason = d.Item.Reason, CreatedAtUtc = now
        }));

        await _unitOfWork.SaveChangesAsync(cancellationToken);

        var blocklistAcl = (await _updater.RebuildAclAsync(cancellationToken)).Acl;
        var tunnelAcl = await _tunnelUpdater.UpdateAsync(cancellationToken);
        if (blocklistAcl == AclWriteResult.NotApplied || tunnelAcl == AclWriteResult.NotApplied)
        {
            return this.SquidRejectedChange();
        }

        var total = (backup.BlockedDomains?.Count ?? 0)
                    + (backup.AllowedDomains?.Count ?? 0)
                    + (backup.TunneledDomains?.Count ?? 0);
        var imported = newBlocked.Count + newAllowed.Count + newTunneled.Count;
        return new RestoreResultDto(newBlocked.Count, newAllowed.Count, total - imported, newTunneled.Count);
    }

    /// <summary>The entries with a valid domain, normalized, the first of each domain only.</summary>
    private static List<(string Domain, T Item)> Usable<T>(List<T?>? items, Func<T, string?> domainOf)
        where T : class =>
        (items ?? [])
        .OfType<T>()
        .Select(item => (Domain: DomainUtils.NormalizeDomain(domainOf(item)), Item: item))
        .Where(entry => entry.Domain is not null)
        .Select(entry => (Domain: entry.Domain!, entry.Item))
        .DistinctBy(entry => entry.Domain)
        .ToList();

    // Feed entries belong to the feeds and would be dropped by the next update, so an
    // imported rule is always kept as manual unless it was an automatic block.
    private static BlockSource ParseSource(string? source) =>
        string.Equals(source, nameof(BlockSource.Auto), StringComparison.OrdinalIgnoreCase)
            ? BlockSource.Auto
            : BlockSource.Manual;
}
