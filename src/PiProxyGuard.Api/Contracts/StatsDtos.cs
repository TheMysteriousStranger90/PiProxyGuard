using System.ComponentModel.DataAnnotations;

namespace PiProxyGuard.Api.Contracts;

// ---------------------------------------------------------------------------
// Traffic statistics
// ---------------------------------------------------------------------------

public record TrafficSummaryDto(
    DateTime FromUtc,
    DateTime ToUtc,
    long TotalRequests,
    long TotalBytes,
    long DeniedRequests,
    int UniqueClients,
    int UniqueHosts);

public record TopHostDto(string Host, long Requests, long Bytes);

public record TopClientDto(string ClientIp, long Requests, long Bytes, long DeniedRequests, string? CountryCode);

public record TimelinePointDto(DateTime BucketStartUtc, long Requests, long Bytes);

public record StatusCodeDto(int StatusCode, long Count);

/// <summary>HTTP method breakdown — surfaces <c>ProxyLogEntry.Method</c>.</summary>
public record HttpMethodStatDto(string Method, long Requests, long Bytes);

/// <summary>Response content-type breakdown — surfaces <c>ProxyLogEntry.ContentType</c>.</summary>
public record ContentTypeStatDto(string ContentType, long Requests, long Bytes);

/// <summary>Squid result-code breakdown — surfaces <c>ProxyLogEntry.ResultCode</c>.</summary>
public record ResultCodeStatDto(string ResultCode, long Requests, long Bytes);

/// <summary>Per-host latency — surfaces <c>ProxyLogEntry.ElapsedMs</c>.</summary>
public record HostPerformanceDto(string Host, long Requests, double AverageElapsedMs, int MaxElapsedMs);

/// <summary>Operational view of the log ingestion bookmark (<c>LogIngestionState</c>).</summary>
public record IngestionStatusDto(
    string FilePath,
    long Offset,
    bool HasRotationFingerprint,
    DateTime UpdatedAtUtc);

// ---------------------------------------------------------------------------
// Blocklist
// ---------------------------------------------------------------------------

/// <summary>A block to add. <paramref name="ExpiresInHours"/> up to ten years; 0 or null = permanent.</summary>
public record AddBlockedDomainRequest(
    string Domain, [StringLength(500)] string? Reason, [Range(0, 87_600)] int? ExpiresInHours);

public record BlockedDomainDto(long Id, string Domain, string Source, string? Reason, DateTime CreatedAtUtc, bool IsActive, DateTime? ExpiresAtUtc);

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

public record AlertDto(
    long Id,
    string ClientIp,
    string Type,
    string Description,
    DateTime WindowStartUtc,
    DateTime WindowEndUtc,
    DateTime DetectedAtUtc,
    bool IsAcknowledged);

// ---------------------------------------------------------------------------
// Allowlist (1.2.0)
// ---------------------------------------------------------------------------

public record AddAllowedDomainRequest(string Domain, [StringLength(500)] string? Reason);

public record AllowedDomainDto(long Id, string Domain, string? Reason, DateTime CreatedAtUtc);

public record AddTunneledDomainRequest(string Domain, [StringLength(500)] string? Reason);

public record TunneledDomainDto(long Id, string Domain, string? Reason, DateTime CreatedAtUtc);

// ---------------------------------------------------------------------------
// Categories, threat-intel, diagnostics, digest, backup (1.2.0)
// ---------------------------------------------------------------------------

public record CategoryTrafficDto(string Category, long Requests, long Bytes);

/// <summary>Traffic grouped by GeoIP country of the client device.</summary>
public record CountryTrafficDto(
    string CountryCode,
    string CountryName,
    long Requests,
    long Bytes,
    long DeniedRequests,
    int Clients);

/// <summary>
/// Verdict for one domain. <paramref name="Status"/> is Clean, Malicious or Unknown; Unknown
/// means that no provider could check the domain, and the details say why.
/// </summary>
public record ThreatVerdictDto(string Domain, bool IsMalicious, string Source, string? Details, string Status);

public record DiagnosticCheckDto(string Name, string Status, string Detail);

public record DiagnosticsReportDto(string Status, bool Healthy, DateTime GeneratedAtUtc, List<DiagnosticCheckDto> Checks);

public record DigestReportDto(string Title, DateTime FromUtc, DateTime ToUtc, DateTime GeneratedAtUtc, string Text);

/// <summary>
/// Portable copy of the hand-curated rules. Everything is optional on import: backups of
/// older versions have no <paramref name="TunneledDomains"/>, and entries that are
/// damaged by hand editing are skipped instead of failing the whole file.
/// </summary>
public record BackupDto(
    string? Version,
    DateTime? ExportedAtUtc,
    List<BackupBlockedDomainDto?>? BlockedDomains,
    List<BackupDomainDto?>? AllowedDomains,
    List<BackupDomainDto?>? TunneledDomains = null);

public record BackupBlockedDomainDto(
    string? Domain, string? Source, string? Reason = null, bool IsActive = true, DateTime? ExpiresAtUtc = null);

/// <summary>An allowlisted or tunneled domain.</summary>
public record BackupDomainDto(string? Domain, string? Reason = null);

public record RestoreResultDto(int BlockedImported, int AllowedImported, int Skipped, int TunneledImported);
