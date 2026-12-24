namespace PiProxyGuard.Domain.Abstractions;

/// <summary>Outcome of a threat-intelligence lookup.</summary>
public enum ThreatStatus
{
    /// <summary>A provider answered and has nothing against the domain.</summary>
    Clean = 0,

    /// <summary>A provider flagged the domain.</summary>
    Malicious = 1,

    /// <summary>No provider could check the domain; says nothing about its safety.</summary>
    Unknown = 2
}

/// <summary>Result of a threat-intelligence lookup for a domain.</summary>
/// <param name="Domain">The domain that was checked.</param>
/// <param name="Status">What the lookup found, or that it could not be done.</param>
/// <param name="Source">Which provider produced the verdict.</param>
/// <param name="Details">Threat type and counts, or why the domain could not be checked.</param>
public sealed record ThreatVerdict(string Domain, ThreatStatus Status, string Source, string? Details)
{
    public bool IsMalicious => Status == ThreatStatus.Malicious;

    public static ThreatVerdict Clean(string domain, string source, string? details = null) =>
        new(domain, ThreatStatus.Clean, source, details);

    public static ThreatVerdict Malicious(string domain, string source, string details) =>
        new(domain, ThreatStatus.Malicious, source, details);

    public static ThreatVerdict Unknown(string domain, string source, string reason) =>
        new(domain, ThreatStatus.Unknown, source, reason);
}

/// <summary>
/// Checks a domain against an external threat-intelligence feed (URLhaus, VirusTotal,
/// AbuseIPDB). Implementations never throw: a lookup that could not be done returns
/// <see cref="ThreatStatus.Unknown"/> with the reason, never a clean verdict.
/// </summary>
public interface IThreatIntelClient
{
    /// <summary>Provider name, for logging and the API response.</summary>
    string Source { get; }

    /// <summary>True when the provider is configured and usable.</summary>
    bool IsEnabled { get; }

    /// <summary>Looks the domain up.</summary>
    Task<ThreatVerdict> CheckDomainAsync(string domain, CancellationToken cancellationToken = default);
}
