using PiProxyGuard.Domain.Abstractions;

namespace PiProxyGuard.Infrastructure.ThreatIntel;

/// <summary>
/// Asks every configured provider (URLhaus, VirusTotal, AbuseIPDB) in turn. The first
/// malicious verdict wins, so a single positive is enough to flag a host. The domain is
/// clean when at least one provider checked it and none objected, and unknown when none
/// could check it; providers that failed are named in the details. This is the public
/// <see cref="IThreatIntelClient"/> the API and the background scanner consume.
/// </summary>
public class CompositeThreatIntelClient : IThreatIntelClient
{
    private readonly IReadOnlyList<IThreatIntelClient> _providers;

    public CompositeThreatIntelClient(IEnumerable<IThreatIntelClient> providers) => _providers = providers.ToList();

    public string Source => "Composite";

    public bool IsEnabled => _providers.Any(p => p.IsEnabled);

    public async Task<ThreatVerdict> CheckDomainAsync(string domain, CancellationToken cancellationToken = default)
    {
        var answered = new List<string>();
        var notes = new List<string>();

        foreach (var provider in _providers.Where(p => p.IsEnabled))
        {
            var verdict = await provider.CheckDomainAsync(domain, cancellationToken);
            if (verdict.IsMalicious)
            {
                return verdict;
            }

            if (verdict.Status == ThreatStatus.Clean)
            {
                answered.Add(provider.Source);
            }

            if (verdict.Details is not null)
            {
                notes.Add($"{provider.Source}: {verdict.Details}");
            }
        }

        var details = notes.Count > 0 ? string.Join("; ", notes) : null;
        return answered.Count > 0
            ? ThreatVerdict.Clean(domain, string.Join(", ", answered), details)
            : ThreatVerdict.Unknown(domain, Source, details ?? "Threat-intel providers are not configured.");
    }
}
