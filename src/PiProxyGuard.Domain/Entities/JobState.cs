namespace PiProxyGuard.Domain.Entities;

/// <summary>
/// When a scheduled job last completed, so that a restart neither repeats nor forgets it.
/// </summary>
public class JobState
{
    public long Id { get; set; }

    /// <summary>Unique job name.</summary>
    public string Name { get; set; } = string.Empty;

    public DateTime LastRunUtc { get; set; }
}
