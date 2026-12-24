namespace PiProxyGuard.Infrastructure.Squid;

/// <summary>How a reload ended.</summary>
public enum ReloadResult
{
    /// <summary>Squid took over the files, or there is no command to run.</summary>
    Succeeded = 0,

    /// <summary>The command reported an error or could not be started.</summary>
    Failed = 1,

    /// <summary>The command did not finish in time.</summary>
    TimedOut = 2
}

/// <summary>Makes Squid re-read its configuration and ACL files.</summary>
public interface ISquidReloader
{
    /// <summary>
    /// Runs the reload command; an empty one counts as success. Takes no cancellation
    /// token on purpose: abandoning a reload half-way would leave it unknown whether the
    /// ACL on disk is the one Squid uses.
    /// </summary>
    Task<ReloadResult> ReloadAsync(string command);
}
