using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PiProxyGuard.Infrastructure.Options;

namespace PiProxyGuard.Infrastructure.Squid;

/// <summary>Writes the aggregated blocklist (blocked_domains.acl).</summary>
public class SquidAclWriter : DomainAclWriter
{
    private readonly BlocklistOptions _options;

    public SquidAclWriter(
        IOptions<BlocklistOptions> options, ISquidReloader reloader, ILogger<SquidAclWriter> logger)
        : base(reloader, logger) => _options = options.Value;

    protected override string FilePath => _options.AclFilePath;

    protected override string ReloadCommand => _options.ReloadCommand;

    protected override bool RestoreOnFailure => _options.BackupAclBeforeWrite;
}
