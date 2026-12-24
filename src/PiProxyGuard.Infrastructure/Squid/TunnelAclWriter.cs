using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PiProxyGuard.Infrastructure.Options;

namespace PiProxyGuard.Infrastructure.Squid;

/// <summary>
/// Writes the upstream-tunnel list (tunnel_domains.acl). squid.conf references the file
/// once the upstream block is enabled.
/// </summary>
public class TunnelAclWriter : DomainAclWriter
{
    private readonly TunnelOptions _options;

    public TunnelAclWriter(
        IOptions<TunnelOptions> options, ISquidReloader reloader, ILogger<TunnelAclWriter> logger)
        : base(reloader, logger) => _options = options.Value;

    protected override string FilePath => _options.AclFilePath;

    protected override string ReloadCommand => _options.ReloadCommand;
}
