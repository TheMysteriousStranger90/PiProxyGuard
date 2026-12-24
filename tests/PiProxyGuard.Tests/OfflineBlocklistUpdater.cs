using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using PiProxyGuard.Infrastructure.Blocklists;
using PiProxyGuard.Infrastructure.Options;
using PiProxyGuard.Infrastructure.Persistence;
using PiProxyGuard.Infrastructure.Squid;

namespace PiProxyGuard.Tests;

/// <summary>
/// Creates real <see cref="BlocklistUpdater"/> instances that write their ACL to a
/// temporary file, never reload Squid and fail on any attempt to download a feed.
/// </summary>
internal sealed class OfflineBlocklistUpdater : IDisposable
{
    private readonly string _aclPath = Path.Combine(Path.GetTempPath(), $"ppg-acl-{Guid.NewGuid():N}.acl");

    public BlocklistUpdater Create(AppDbContext dbContext)
    {
        var options = Options.Create(new BlocklistOptions { AclFilePath = _aclPath, ReloadCommand = string.Empty });
        return new BlocklistUpdater(
            new NoNetworkHttpClientFactory(), new UnitOfWork(dbContext),
            new SquidAclWriter(options, new FakeSquidReloader(), NullLogger<SquidAclWriter>.Instance), options,
            NullLogger<BlocklistUpdater>.Instance);
    }

    public void Dispose() => File.Delete(_aclPath);

    private sealed class NoNetworkHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) =>
            throw new InvalidOperationException("This test must not use the network.");
    }
}
