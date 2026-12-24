using PiProxyGuard.Infrastructure.Squid;

namespace PiProxyGuard.Tests;

/// <summary>Test double: a Squid that answers every reload the same way and counts them.</summary>
internal sealed class FakeSquidReloader : ISquidReloader
{
    public ReloadResult Result { get; init; } = ReloadResult.Succeeded;

    public int Calls { get; private set; }

    public Task<ReloadResult> ReloadAsync(string command)
    {
        Calls++;
        return Task.FromResult(Result);
    }
}
