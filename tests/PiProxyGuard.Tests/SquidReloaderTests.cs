using System.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using PiProxyGuard.Infrastructure.Squid;
using Xunit;

namespace PiProxyGuard.Tests;

/// <summary>Runs real shell commands, written for cmd.exe on Windows and /bin/sh elsewhere.</summary>
public sealed class SquidReloaderTests
{
    private static readonly SquidReloader Reloader = Create(TimeSpan.FromSeconds(30));

    [Theory]
    [InlineData("exit 0", ReloadResult.Succeeded)]
    [InlineData("exit 3", ReloadResult.Failed)]
    [InlineData("no-such-command-for-piproxyguard", ReloadResult.Failed)]
    [InlineData("", ReloadResult.Succeeded)]
    [InlineData("  ", ReloadResult.Succeeded)]
    public async Task Exit_code_decides_whether_the_reload_succeeded(string command, ReloadResult expected)
    {
        Assert.Equal(expected, await Reloader.ReloadAsync(command));
    }

    [Fact]
    public async Task Hanging_command_is_given_up_after_the_timeout()
    {
        var reloader = Create(TimeSpan.FromMilliseconds(500));
        var elapsed = Stopwatch.StartNew();

        var result = await reloader.ReloadAsync(PerPlatform("ping -n 60 127.0.0.1", "sleep 60"));

        Assert.Equal(ReloadResult.TimedOut, result);
        Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(20), $"took {elapsed.Elapsed}");
    }

    [Fact]
    public async Task Command_with_a_lot_of_output_does_not_block()
    {
        // Far more than a pipe buffer holds, on both streams.
        var result = await Reloader.ReloadAsync(PerPlatform(
            "for /L %i in (1,1,4000) do @(echo 0123456789012345678901234567890123456789& echo 0123456789012345678901234567890123456789 1>&2)",
            "i=0; while [ $i -lt 4000 ]; do echo 0123456789012345678901234567890123456789; echo 0123456789012345678901234567890123456789 >&2; i=$((i+1)); done"));

        Assert.Equal(ReloadResult.Succeeded, result);
    }

    [Fact]
    public async Task Quotes_inside_the_command_are_preserved()
    {
        Assert.Equal(ReloadResult.Succeeded, await Reloader.ReloadAsync(PerPlatform(
            "if \"a b\"==\"a b\" (exit 0) else (exit 1)", "test \"a b\" = \"a b\"")));
    }

    private static SquidReloader Create(TimeSpan timeout) =>
        new(NullLogger<SquidReloader>.Instance) { Timeout = timeout };

    private static string PerPlatform(string windows, string unix) =>
        OperatingSystem.IsWindows() ? windows : unix;
}
