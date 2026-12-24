using System.ComponentModel;
using System.Diagnostics;
using Microsoft.Extensions.Logging;

namespace PiProxyGuard.Infrastructure.Squid;

/// <summary>
/// Runs the configured reload command (usually "sudo squid -k reconfigure") through the
/// system shell with a time limit, so a hanging command can never block rule changes.
/// </summary>
public sealed class SquidReloader : ISquidReloader
{
    private readonly ILogger<SquidReloader> _logger;

    public SquidReloader(ILogger<SquidReloader> logger) => _logger = logger;

    /// <summary>How long the command may run before it counts as failed.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    public async Task<ReloadResult> ReloadAsync(string command)
    {
        if (string.IsNullOrWhiteSpace(command))
        {
            return ReloadResult.Succeeded;
        }

        try
        {
            using var process = Process.Start(CreateStartInfo(command));
            if (process is null)
            {
                _logger.LogWarning("Reload command '{Command}' could not be started", command);
                return ReloadResult.Failed;
            }

            return await WaitAsync(process, command);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            _logger.LogWarning(ex, "Failed to run reload command '{Command}'", command);
            return ReloadResult.Failed;
        }
    }

    private async Task<ReloadResult> WaitAsync(Process process, string command)
    {
        using var timeout = new CancellationTokenSource(Timeout);

        // Read both streams while waiting: a command that fills an unread pipe never exits.
        var output = process.StandardOutput.ReadToEndAsync(timeout.Token);
        var errors = process.StandardError.ReadToEndAsync(timeout.Token);

        try
        {
            await process.WaitForExitAsync(timeout.Token);
            if (process.ExitCode == 0)
            {
                _logger.LogInformation("Proxy reloaded via '{Command}'", command);
                return ReloadResult.Succeeded;
            }

            await Task.WhenAll(output, errors);
            _logger.LogWarning(
                "Reload command '{Command}' exited with {Code}: {Error}",
                command, process.ExitCode, (await errors + await output).Trim());
            return ReloadResult.Failed;
        }
        catch (OperationCanceledException)
        {
            _logger.LogWarning(
                "Reload command '{Command}' did not finish within {Seconds} s", command, Timeout.TotalSeconds);
            TryKill(process);
            return ReloadResult.TimedOut;
        }
    }

    private void TryKill(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or AggregateException)
        {
            // It exited in the meantime, or it runs as root through sudo and is out of reach.
            _logger.LogDebug(ex, "Could not stop the timed-out reload command");
        }
    }

    private static ProcessStartInfo CreateStartInfo(string command)
    {
        // Passing the command as one argument keeps quotes inside it intact.
        var startInfo = OperatingSystem.IsWindows()
            ? new ProcessStartInfo("cmd.exe") { Arguments = $"/d /s /c \"{command}\"" }
            : new ProcessStartInfo("/bin/sh") { ArgumentList = { "-c", command } };
        startInfo.RedirectStandardOutput = true;
        startInfo.RedirectStandardError = true;
        startInfo.UseShellExecute = false;
        return startInfo;
    }
}
