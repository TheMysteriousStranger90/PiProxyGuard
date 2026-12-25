using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;

namespace PiProxyGuard.Infrastructure.Options;

/// <summary>
/// The user's own settings file, kept outside the installation directory so that a
/// package upgrade can replace the shipped appsettings.json without losing them.
/// </summary>
public static class LocalSettings
{
    /// <summary>Where the .deb package and install.sh put the file.</summary>
    public const string DefaultPath = "/etc/piproxyguard/appsettings.local.json";

    /// <summary>
    /// Adds the file on top of appsettings.json but below environment variables and the
    /// command line. A missing file is fine.
    /// </summary>
    public static IConfigurationBuilder AddPiProxyGuardLocalSettings(
        this IConfigurationBuilder configuration, string path = DefaultPath)
    {
        var source = new JsonConfigurationSource { Path = path, Optional = true };
        source.ResolveFileProvider();

        // Right after the last appsettings file; -1 (none found) inserts it first.
        var lastFile = configuration.Sources.ToList().FindLastIndex(s => s is JsonConfigurationSource);
        configuration.Sources.Insert(lastFile + 1, source);
        return configuration;
    }
}
