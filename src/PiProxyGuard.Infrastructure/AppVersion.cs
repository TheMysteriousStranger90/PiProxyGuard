using System.Reflection;

namespace PiProxyGuard.Infrastructure;

/// <summary>The product version from Directory.Build.props, e.g. "2.1.0".</summary>
public static class AppVersion
{
    public static string Current { get; } = Resolve();

    private static string Resolve()
    {
        var assembly = typeof(AppVersion).Assembly;
        var informational = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return string.IsNullOrWhiteSpace(informational)
            ? assembly.GetName().Version?.ToString(3) ?? "0.0.0"
            : informational.Split('+')[0]; // without the "+<commit>" suffix
    }
}
