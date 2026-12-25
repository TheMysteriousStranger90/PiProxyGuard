using Microsoft.Extensions.Configuration;
using PiProxyGuard.Infrastructure.Options;
using Xunit;

namespace PiProxyGuard.Tests;

public sealed class LocalSettingsTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("ppg-settings-").FullName;

    [Fact]
    public void Local_file_overrides_the_shipped_one_but_not_the_environment()
    {
        var configuration = Build("""
            {
              // comments are allowed, people annotate their settings
              "Api": { "ApiKey": "local", "RateLimitPerMinute": 60 }
            }
            """);

        Assert.Equal("from-environment", configuration["Api:ApiKey"]);
        Assert.Equal("60", configuration["Api:RateLimitPerMinute"]);
        Assert.Equal("shipped", configuration["Api:Untouched"]);
    }

    [Fact]
    public void Missing_local_file_changes_nothing()
    {
        var configuration = Build(localJson: null);

        Assert.Equal("0", configuration["Api:RateLimitPerMinute"]);
    }

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    private ConfigurationManager Build(string? localJson)
    {
        var shipped = Path.Combine(_directory, "appsettings.json");
        File.WriteAllText(shipped,
            """{ "Api": { "ApiKey": "", "RateLimitPerMinute": 0, "Untouched": "shipped" } }""");
        var local = Path.Combine(_directory, "appsettings.local.json");
        if (localJson is not null)
        {
            File.WriteAllText(local, localJson);
        }

        // The order the host builders use: files first, then environment and command line.
        var configuration = new ConfigurationManager();
        configuration.AddJsonFile(shipped);
        configuration.AddInMemoryCollection([new("Api:ApiKey", "from-environment")]);
        configuration.AddPiProxyGuardLocalSettings(local);
        return configuration;
    }
}
