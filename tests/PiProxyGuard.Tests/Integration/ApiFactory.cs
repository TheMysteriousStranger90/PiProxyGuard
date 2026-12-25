using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http.Resilience;
using PiProxyGuard.Infrastructure.Persistence;

namespace PiProxyGuard.Tests.Integration;

/// <summary>
/// Boots the real API host against a temporary SQLite file. The startup
/// migrations and the WAL interceptor run exactly as on the Pi; only the network
/// is stubbed, the background services are removed (they would race the
/// assertions) and the ACL files are redirected to a temporary directory.
/// </summary>
public sealed class ApiFactory : WebApplicationFactory<Program>
{
    /// <summary>The one domain every stubbed blocklist feed publishes by default.</summary>
    public const string FeedDomain = "from-feed.example.net";

    /// <summary>Host names of the two configured blocklist feeds.</summary>
    public const string FirstFeedHost = "first-feed.test";

    public const string SecondFeedHost = "second-feed.test";

    private readonly string _directory =
        Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"ppg-api-{Guid.NewGuid():N}")).FullName;

    /// <summary>What a blocklist feed answers. Replace it to simulate changed or broken feeds.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage> FeedResponse { get; set; } =
        _ => StubHttpMessageHandler.Text($"0.0.0.0 {FeedDomain}\n");

    /// <summary>What the notification services (Telegram) answer.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage> NotificationResponse { get; set; } =
        _ => new HttpResponseMessage(HttpStatusCode.NotFound);

    /// <summary>What the threat-intel providers answer.</summary>
    public Func<HttpRequestMessage, HttpResponseMessage> ThreatIntelResponse { get; set; } =
        _ => new HttpResponseMessage(HttpStatusCode.NotFound);

    public string DatabasePath => Path.Combine(_directory, "test.db");

    public string BlocklistAclPath => Path.Combine(_directory, "blocked_domains.acl");

    public string TunnelAclPath => Path.Combine(_directory, "tunnel_domains.acl");

    private string ConnectionString => $"Data Source={DatabasePath}";

    /// <summary>The domains of an ACL file, without the header and the leading dots.</summary>
    public static async Task<IReadOnlyList<string>> ReadAclAsync(string path) =>
        (await File.ReadAllLinesAsync(path))
        .Where(line => line.StartsWith('.'))
        .Select(line => line[1..])
        .ToList();

    /// <summary>Writes rows straight to the database, bypassing the API under test.</summary>
    public async Task SeedAsync(params object[] entities)
    {
        using var scope = Services.CreateScope();
        var dbContext = scope.ServiceProvider.GetRequiredService<AppDbContext>();
        dbContext.AddRange(entities);
        await dbContext.SaveChangesAsync();
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        // UseSetting rather than ConfigureAppConfiguration: Program reads the Api
        // section before the host is built, and only settings are visible by then.
        builder.UseSetting("ConnectionStrings:Default", ConnectionString);
        builder.UseSetting("Blocklist:AclFilePath", BlocklistAclPath);
        builder.UseSetting("Blocklist:ReloadCommand", string.Empty);
        builder.UseSetting("Blocklist:Feeds:0:Url", $"https://{FirstFeedHost}/hosts");
        builder.UseSetting("Blocklist:Feeds:1:Url", $"https://{SecondFeedHost}/exports/feed-auth-key/hosts.txt");
        builder.UseSetting("Tunnel:AclFilePath", TunnelAclPath);
        builder.UseSetting("Tunnel:ReloadCommand", string.Empty);

        builder.ConfigureTestServices(services =>
        {
            // The web server itself is a hosted service, so remove only our own.
            var ownServices = services
                .Where(s => s.ServiceType == typeof(IHostedService)
                            && s.ImplementationType?.Assembly.GetName().Name?
                                .StartsWith("PiProxyGuard", StringComparison.Ordinal) == true)
                .ToList();
            foreach (var service in ownServices)
            {
                services.Remove(service);
            }

            services.AddHttpClient("blocklists").ConfigurePrimaryHttpMessageHandler(() =>
                new StubHttpMessageHandler(request => FeedResponse(request)));

            services.AddHttpClient("notifications").ConfigurePrimaryHttpMessageHandler(() =>
                new StubHttpMessageHandler(request => NotificationResponse(request)));
            services.AddHttpClient("threatintel").ConfigurePrimaryHttpMessageHandler(() =>
                new StubHttpMessageHandler(request => ThreatIntelResponse(request)));

            // Keep the retries of the real pipeline but not their waiting time.
            services.Configure<HttpStandardResilienceOptions>("threatintel-standard", options =>
                options.Retry.Delay = TimeSpan.FromMilliseconds(1));
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!disposing || !Directory.Exists(_directory))
        {
            return;
        }

        // Pooled connections keep the file open, which blocks the delete on Windows.
        using (var connection = new SqliteConnection(ConnectionString))
        {
            SqliteConnection.ClearPool(connection);
        }

        Directory.Delete(_directory, recursive: true);
    }
}
