using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PiProxyGuard.Domain.Entities;
using PiProxyGuard.Infrastructure.Parsing;
using PiProxyGuard.Infrastructure.Persistence;
using Xunit;

namespace PiProxyGuard.Tests.Integration;

/// <summary>Ingestion from a real log file into a real database file, batch by batch.</summary>
public sealed class LogIngestorTests : IDisposable
{
    private readonly string _directory = Directory.CreateTempSubdirectory("ppg-ingest-").FullName;
    private readonly string _logPath;
    private readonly ApiFactory _factory = new();
    private readonly WebApplicationFactory<Program> _host;

    public LogIngestorTests()
    {
        _logPath = Path.Combine(_directory, "access.log");
        _host = _factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AccessLog:Path", _logPath);
            builder.UseSetting("AccessLog:BatchSize", "10");
            builder.UseSetting("AccessLog:RetentionDays", "30");
        });
    }

    [Fact]
    public async Task Backlog_is_stored_once_and_survives_restarts()
    {
        WriteLines(0, 25);

        await IngestBatchAsync(); // then the process "restarts": every batch uses a new scope
        await IngestAllAsync();
        WriteLines(25, 5);
        await IngestAllAsync();
        await IngestAllAsync();

        Assert.Equal(Enumerable.Range(0, 30).Select(Host), await StoredHostsAsync());
    }

    [Fact]
    public async Task Failed_batch_is_neither_lost_nor_stored_twice()
    {
        WriteLines(0, 25);
        await IngestBatchAsync();

        // The database refuses the second batch in the middle of its transaction.
        await ExecuteSqlAsync(
            "CREATE TRIGGER fail_once BEFORE INSERT ON LogEntries WHEN NEW.Host = 'host15.example.com' " +
            "BEGIN SELECT RAISE(ABORT, 'simulated failure'); END");
        await Assert.ThrowsAsync<DbUpdateException>(IngestBatchAsync);
        var afterFailure = await StoredHostsAsync();

        await ExecuteSqlAsync("DROP TRIGGER fail_once");
        await IngestAllAsync();

        Assert.Equal(10, afterFailure.Count);
        Assert.Equal(Enumerable.Range(0, 25).Select(Host), await StoredHostsAsync());
    }

    [Fact]
    public async Task Damaged_lines_are_counted_and_skipped()
    {
        WriteLines(0, 1);
        await File.AppendAllTextAsync(_logPath,
            "garbage\nNaN 1 10.0.0.1 TCP_MISS/200 1 GET http://a.example.com/ - HIER_DIRECT/- -\n");
        WriteLines(1, 1);

        var batch = await IngestBatchAsync();

        Assert.Equal(new IngestedBatch(Stored: 2, Skipped: 2, EndReached: true), batch);
    }

    [Fact]
    public async Task Position_stored_by_an_older_version_is_continued()
    {
        WriteLines(0, 3);
        var firstLine = File.ReadLines(_logPath).First();
        await _factory.SeedAsync(new LogIngestionState
        {
            FilePath = _logPath,
            Offset = firstLine.Length + 1,
            FirstLineFingerprint = firstLine,
            UpdatedAtUtc = DateTime.UtcNow
        });

        await IngestAllAsync();

        Assert.Equal([Host(1), Host(2)], await StoredHostsAsync());
    }

    [Fact]
    public async Task Entries_past_the_retention_are_deleted()
    {
        WriteLines(0, 1, DateTimeOffset.UtcNow.AddDays(-31));
        WriteLines(1, 1);
        await IngestAllAsync();

        using var scope = _host.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<LogIngestor>().DeleteExpiredEntriesAsync(CancellationToken.None);

        Assert.Equal([Host(1)], await StoredHostsAsync());
    }

    public void Dispose()
    {
        _host.Dispose();
        _factory.Dispose();
        Directory.Delete(_directory, recursive: true);
    }

    private static string Host(int number) => $"host{number}.example.com";

    private void WriteLines(int first, int count, DateTimeOffset? at = null)
    {
        var seconds = (at ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        File.AppendAllLines(_logPath, Enumerable.Range(first, count).Select(i =>
            $"{seconds}.123    45 192.168.1.10 TCP_MISS/200 512 GET http://{Host(i)}/ - HIER_DIRECT/93.184.216.34 text/html"));
    }

    private async Task<IngestedBatch> IngestBatchAsync()
    {
        using var scope = _host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<LogIngestor>().IngestBatchAsync(CancellationToken.None);
    }

    private async Task IngestAllAsync()
    {
        while (!(await IngestBatchAsync()).EndReached)
        {
        }
    }

    private async Task<List<string>> StoredHostsAsync()
    {
        using var scope = _host.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<AppDbContext>().LogEntries
            .OrderBy(e => e.Id).Select(e => e.Host).ToListAsync();
    }

    private async Task ExecuteSqlAsync(string sql)
    {
        using var scope = _host.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<AppDbContext>().Database.ExecuteSqlRawAsync(sql);
    }
}
