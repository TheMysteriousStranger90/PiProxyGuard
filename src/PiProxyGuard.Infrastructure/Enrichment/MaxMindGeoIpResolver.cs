using System.Net;
using MaxMind.Db;
using MaxMind.GeoIP2;
using MaxMind.GeoIP2.Exceptions;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;

namespace PiProxyGuard.Infrastructure.Enrichment;

/// <summary>
/// <see cref="IGeoIpResolver"/> backed by offline MaxMind GeoLite2 databases. The paths
/// come from the runtime <see cref="ISecuritySettingsStore"/>, so GeoIP can be changed
/// from the dashboard without a restart; replaced files are picked up as well. Either
/// database may be missing. An address that is not listed (e.g. a private LAN address)
/// and a missing, damaged or wrong file all resolve to <see cref="GeoIpInfo.Empty"/>, so
/// the statistics keep working without GeoIP data.
/// </summary>
public sealed class MaxMindGeoIpResolver : IGeoIpResolver, IDisposable
{
    private readonly ISecuritySettingsStore _settings;
    private readonly Database _country;
    private readonly Database _asn;

    // Held during lookups too: they take microseconds, and a reader must not be disposed
    // while another request is using it.
    private readonly Lock _sync = new();

    public MaxMindGeoIpResolver(ISecuritySettingsStore settings, ILogger<MaxMindGeoIpResolver> logger)
    {
        _settings = settings;
        _country = new Database("country", logger);
        _asn = new Database("ASN", logger);
    }

    public bool IsEnabled
    {
        get
        {
            lock (_sync)
            {
                Refresh();
                return _country.IsOpen || _asn.IsOpen;
            }
        }
    }

    public GeoIpInfo Resolve(string ipAddress)
    {
        if (!IPAddress.TryParse(ipAddress, out var ip))
        {
            return GeoIpInfo.Empty;
        }

        lock (_sync)
        {
            Refresh();

            var country = _country.Find(reader => reader.TryCountry(ip, out var found) ? found?.Country : null);
            var asn = _asn.Find(reader => reader.TryAsn(ip, out var found) ? found : null);
            return country is null && asn is null
                ? GeoIpInfo.Empty
                : new GeoIpInfo(
                    country?.IsoCode, country?.Name, asn?.AutonomousSystemNumber, asn?.AutonomousSystemOrganization);
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _country.Dispose();
            _asn.Dispose();
        }
    }

    private void Refresh()
    {
        var settings = _settings.Current;
        _country.Refresh(settings.GeoIpCountryDatabasePath);
        _asn.Refresh(settings.GeoIpAsnDatabasePath);
    }

    /// <summary>One .mmdb file that is reopened when its path or content changes.</summary>
    private sealed class Database : IDisposable
    {
        private static readonly TimeSpan FileCheckInterval = TimeSpan.FromSeconds(30);

        private readonly string _kind;
        private readonly ILogger _logger;

        private DatabaseReader? _reader;
        private string? _path;
        private DateTime _fileStampUtc;
        private long _nextFileCheck;

        public Database(string kind, ILogger logger)
        {
            _kind = kind;
            _logger = logger;
        }

        public bool IsOpen => _reader is not null;

        public void Refresh(string? configuredPath)
        {
            var path = string.IsNullOrWhiteSpace(configuredPath) ? null : configuredPath.Trim();
            var now = Environment.TickCount64;
            if (path == _path && now < _nextFileCheck)
            {
                return;
            }

            _nextFileCheck = now + (long)FileCheckInterval.TotalMilliseconds;

            // For a missing file this is a fixed date in 1601, so it also notices a file
            // that appears later.
            var stampUtc = path is null ? default : File.GetLastWriteTimeUtc(path);
            if (path == _path && stampUtc == _fileStampUtc)
            {
                return;
            }

            Close();
            _path = path;
            _fileStampUtc = stampUtc;
            if (path is not null)
            {
                Open(path);
            }
        }

        public T? Find<T>(Func<DatabaseReader, T?> lookup)
            where T : class
        {
            if (_reader is null)
            {
                return null;
            }

            try
            {
                return lookup(_reader);
            }
            catch (Exception ex) when (ex is GeoIP2Exception or InvalidDatabaseException or InvalidOperationException)
            {
                // InvalidOperationException: the file is a different kind of database, e.g.
                // the ASN file entered as the country file. It stays closed until it changes.
                _logger.LogWarning(ex, "GeoIP {Kind} database {Path} is not usable", _kind, _path);
                Close();
                return null;
            }
        }

        public void Dispose() => Close();

        private void Close()
        {
            _reader?.Dispose();
            _reader = null;
        }

        private void Open(string path)
        {
            if (!File.Exists(path))
            {
                _logger.LogWarning("GeoIP {Kind} database {Path} does not exist", _kind, path);
                return;
            }

            try
            {
                _reader = new DatabaseReader(path);
                _logger.LogInformation("GeoIP {Kind} database loaded from {Path}", _kind, path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                           or InvalidDatabaseException or InvalidOperationException)
            {
                _logger.LogWarning(ex, "Failed to open GeoIP {Kind} database at {Path}", _kind, path);
            }
        }
    }
}
