using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PiProxyGuard.Domain.Abstractions;

namespace PiProxyGuard.Infrastructure.ThreatIntel;

/// <summary>
/// Common part of the providers: skips the lookup while the provider is not configured
/// and turns every refusal, timeout and unusable answer into an "unknown" verdict with a
/// readable reason. Settings are read per call, so a key entered in the dashboard works
/// without a restart.
/// </summary>
public abstract class HttpThreatIntelClient : IThreatIntelClient
{
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger _logger;

    protected HttpThreatIntelClient(
        IHttpClientFactory httpClientFactory, ISecuritySettingsStore settings, ILogger logger)
    {
        _httpClientFactory = httpClientFactory;
        Settings = settings;
        _logger = logger;
    }

    public abstract string Source { get; }

    public abstract bool IsEnabled { get; }

    protected ISecuritySettingsStore Settings { get; }

    public async Task<ThreatVerdict> CheckDomainAsync(string domain, CancellationToken cancellationToken = default)
    {
        if (!IsEnabled || string.IsNullOrWhiteSpace(domain))
        {
            return ThreatVerdict.Unknown(domain, Source, "not configured");
        }

        try
        {
            return await LookUpAsync(domain, cancellationToken);
        }
        catch (JsonException ex)
        {
            _logger.LogWarning(ex, "{Provider} returned an unreadable answer for {Domain}", Source, domain);
            return UnexpectedAnswer(domain);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // This includes OperationCanceledException: HttpClient reports its own timeout that way.
            _logger.LogWarning(ex, "{Provider} lookup for {Domain} failed", Source, domain);
            return ThreatVerdict.Unknown(domain, Source, "no answer from the service");
        }
    }

    /// <summary>One lookup against the provider. May throw; the caller maps exceptions.</summary>
    protected abstract Task<ThreatVerdict> LookUpAsync(string domain, CancellationToken cancellationToken);

    protected Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        _httpClientFactory.CreateClient("threatintel").SendAsync(request, cancellationToken);

    protected static async Task<JsonDocument> ReadJsonAsync(
        HttpResponseMessage response, CancellationToken cancellationToken)
    {
        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        return await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
    }

    protected ThreatVerdict Refused(string domain, HttpStatusCode status)
    {
        var reason = status switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "the API key was rejected",
            HttpStatusCode.TooManyRequests => "the request limit is reached",
            _ => $"the service answered HTTP {(int)status}"
        };
        _logger.LogWarning("{Provider} could not check {Domain}: {Reason}", Source, domain, reason);
        return ThreatVerdict.Unknown(domain, Source, reason);
    }

    protected ThreatVerdict UnexpectedAnswer(string domain) =>
        ThreatVerdict.Unknown(domain, Source, "the service sent an unexpected answer");
}
