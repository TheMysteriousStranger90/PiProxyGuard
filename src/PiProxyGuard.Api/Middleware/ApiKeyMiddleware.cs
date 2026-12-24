using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using PiProxyGuard.Infrastructure.Options;

namespace PiProxyGuard.Api.Middleware;

/// <summary>
/// Optional API-key protection. When Api:ApiKey is set in configuration,
/// every request to /api/* must send the same value
/// in the X-Api-Key header. Leave the key empty on a trusted LAN.
/// </summary>
public class ApiKeyMiddleware
{
    private const string HeaderName = "X-Api-Key";

    private readonly RequestDelegate _next;
    private readonly byte[]? _apiKeyHash;

    public ApiKeyMiddleware(RequestDelegate next, IOptions<ApiOptions> options)
    {
        _next = next;
        _apiKeyHash = string.IsNullOrEmpty(options.Value.ApiKey) ? null : Hash(options.Value.ApiKey);
    }

    public async Task InvokeAsync(HttpContext context)
    {
        if (_apiKeyHash is null || !IsProtectedPath(context.Request.Path))
        {
            await _next(context);
            return;
        }

        // Comparing hashes in constant time reveals neither the key nor its length through
        // the response time.
        if (!context.Request.Headers.TryGetValue(HeaderName, out var provided)
            || !CryptographicOperations.FixedTimeEquals(Hash(provided.ToString()), _apiKeyHash))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            await context.Response.WriteAsJsonAsync(new { error = "Missing or invalid API key." });
            return;
        }

        await _next(context);
    }

    private static byte[] Hash(string key) => SHA256.HashData(Encoding.UTF8.GetBytes(key));

    // Only the REST API under /api is key-protected. The Blazor dashboard, its
    // SignalR hub and static assets, plus /health, /swagger and /metrics, stay open.
    private static bool IsProtectedPath(PathString path) =>
        path.StartsWithSegments("/api");
}
