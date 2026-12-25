using System.Net;

namespace PiProxyGuard.Tests.Integration;

/// <summary>
/// Stands in for the network: answers every outgoing request from a delegate,
/// so no integration test ever reaches a real blocklist feed or provider.
/// </summary>
internal sealed class StubHttpMessageHandler : HttpMessageHandler
{
    private readonly Func<HttpRequestMessage, HttpResponseMessage> _respond;

    public StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) => _respond = respond;

    public static HttpResponseMessage Text(string content) =>
        new(HttpStatusCode.OK) { Content = new StringContent(content) };

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var response = _respond(request);
        response.RequestMessage = request;
        return Task.FromResult(response);
    }
}
