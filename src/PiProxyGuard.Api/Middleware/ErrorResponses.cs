using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;

namespace PiProxyGuard.Api.Middleware;

/// <summary>Gives every failed API request the same body: <c>{ "error": "..." }</c>.</summary>
public static class ErrorResponses
{
    private const string InternalError = "An internal error occurred. The server log has the details.";

    /// <summary>Answers invalid parameters and bodies in the same shape as the controllers do.</summary>
    public static IMvcBuilder AddUniformValidationErrors(this IMvcBuilder builder) =>
        builder.ConfigureApiBehaviorOptions(options =>
        {
            // Leaves the body of a bare NotFound() empty for UseUniformStatusCodes to fill in.
            options.SuppressMapClientErrors = true;
            options.InvalidModelStateResponseFactory = context =>
            {
                var messages = context.ModelState
                    .SelectMany(entry => entry.Value!.Errors.Select(e =>
                        string.IsNullOrEmpty(entry.Key) ? e.ErrorMessage : $"{entry.Key}: {e.ErrorMessage}"));
                return new BadRequestObjectResult(new { error = string.Join(' ', messages) });
            };
        });

    /// <summary>
    /// Adds the error text to API responses that have only a status code: an unknown id or
    /// address, a wrong method or content type, too many requests.
    /// </summary>
    public static IApplicationBuilder UseUniformStatusCodes(this IApplicationBuilder app) =>
        app.UseStatusCodePages(context =>
        {
            var response = context.HttpContext.Response;
            return context.HttpContext.Request.Path.StartsWithSegments("/api")
                ? response.WriteAsJsonAsync(new { error = ReasonPhrases.GetReasonPhrase(response.StatusCode) })
                : Task.CompletedTask;
        });

    /// <summary>
    /// Turns unhandled exceptions into a 500 without internals: JSON for the API, plain
    /// text for a browser opening a dashboard page. The exception itself is logged.
    /// </summary>
    public static IApplicationBuilder UseUniformExceptionHandler(this IApplicationBuilder app) =>
        app.UseExceptionHandler(errorApp => errorApp.Run(context =>
            context.Request.Path.StartsWithSegments("/api")
                ? context.Response.WriteAsJsonAsync(new { error = InternalError })
                : WriteTextAsync(context.Response)));

    private static Task WriteTextAsync(HttpResponse response)
    {
        response.ContentType = "text/plain; charset=utf-8";
        return response.WriteAsync(InternalError);
    }
}
