using Microsoft.AspNetCore.Mvc;
using PiProxyGuard.Infrastructure.Squid;

namespace PiProxyGuard.Api.Controllers;

/// <summary>Shared answer for rules that are stored but not enforced by Squid.</summary>
internal static class SquidResultExtensions
{
    /// <summary>
    /// 502 with an explanation. Deliberately not a success status: a script that blocks a
    /// domain must not believe the domain is blocked when it is not.
    /// </summary>
    public static ObjectResult SquidRejectedChange(this ControllerBase controller) =>
        controller.StatusCode(StatusCodes.Status502BadGateway, new { error = DomainAclWriter.NotAppliedMessage });
}
