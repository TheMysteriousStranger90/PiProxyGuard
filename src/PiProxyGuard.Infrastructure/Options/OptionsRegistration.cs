using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace PiProxyGuard.Infrastructure.Options;

/// <summary>
/// Binds the configuration sections. Values that would make a background loop spin or
/// never run stop the start with a message naming the setting; anything the services
/// already tolerate (e.g. a negative retention meaning "keep forever") is left alone.
/// </summary>
internal static class OptionsRegistration
{
    public static IServiceCollection AddPiProxyGuardOptions(
        this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<AccessLogOptions>()
            .Bind(configuration.GetSection(AccessLogOptions.SectionName))
            .Validate(o => o.PollIntervalSeconds is >= 1 and <= 86_400,
                "AccessLog:PollIntervalSeconds must be between 1 and 86400.")
            .Validate(o => o.BatchSize is >= 1 and <= 100_000, "AccessLog:BatchSize must be between 1 and 100000.")
            .ValidateOnStart();

        services.AddOptions<BlocklistOptions>()
            .Bind(configuration.GetSection(BlocklistOptions.SectionName))
            .Validate(o => o.UpdateIntervalHours is >= 1 and <= 8_760,
                "Blocklist:UpdateIntervalHours must be between 1 and 8760.")
            .ValidateOnStart();

        services.AddOptions<DetectionOptions>()
            .Bind(configuration.GetSection(DetectionOptions.SectionName))
            .Validate(o => o.IntervalMinutes is >= 1 and <= 10_080,
                "Detection:IntervalMinutes must be between 1 and 10080.")
            .Validate(o => o.WindowMinutes is >= 1 and <= 10_080,
                "Detection:WindowMinutes must be between 1 and 10080.")
            .ValidateOnStart();

        services.Configure<TunnelOptions>(configuration.GetSection(TunnelOptions.SectionName));
        services.Configure<ApiOptions>(configuration.GetSection(ApiOptions.SectionName));
        services.Configure<NotificationOptions>(configuration.GetSection(NotificationOptions.SectionName));
        services.Configure<GeoIpOptions>(configuration.GetSection(GeoIpOptions.SectionName));
        services.Configure<ThreatIntelOptions>(configuration.GetSection(ThreatIntelOptions.SectionName));
        services.Configure<ReportOptions>(configuration.GetSection(ReportOptions.SectionName));
        services.Configure<ThreatIntelScanOptions>(configuration.GetSection(ThreatIntelScanOptions.SectionName));
        return services;
    }
}
