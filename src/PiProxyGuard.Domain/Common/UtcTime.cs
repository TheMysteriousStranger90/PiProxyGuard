namespace PiProxyGuard.Domain.Common;

/// <summary>Normalizes incoming times; the whole system stores and compares UTC.</summary>
public static class UtcTime
{
    /// <summary>Converts local times and takes a time without a zone as UTC already.</summary>
    public static DateTime Ensure(DateTime value) =>
        value.Kind == DateTimeKind.Local
            ? value.ToUniversalTime()
            : DateTime.SpecifyKind(value, DateTimeKind.Utc);
}
