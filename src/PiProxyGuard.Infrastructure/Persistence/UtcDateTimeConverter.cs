using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using PiProxyGuard.Domain.Common;

namespace PiProxyGuard.Infrastructure.Persistence;

/// <summary>
/// SQLite stores dates as text without a zone, so they come back with an unspecified
/// kind and lose the "Z" in JSON; clients would then read them as local time. This
/// converter marks every loaded date as UTC and converts local ones before storing.
/// The stored format does not change.
/// </summary>
internal sealed class UtcDateTimeConverter : ValueConverter<DateTime, DateTime>
{
    public UtcDateTimeConverter()
        : base(value => UtcTime.Ensure(value), value => DateTime.SpecifyKind(value, DateTimeKind.Utc))
    {
    }
}
