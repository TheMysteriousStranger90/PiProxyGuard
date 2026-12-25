using PiProxyGuard.Domain.Entities;

namespace PiProxyGuard.Domain.Abstractions.Repositories;

/// <summary>Access to the completion times of scheduled jobs.</summary>
public interface IJobStateRepository : IRepository<JobState>
{
    /// <summary>Returns the state of a job, or null when it has never completed.</summary>
    Task<JobState?> GetByNameAsync(string name, CancellationToken cancellationToken = default);
}
