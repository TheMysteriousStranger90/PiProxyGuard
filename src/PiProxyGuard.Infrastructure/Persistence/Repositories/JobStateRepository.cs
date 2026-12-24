using Microsoft.EntityFrameworkCore;
using PiProxyGuard.Domain.Abstractions.Repositories;
using PiProxyGuard.Domain.Entities;

namespace PiProxyGuard.Infrastructure.Persistence.Repositories;

/// <summary>EF Core implementation of <see cref="IJobStateRepository"/>.</summary>
public class JobStateRepository : Repository<JobState>, IJobStateRepository
{
    public JobStateRepository(AppDbContext dbContext) : base(dbContext)
    {
    }

    public async Task<JobState?> GetByNameAsync(string name, CancellationToken cancellationToken = default) =>
        await Set.SingleOrDefaultAsync(s => s.Name == name, cancellationToken);
}
