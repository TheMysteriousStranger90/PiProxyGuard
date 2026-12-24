using PiProxyGuard.Web.Models;

namespace PiProxyGuard.Web.Realtime;

/// <summary>
/// In-process pub/sub the dashboard components subscribe to for live updates.
/// A single background heartbeat (<see cref="LiveMonitorBackgroundService"/>)
/// raises these events; each open Blazor Server circuit handles them and calls
/// <c>StateHasChanged</c>, so updates flow to the browser over the circuit's
/// SignalR transport without any per-component polling.
/// </summary>
public sealed class LiveUpdateNotifier
{
    private int _hubClients;

    /// <summary>True while a dashboard page or an external hub client is connected.</summary>
    public bool HasListeners => DataChanged is not null || AlertRaised is not null || Volatile.Read(ref _hubClients) > 0;

    /// <summary>Raised once for every newly detected alert.</summary>
    public event Action<AlertDto>? AlertRaised;

    /// <summary>Raised on every heartbeat so pages can refresh their data.</summary>
    public event Action? DataChanged;

    public void RaiseAlert(AlertDto alert) => AlertRaised?.Invoke(alert);

    public void RaiseDataChanged() => DataChanged?.Invoke();

    internal void HubClientConnected() => Interlocked.Increment(ref _hubClients);

    internal void HubClientDisconnected() => Interlocked.Decrement(ref _hubClients);
}
