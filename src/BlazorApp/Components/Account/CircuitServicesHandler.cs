using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Keeptrack.BlazorApp.Components.Account;

/// <summary>
/// Publishes the circuit's services to <see cref="CircuitServicesAccessor"/> for the length of each browser event.
/// </summary>
public sealed class CircuitServicesHandler(IServiceProvider services, CircuitServicesAccessor accessor, CircuitApiToken apiToken) : CircuitHandler
{
    public override Func<CircuitInboundActivityContext, Task> CreateInboundActivityHandler(Func<CircuitInboundActivityContext, Task> next) =>
        async context =>
        {
            accessor.Services = services;
            try
            {
                await next(context);
            }
            finally
            {
                accessor.Services = null;
            }
        };

    /// <summary>
    /// A connection brings the browser's current cookie, whose token can be newer than one pushed before the connection dropped.
    /// </summary>
    public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        apiToken.Clear();
        return Task.CompletedTask;
    }
}
