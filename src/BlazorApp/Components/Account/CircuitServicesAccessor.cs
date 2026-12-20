namespace Keeptrack.BlazorApp.Components.Account;

/// <summary>
/// Gives code outside the circuit's DI scope the services of the circuit whose activity is running, or null outside a circuit.
/// </summary>
/// <remarks>
/// IHttpClientFactory builds its handlers in their own scope, and the request behind a circuit's WebSocket has another one,
/// so neither reaches the circuit's initialized <c>NavigationManager</c>.
/// </remarks>
public sealed class CircuitServicesAccessor
{
    private readonly AsyncLocal<IServiceProvider?> _services = new();

    public IServiceProvider? Services
    {
        get => _services.Value;
        set => _services.Value = value;
    }
}
