using Microsoft.IdentityModel.JsonWebTokens;

namespace Keeptrack.BlazorApp.Components.Account;

/// <summary>
/// The API token renewed since the circuit connected, null until the first renewal.
/// </summary>
/// <remarks>
/// A circuit only sees the cookie its WebSocket opened with, so a token renewed through <c>/auth/refresh</c> never reaches it on its own.
/// </remarks>
public sealed class CircuitApiToken
{
    public string? Value { get; private set; }

    /// <summary>
    /// Adopts a token of the circuit's own user, and ignores any other, so that a renewal never swaps the identity behind the session.
    /// The signature is left to WebApi, which validates it on every call.
    /// </summary>
    public bool TryRenew(string? token, string? userId)
    {
        var handler = new JsonWebTokenHandler();
        if (string.IsNullOrEmpty(userId) || !handler.CanReadToken(token)) return false;

        try
        {
            if (handler.ReadJsonWebToken(token).Subject != userId) return false;
        }
        catch (ArgumentException)
        {
            // has the shape of a token, but its content does not decode
            return false;
        }

        Value = token;
        return true;
    }

    public void Clear() => Value = null;
}
