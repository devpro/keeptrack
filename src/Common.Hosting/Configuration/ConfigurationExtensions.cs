using Microsoft.Extensions.Configuration;

namespace Keeptrack.Common.Hosting.Configuration;

public static class ConfigurationExtensions
{
    /// <summary>
    /// Reads a configuration section as <typeparamref name="T"/>, and throws when a reference type has no value,
    /// so that a missing setting stops the application at startup rather than at its first use.
    /// A missing value type keeps its default, which is how an unset feature flag reads as false.
    /// </summary>
    public static T TryGetSection<T>(this IConfiguration configuration, string sectionKey) =>
        configuration.GetSection(sectionKey).Get<T>()
        ?? throw new InvalidOperationException($"Section \"{sectionKey}\" value cannot be read as \"{typeof(T).Name}\"");
}
