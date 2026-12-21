using System.Collections.Generic;

namespace Keeptrack.Domain.Models;

/// <summary>
/// A title a provider suggests and nobody has to track: what a suggestion card needs, wherever the suggestion was stored.
/// </summary>
public interface IDiscoveredTitle
{
    string ExternalId { get; }

    string Title { get; }

    int? Year { get; }

    string? ImageUrl { get; }

    /// <summary>Ratings keyed by source.</summary>
    Dictionary<string, double> Ratings { get; }

    /// <summary>Provider pages keyed by source.</summary>
    Dictionary<string, string> WebUrls { get; }
}
