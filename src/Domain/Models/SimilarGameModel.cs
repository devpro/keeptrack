using System.Collections.Generic;

namespace Keeptrack.Domain.Models;

/// <summary>
/// A game the provider lists as similar to a referenced one, embedded in <see cref="VideoGameReferenceModel.SimilarGames"/>.
/// It carries what a card shows, since the game usually has no reference document of its own.
/// </summary>
public class SimilarGameModel : IDiscoveredTitle
{
    /// <summary>The id in the number space of the provider that keys the list.</summary>
    public required string ExternalId { get; set; }

    public required string Title { get; set; }

    public int? Year { get; set; }

    public string? ImageUrl { get; set; }

    public Dictionary<string, double> Ratings { get; set; } = [];

    public Dictionary<string, string> WebUrls { get; set; } = [];
}
