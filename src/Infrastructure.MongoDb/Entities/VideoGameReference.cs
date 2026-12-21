using System;
using System.Collections.Generic;
using MongoDB.Bson;
using MongoDB.Bson.Serialization.Attributes;

namespace Keeptrack.Infrastructure.MongoDb.Entities;

/// <summary>
/// Shared video game metadata (<c>videogame_reference</c>).
/// See <see cref="TvShowReference"/> for why it has no <c>owner_id</c>.
/// </summary>
public class VideoGameReference : IHasMatchedAliases
{
    [BsonId]
    [BsonRepresentation(BsonType.ObjectId)]
    public string? Id { get; set; }

    public required string Title { get; set; }

    [BsonElement("title_normalized")]
    public required string TitleNormalized { get; set; }

    public int? Year { get; set; }

    public string? Synopsis { get; set; }

    public List<string> Platforms { get; set; } = [];

    [BsonElement("external_ids")]
    public required Dictionary<string, string> ExternalIds { get; set; }

    [BsonElement("matched_aliases")]
    public List<ReferenceMatch> MatchedAliases { get; set; } = [];

    public List<string> Genres { get; set; } = [];

    /// <summary>Aggregate ratings keyed by source ("igdb", "igdbcritic", "rawg", "metacritic"), see <see cref="ReferenceRating"/>.</summary>
    public Dictionary<string, ReferenceRating> Ratings { get; set; } = [];

    [BsonElement("image_url")]
    public string? ImageUrl { get; set; }

    /// <summary>Similar games per provider (see <see cref="Keeptrack.Domain.Models.VideoGameReferenceModel.SimilarGames"/>).</summary>
    [BsonElement("similar_games")]
    public Dictionary<string, List<SimilarGame>> SimilarGames { get; set; } = [];

    /// <summary>Last provider id adoption attempt per provider (see <see cref="Keeptrack.Domain.Models.VideoGameReferenceModel.ProviderAdoptionCheckedAt"/>).</summary>
    [BsonElement("provider_adoption_checked_at")]
    public Dictionary<string, DateTime> ProviderAdoptionCheckedAt { get; set; } = [];

    [BsonElement("last_enriched_at")]
    public DateTime? LastEnrichedAt { get; set; }
}
