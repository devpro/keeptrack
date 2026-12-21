using System.Collections.Generic;
using MongoDB.Bson.Serialization.Attributes;

namespace Keeptrack.Infrastructure.MongoDb.Entities;

/// <summary>
/// An embedded similar game, see <see cref="Keeptrack.Domain.Models.SimilarGameModel"/>.
/// </summary>
public class SimilarGame
{
    [BsonElement("external_id")]
    public required string ExternalId { get; set; }

    public required string Title { get; set; }

    public int? Year { get; set; }

    [BsonElement("image_url")]
    public string? ImageUrl { get; set; }

    public Dictionary<string, double> Ratings { get; set; } = [];

    [BsonElement("web_urls")]
    public Dictionary<string, string> WebUrls { get; set; } = [];
}
