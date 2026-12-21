using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using AwesomeAssertions;
using Bogus;
using Keeptrack.Common.System;
using Keeptrack.Domain.Models;
using Keeptrack.Domain.Repositories;
using Keeptrack.Infrastructure.MongoDb.Entities;
using Keeptrack.WebApi.Contracts.Dto;
using Keeptrack.WebApi.IntegrationTests.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using CopyType = Keeptrack.WebApi.Contracts.Dto.CopyType;

namespace Keeptrack.WebApi.IntegrationTests.Resources;

/// <summary>
/// Basic full-cycle CRUD coverage for <c>VideoGame</c> - closes a gap flagged in docs/backlog.md ("...VideoGame still have none"), same shape as <see cref="BookResourceTest"/>.
/// </summary>
public class VideoGameResourceTest(KestrelWebAppFactory<Program> factory)
    : ResourceTestBase(factory)
{
    private const string ResourceEndpoint = "api/video-games";

    [Fact]
    public async Task VideoGameResourceFullCycle_IsOk()
    {
        await GetAsync($"/{ResourceEndpoint}", HttpStatusCode.Unauthorized);

        await Authenticate();

        var input = new Faker<VideoGameDto>()
            .Rules((f, o) =>
            {
                o.Title = f.Random.AlphaNumeric(14);
                o.Platforms = [new VideoGamePlatformDto { Platform = "PC", CopyType = CopyType.Physical, State = "Current" }];
                // Round-trips CustomImageUrl through the real Mapperly mappers and MongoDB, a plain scalar,
                // since only a real integration test catches a missed [BsonElement] or mapper ignore.
                o.CustomImageUrl = f.Internet.Url();
            })
            .Generate();
        var created = await CreateAsync($"/{ResourceEndpoint}", input);
        created.Id.Should().NotBeNullOrEmpty();

        created.Title = "New shiny title";
        await PutAsync($"/{ResourceEndpoint}/{created.Id}", created);

        var updated = await GetAsync<VideoGameDto>($"/{ResourceEndpoint}/{created.Id}");
        updated.Should().BeEquivalentTo(created);

        var finalItems = await GetAsync<PagedResult<VideoGameDto>>($"/{ResourceEndpoint}");
        var firstItem = finalItems.Items.FirstOrDefault(x => x.Id == updated.Id);
        firstItem.Should().NotBeNull();
        firstItem.Title.Should().Be(updated.Title);
    }

    [Fact]
    public async Task VideoGameResourceSearch_FiltersToMatchingPlatform_IsOk()
    {
        await Authenticate();

        var title = Guid.NewGuid().ToString();
        var created = await CreateAsync($"/{ResourceEndpoint}", new VideoGameDto
        {
            Title = title,
            Platforms = [new VideoGamePlatformDto { Platform = "PS5", CopyType = CopyType.Physical, State = "Available" }]
        });

        var results = await GetAsync<PagedResult<VideoGameDto>>($"/{ResourceEndpoint}?platform=PS5&search={title}");

        results.Items.Should().ContainSingle(x => x.Id == created.Id);
    }

    [Fact]
    public async Task VideoGameResourceOwnedAndWishlistedFilters_OnlyReturnMatchingItems_IsOk()
    {
        await Authenticate();

        var title = Guid.NewGuid().ToString();
        var platforms = new[]
        {
            // "Owned" derives from having at least one platform entry (a game's copies), not a stored flag.
            // This entry carries the ownership fields (price, vendor, acquired, reference) of every other media type's owned copies (see OwnedVersionModel).
            new VideoGamePlatformDto
            {
                Platform = "PS5", CopyType = CopyType.Physical, State = "Available",
                Price = 59.99m, Vendor = "Some store", Reference = "Collector's edition", AcquiredAt = new DateOnly(2024, 5, 17)
            }
        };
        var created = await CreateAsync($"/{ResourceEndpoint}", new VideoGameDto
        {
            Title = title,
            Platforms = [.. platforms],
            IsWishlisted = true
        });

        var owned = await GetAsync<PagedResult<VideoGameDto>>($"/{ResourceEndpoint}?IsOwned=true&search={title}");
        owned.Items.Should().ContainSingle(x => x.Id == created.Id);

        // the platform entry's ownership fields survive the full DTO, model and BSON round trip, the decimal price included
        var fetchedPlatforms = owned.Items.Single(x => x.Id == created.Id).Platforms;
        fetchedPlatforms.Should().BeEquivalentTo(platforms);

        // the WishlistController filter probe, not a list-page UI filter, still real API behaviour
        var wishlisted = await GetAsync<PagedResult<VideoGameDto>>($"/{ResourceEndpoint}?IsWishlisted=true&search={title}");
        wishlisted.Items.Should().ContainSingle(x => x.Id == created.Id);
    }

    /// <summary>
    /// The list is stored on the shared reference and filtered per caller, over the real MongoDB mapping and with no provider call.
    /// </summary>
    [Fact]
    public async Task SimilarGames_ComeFromTheReference_WithoutWhatTheCallerDismissed()
    {
        string[] similarIds = [TestExternalId.New(), TestExternalId.New()];
        using var scope = Factory.Services.CreateScope();
        var reference = await scope.ServiceProvider.GetRequiredService<IVideoGameReferenceRepository>().UpsertAsync(new VideoGameReferenceModel
        {
            Title = "Similar Games Source",
            TitleNormalized = "similar games source",
            ExternalIds = new Dictionary<string, string> { ["igdb"] = TestExternalId.New() },
            SimilarGames = new Dictionary<string, List<SimilarGameModel>>
            {
                ["igdb"] = similarIds.Select(id => new SimilarGameModel
                {
                    ExternalId = id,
                    Title = $"Similar {id}",
                    Year = 2011,
                    Ratings = new Dictionary<string, double> { ["igdb"] = 91.5, ["igdbcritic"] = 91.5 },
                    WebUrls = new Dictionary<string, string> { ["igdb"] = "https://www.igdb.com/games/similar" }
                }).ToList()
            }
        });
        TrackDocument("videogame_reference", reference.Id);

        await GetAsync($"/{ResourceEndpoint}/{reference.Id}/similar", HttpStatusCode.Unauthorized);
        await Authenticate();
        var created = await CreateAsync($"/{ResourceEndpoint}", new VideoGameDto { Title = $"Similar-{Guid.NewGuid():N}", ReferenceId = reference.Id });

        var all = await GetAsync<List<ExploreSuggestionDto>>($"/{ResourceEndpoint}/{created.Id}/similar");
        all.Select(g => g.ExternalId).Should().Equal(similarIds);
        all[0].Rating.Should().Be(91.5);
        all[0].ProviderName.Should().Be("IGDB");

        await PostNoContentAsync($"/api/explore/VideoGame/dismiss/{similarIds[0]}", new { });
        TrackResource("/api/explore/VideoGame/dismiss", similarIds[0]);

        var remaining = await GetAsync<List<ExploreSuggestionDto>>($"/{ResourceEndpoint}/{created.Id}/similar");
        remaining.Should().ContainSingle().Which.ExternalId.Should().Be(similarIds[1]);
    }

    [Fact]
    public async Task SimilarGames_AnswerNotFound_ForAGameTheCallerDoesNotOwn()
    {
        await Authenticate();
        var created = await CreateAsync($"/{ResourceEndpoint}", new VideoGameDto { Title = $"Similar-{Guid.NewGuid():N}" });
        (await GetAsync<List<ExploreSuggestionDto>>($"/{ResourceEndpoint}/{created.Id}/similar")).Should().BeEmpty();

        // seeded through the repository, since only one identity signs in over HTTP
        using var scope = Factory.Services.CreateScope();
        var foreign = await scope.ServiceProvider.GetRequiredService<IVideoGameRepository>()
            .CreateAsync(new VideoGameModel { OwnerId = $"other-{Guid.NewGuid():N}", Title = "Not the caller's" }, TestContext.Current.CancellationToken);
        TrackDocument("videogame", foreign.Id);

        await GetAsync($"/{ResourceEndpoint}/{foreign.Id}/similar", HttpStatusCode.NotFound);
    }

    /// <summary>
    /// <see cref="VideoGameDto.CustomImageUrl"/> follows <see cref="BookDto.CustomImageUrl"/>'s shape:
    /// <c>VideoGameController.OnListMappedAsync</c> applies it over the linked reference's cover on every list read.
    /// </summary>
    [Fact]
    public async Task VideoGameResourceList_CustomImageUrlOverridesTheLinkedReferencesCover()
    {
        using var scope = Factory.Services.CreateScope();
        var referenceRepository = scope.ServiceProvider.GetRequiredService<IVideoGameReferenceRepository>();
        var uniqueTitle = $"CustomImageOverrideTarget-{Guid.NewGuid():N}";

        var reference = await referenceRepository.UpsertAsync(new Keeptrack.Domain.Models.VideoGameReferenceModel
        {
            Title = "Some Reference Title",
            TitleNormalized = "some reference title",
            ExternalIds = new Dictionary<string, string> { ["rawg"] = TestExternalId.New() },
            ImageUrl = "https://example.com/reference-cover.jpg"
        });
        TrackDocument("videogame_reference", reference.Id);

        await Authenticate();
        const string customImageUrl = "https://example.com/custom-cover.jpg";
        var created = await CreateAsync($"/{ResourceEndpoint}", new VideoGameDto
        {
            Title = uniqueTitle,
            ReferenceId = reference.Id,
            CustomImageUrl = customImageUrl
        });

        var list = await GetAsync<PagedResult<VideoGameDto>>($"/{ResourceEndpoint}?search={uniqueTitle}");
        var item = list.Items.Should().ContainSingle(x => x.Id == created.Id).Subject;
        item.ImageUrl.Should().Be(customImageUrl);
    }
}
