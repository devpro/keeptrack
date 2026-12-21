using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using AwesomeAssertions;
using Keeptrack.Testing.Shared.Authentication;
using Keeptrack.WebApi.Contracts.Dto;
using Keeptrack.WebApi.IntegrationTests.Hosting;
using Microsoft.Extensions.DependencyInjection;
using MongoDB.Bson;
using MongoDB.Driver;
using Xunit;

namespace Keeptrack.WebApi.IntegrationTests.Resources;

/// <summary>
/// End-to-end share lifecycle against the live API.
/// The recipient is matched by account email, so the single test account self-shares (as the Playwright smoke test does).
/// Self-share means the recipient already owns everything shared, which is exactly the dedup path:
/// reads flag the items as already-in-collection and a copy returns the existing item instead of duplicating.
/// A grant to a different email is invisible to others.
/// </summary>
public class ShareResourceTest(KestrelWebAppFactory<Program> factory)
    : ResourceTestBase(factory)
{
    [Fact]
    public async Task ShareEndpoints_RequireAuthentication()
    {
        await GetAsync("/api/shares", HttpStatusCode.Unauthorized);
        await GetAsync("/api/shared-with-me", HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task MediaShare_IsReadableWithFilters_AndAddIsDedupSafe_ThenRevocable()
    {
        await Authenticate();
        var ownEmail = TestAuthentication.PrimaryEmail;
        var tag = Guid.NewGuid().ToString("N");

        var favourite = await CreateAsync("/api/movies", new MovieDto { Title = $"ShareFav-{tag}", Year = 1999, Rating = 5, IsFavorite = true });
        var plain = await CreateAsync("/api/movies", new MovieDto { Title = $"SharePlain-{tag}", Year = 2001, Rating = 2 });

        var share = await PostAsync<CreateShareRequestDto, ShareDto>("/api/shares", new CreateShareRequestDto
        {
            RecipientEmail = ownEmail,
            IncludedCategories = [ShareCategory.Movies],
            Label = "Myself"
        });
        TrackResource("/api/shares", share.Id);

        // owner sees their own grant; recipient (self) sees the shared collection
        (await GetAsync<List<ShareDto>>("/api/shares")).Should().Contain(s => s.Id == share.Id && s.Label == "Myself");
        (await GetAsync<List<SharedCollectionSummaryDto>>("/api/shared-with-me"))
            .Should().Contain(s => s.ShareId == share.Id && s.IncludedCategories.Contains(ShareCategory.Movies));

        // read the shared movies, searching to isolate this test's items; both are already-in-collection (self-share)
        var page = await GetAsync<SharedCategoryPageDto<MovieDto>>($"/api/shared-with-me/{share.Id}/movies?search={tag}&sort=rating");
        page.Items.Should().Contain(m => m.Id == favourite.Id).And.Contain(m => m.Id == plain.Id);
        page.AlreadyInCollectionIds.Should().Contain(favourite.Id!).And.Contain(plain.Id!);

        // the favourites filter narrows to the sharer's favourite only
        var favPage = await GetAsync<SharedCategoryPageDto<MovieDto>>($"/api/shared-with-me/{share.Id}/movies?search={tag}&IsFavorite=true");
        favPage.Items.Should().Contain(m => m.Id == favourite.Id).And.NotContain(m => m.Id == plain.Id);

        // adding an item the recipient already owns is dedup-safe: no duplicate, returns the existing item
        var copy = await PostAsync<object, CopyResultDto<MovieDto>>($"/api/shared-with-me/{share.Id}/movies/{favourite.Id}/copy", new { }, HttpStatusCode.OK);
        copy.AlreadyInCollection.Should().BeTrue();
        copy.Item.Id.Should().Be(favourite.Id);

        // a category not in scope is an indistinguishable 404
        await GetAsync($"/api/shared-with-me/{share.Id}/tv-shows", HttpStatusCode.NotFound);

        // revoking removes access
        await DeleteAsync($"/api/shares/{share.Id}");
        await GetAsync($"/api/shared-with-me/{share.Id}/movies", HttpStatusCode.NotFound);
        (await GetAsync<List<SharedCollectionSummaryDto>>("/api/shared-with-me")).Should().NotContain(s => s.ShareId == share.Id);
    }

    [Fact]
    public async Task PersonalShare_IsReadableAsListAndReadOnlyDetail_ButNeverCopyable()
    {
        await Authenticate();
        var ownEmail = TestAuthentication.PrimaryEmail;
        var tag = Guid.NewGuid().ToString("N");

        var car = await CreateAsync("/api/cars", new CarDto { Name = $"ShareCar-{tag}", EnergyType = CarEnergyType.Combustion });
        var entry = await CreateAsync("/api/car-history", new CarHistoryDto
        {
            CarId = car.Id!,
            HistoryDate = new DateTime(2025, 6, 1, 0, 0, 0, DateTimeKind.Utc),
            EventType = CarHistoryType.Maintenance,
            Cost = 120.50,
            Description = "Service"
        });

        var share = await PostAsync<CreateShareRequestDto, ShareDto>("/api/shares", new CreateShareRequestDto
        {
            RecipientEmail = ownEmail,
            IncludedCategories = [ShareCategory.Cars]
        });
        TrackResource("/api/shares", share.Id);

        // the shared car appears in the recipient's read-only list
        (await GetAsync<List<CarDto>>($"/api/shared-with-me/{share.Id}/cars"))
            .Should().Contain(c => c.Id == car.Id && c.Name == $"ShareCar-{tag}");

        // the read-only detail returns the parent, its full history and computed metrics
        var detail = await GetAsync<SharedDetailDto<CarDto, CarHistoryDto, CarMetricsDto>>($"/api/shared-with-me/{share.Id}/cars/{car.Id}");
        detail.Parent.Id.Should().Be(car.Id);
        detail.Children.Should().Contain(h => h.Id == entry.Id);
        detail.Metrics.Should().NotBeNull();

        // a personal category not in this grant is an indistinguishable 404
        await GetAsync($"/api/shared-with-me/{share.Id}/houses", HttpStatusCode.NotFound);

        // personal data is never copyable, so there is no copy route for it
        await PostNoContentAsync($"/api/shared-with-me/{share.Id}/cars/{car.Id}/copy", new { }, HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task CollectionShare_IsReadableAsAFilterableList_ButNeverCopyable()
    {
        await Authenticate();
        var ownEmail = TestAuthentication.PrimaryEmail;
        var tag = Guid.NewGuid().ToString("N");

        var favourite = await CreateAsync("/api/collectibles", new CollectibleDto { Title = $"ShareColFav-{tag}", Brand = "Lego", Year = 2015, IsFavorite = true });
        var plain = await CreateAsync("/api/collectibles", new CollectibleDto { Title = $"ShareColPlain-{tag}", Year = 2018 });

        var share = await PostAsync<CreateShareRequestDto, ShareDto>("/api/shares", new CreateShareRequestDto
        {
            RecipientEmail = ownEmail,
            IncludedCategories = [ShareCategory.Collectibles]
        });
        TrackResource("/api/shares", share.Id);

        (await GetAsync<List<SharedCollectionSummaryDto>>("/api/shared-with-me"))
            .Should().Contain(s => s.ShareId == share.Id && s.IncludedCategories.Contains(ShareCategory.Collectibles));

        // the shared collectibles read as a normal paged list, searchable like the owner's own list
        var page = await GetAsync<SharedCategoryPageDto<CollectibleDto>>($"/api/shared-with-me/{share.Id}/collectibles?search={tag}");
        page.Items.Should().Contain(c => c.Id == favourite.Id).And.Contain(c => c.Id == plain.Id);
        // a view-only category never advertises copy-ability
        page.AlreadyInCollectionIds.Should().BeEmpty();

        // the favourites filter narrows to the favourite only
        var favPage = await GetAsync<SharedCategoryPageDto<CollectibleDto>>($"/api/shared-with-me/{share.Id}/collectibles?search={tag}&IsFavorite=true");
        favPage.Items.Should().Contain(c => c.Id == favourite.Id).And.NotContain(c => c.Id == plain.Id);

        // a category not in scope is an indistinguishable 404
        await GetAsync($"/api/shared-with-me/{share.Id}/gear", HttpStatusCode.NotFound);

        // collections are never copyable, so there is no copy route for them
        await PostNoContentAsync($"/api/shared-with-me/{share.Id}/collectibles/{favourite.Id}/copy", new { }, HttpStatusCode.NotFound);
    }

    /// <summary>
    /// A grant stores its categories by name, since a stored number silently means another category once the enum changes.
    /// A grant stored with numbers reads the same, so the application runs before or after `scripts/migrate-share-categories-to-names.js`.
    /// </summary>
    [Fact]
    public async Task Categories_AreStoredByName_AndNumbersStillRead()
    {
        await Authenticate();
        var share = await PostAsync<CreateShareRequestDto, ShareDto>("/api/shares", new CreateShareRequestDto
        {
            RecipientEmail = $"not-me-{Guid.NewGuid():N}@example.com",
            IncludedCategories = [ShareCategory.Movies, ShareCategory.Cars],
            EditableCategories = [ShareCategory.Cars]
        });
        TrackResource("/api/shares", share.Id);

        var collection = Factory.Services.GetRequiredService<IMongoDatabase>().GetCollection<BsonDocument>("share");
        var byId = Builders<BsonDocument>.Filter.Eq("_id", ObjectId.Parse(share.Id));
        var stored = await collection.Find(byId).SingleAsync(TestContext.Current.CancellationToken);
        stored["included_categories"].Should().Be(new BsonArray { "Movies", "Cars" });
        stored["editable_categories"].Should().Be(new BsonArray { "Cars" });

        await collection.UpdateOneAsync(byId,
            Builders<BsonDocument>.Update.Set("included_categories", new BsonArray { 0, 7 }).Set("editable_categories", new BsonArray { 7 }),
            cancellationToken: TestContext.Current.CancellationToken);
        var read = (await GetAsync<List<ShareDto>>("/api/shares")).Should().ContainSingle(s => s.Id == share.Id).Subject;
        read.IncludedCategories.Should().Equal(ShareCategory.Movies, ShareCategory.Cars);
        read.EditableCategories.Should().Equal(ShareCategory.Cars);
    }

    [Fact]
    public async Task ShareToADifferentEmail_IsNotVisibleToOthers()
    {
        await Authenticate();

        var share = await PostAsync<CreateShareRequestDto, ShareDto>("/api/shares", new CreateShareRequestDto
        {
            RecipientEmail = $"not-me-{Guid.NewGuid():N}@example.com",
            IncludedCategories = [ShareCategory.Movies]
        });
        TrackResource("/api/shares", share.Id);

        (await GetAsync<List<SharedCollectionSummaryDto>>("/api/shared-with-me")).Should().NotContain(s => s.ShareId == share.Id);
        await GetAsync($"/api/shared-with-me/{share.Id}/movies", HttpStatusCode.NotFound);
    }
}
