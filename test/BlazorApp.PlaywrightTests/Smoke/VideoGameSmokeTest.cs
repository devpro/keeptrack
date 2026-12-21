using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Keeptrack.BlazorApp.PlaywrightTests.Hosting;
using Keeptrack.BlazorApp.PlaywrightTests.Pages;
using Keeptrack.Domain.Models;
using Keeptrack.Testing.Shared.Providers;
using Keeptrack.WebApi.Contracts.Dto;
using Microsoft.Playwright;
using Xunit;

namespace Keeptrack.BlazorApp.PlaywrightTests.Smoke;

/// <summary>
/// Uses a real, well-known video game so linking exercises the real provider, IGDB, the deployment default the detail page's linker searches.
/// </summary>
[Trait("Category", "E2eTests")]
[Trait("Mode", "Mutating")]
public class VideoGameSmokeTest(End2EndFixture fixture) : SmokeTestBase(fixture)
{
    private const string Title = "Half-Life 2";
    private const string Year = "2004";

    /// <summary>
    /// The section reads the stored reference, so a seeded one shows it without a provider.
    /// The reload proves the dismissal was recorded by the server rather than only removed from the page.
    /// </summary>
    [Fact]
    public async Task SimilarGames_ShowOnTheGame_AndADismissedOneStaysAway()
    {
        SkipIfReadOnly();
        Assert.SkipUnless(Fixture.CanSeedDatabaseDirectly, "E2E_TARGET_URL is set; a reference can't be seeded in a remote deployment.");

        var run = Guid.NewGuid().ToString("N")[..8];
        var similar = Enumerable.Range(1, 3).Select(i => new SimilarGameModel
        {
            ExternalId = $"e2e-{Guid.NewGuid():N}",
            Title = $"E2e Similar {run} {i}",
            Year = 2001,
            Ratings = new Dictionary<string, double> { ["igdb"] = 95, ["igdbcritic"] = 95 },
            WebUrls = new Dictionary<string, string> { ["igdb"] = "https://www.igdb.com/games/e2e" }
        }).ToList();
        var referenceId = await Fixture.SeedVideoGameReferenceAsync(new VideoGameReferenceModel
        {
            Title = $"E2e Game {run}",
            TitleNormalized = $"e2e game {run}",
            ExternalIds = new Dictionary<string, string> { ["igdb"] = $"e2e-{Guid.NewGuid():N}" },
            SimilarGames = new Dictionary<string, List<SimilarGameModel>> { ["igdb"] = similar }
        });
        var game = await CreateItemAsync("/api/video-games", new VideoGameDto { Title = $"E2e Game {run}", ReferenceId = referenceId });

        await Page.GotoAsync($"/video-games/{game.Id}");
        var detail = new VideoGameDetailPage(Page);
        await detail.WaitForReadyAsync();

        await Assertions.Expect(detail.SimilarGame(similar[0].Title)).ToContainTextAsync("2001");
        await Assertions.Expect(detail.SimilarGame(similar[0].Title)).ToContainTextAsync("95.0");

        TrackCleanup(() => Fixture.DeleteItemAsync($"/api/explore/VideoGame/dismiss/{similar[1].ExternalId}"));
        await detail.DismissSimilarGameAsync(similar[1].Title);

        await Page.ReloadAsync();
        await detail.WaitForReadyAsync();
        await Assertions.Expect(detail.SimilarGame(similar[0].Title)).ToBeVisibleAsync();
        await Assertions.Expect(detail.SimilarGame(similar[2].Title)).ToBeVisibleAsync();
        await Assertions.Expect(detail.SimilarGame(similar[1].Title)).ToBeHiddenAsync();
    }

    [Fact]
    [LiveProvider]
    public async Task AddLinkAndDelete_VideoGameThroughTheList()
    {
        SkipIfReadOnly();

        var home = await new HomePage(Page).OpenAsync();
        var list = await home.OpenVideoGamesAsync();
        await list.ClickAddAsync();
        await list.FillByPlaceholderAsync("Title", Title);
        await list.FillByPlaceholderAsync("Year", Year);
        await list.SaveNewAsync();

        var detail = new VideoGameDetailPage(Page);
        await detail.WaitForReadyAsync();
        // registered as soon as the item exists, so an assertion failure below still removes it
        TrackOpenItem("/api/video-games");

        await detail.SearchAndLinkFirstResultAsync();

        await Assertions.Expect(detail.CoverImage.First).ToBeVisibleAsync();
    }
}
