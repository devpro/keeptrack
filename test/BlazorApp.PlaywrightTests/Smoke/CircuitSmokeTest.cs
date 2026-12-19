using System;
using System.Linq;
using System.Threading.Tasks;
using Keeptrack.BlazorApp.PlaywrightTests.Hosting;
using Keeptrack.BlazorApp.PlaywrightTests.Pages;
using Keeptrack.WebApi.Contracts.Dto;
using Microsoft.Playwright;
using Xunit;

namespace Keeptrack.BlazorApp.PlaywrightTests.Smoke;

/// <summary>
/// A circuit that dies leaves a page that looks loaded and answers no click, so each test here proves the page with a click rather than with its content.
/// </summary>
[Trait("Category", "E2eTests")]
[Trait("Mode", "Mutating")]
public class CircuitSmokeTest(End2EndFixture fixture) : SmokeTestBase(fixture)
{
    /// <summary>Each seeded set weighs more than the 32 KB the Blazor hub accepts in one message.</summary>
    private static readonly string s_longText = new('n', 3000);

    [Fact]
    public async Task ListPage_LoadedDirectlyWithLongItems_AnswersAClick()
    {
        SkipIfReadOnly();

        var prefix = $"E2e Circuit Gear {Guid.NewGuid():N}";
        foreach (var index in Enumerable.Range(1, 20))
        {
            await CreateItemAsync("/api/gear", new GearDto { Title = $"{prefix} {index}", Notes = s_longText });
        }

        var list = await new ListPage(Page, $"/gear?search={Uri.EscapeDataString(prefix)}", "Gear").OpenAsync();

        await list.ClickAddAsync();
    }

    [Fact]
    public async Task JournalPage_LoadedDirectlyWithALongHistory_AnswersAClick()
    {
        SkipIfReadOnly();

        var car = await CreateItemAsync("/api/cars", new CarDto { Name = $"E2e Circuit Car {Guid.NewGuid():N}" });
        foreach (var day in Enumerable.Range(1, 20))
        {
            await CreateItemAsync("/api/car-history", new CarHistoryDto
            {
                CarId = car.Id!,
                HistoryDate = new DateTime(2026, 1, day, 0, 0, 0, DateTimeKind.Utc),
                EventType = CarHistoryType.Maintenance,
                Description = s_longText
            });
        }

        await Page.GotoAsync($"/cars/{car.Id}");

        await ClickUntilVisibleAsync(Page.GetByRole(AriaRole.Button, new PageGetByRoleOptions { Name = "+ Add entry" }), Page.Locator(".kt-modal"));
    }

    [Fact]
    public async Task PlaylistPage_LoadedDirectlyWithManySongs_AnswersAClick()
    {
        SkipIfReadOnly();

        var prefix = $"E2e Circuit Song {Guid.NewGuid():N}";
        var playlist = new PlaylistDto { Title = $"E2e Circuit Playlist {Guid.NewGuid():N}" };
        foreach (var index in Enumerable.Range(1, 20))
        {
            var song = await CreateItemAsync("/api/songs", new SongDto { Title = $"{prefix} {index}", Artist = s_longText });
            playlist.SongIds.Add(song.Id!);
        }

        playlist = await CreateItemAsync("/api/playlists", playlist);

        await Page.GotoAsync($"/playlists/{playlist.Id}");

        // the first row's "Move up" is disabled until another song takes its place
        var rows = Page.GetByTitle("Remove from playlist");
        await Assertions.Expect(rows).ToHaveCountAsync(20);
        await Page.GetByTitle("Move down").First.ClickAsync();
        await Assertions.Expect(Page.GetByText($"{prefix} 2", new PageGetByTextOptions { Exact = true })).ToBeVisibleAsync();
        await rows.First.ClickAsync();
        await Assertions.Expect(rows).ToHaveCountAsync(19);
    }

    private static async Task ClickUntilVisibleAsync(ILocator trigger, ILocator expected)
    {
        await Assertions.Expect(trigger).ToBeVisibleAsync();
        for (var attempt = 0; attempt < 5 && !await expected.IsVisibleAsync(); attempt++)
        {
            await trigger.ClickAsync();
            await trigger.Page.WaitForTimeoutAsync(1000);
        }

        await Assertions.Expect(expected).ToBeVisibleAsync();
    }
}
