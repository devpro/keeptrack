using System;
using System.Linq;
using System.Text.RegularExpressions;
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
public partial class CircuitSmokeTest(End2EndFixture fixture) : SmokeTestBase(fixture)
{
    [GeneratedRegex("/account/login\\?returnUrl=.*watch-next")]
    private static partial Regex LoginRegex();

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

    /// <summary>
    /// The import hub calls no API, so the page opens with the stale token and the first 401 happens inside the live circuit.
    /// Watch Next does not catch its load failure, so a redirect that throws ends the circuit.
    /// </summary>
    [Fact]
    public async Task StaleToken_InALiveCircuit_RedirectsToLogin()
    {
        var page = await OpenImportWithAStaleTokenAsync("stale-circuit");

        await page.GetByRole(AriaRole.Link, new PageGetByRoleOptions { Name = "Watch next" }).ClickAsync();

        // asserts the URL rather than LoginPage's readiness, whose retry reloads the page and reaches login even after the circuit died
        await Assertions.Expect(page).ToHaveURLAsync(LoginRegex());
    }

    [Fact]
    public async Task RenewedToken_PushedByTheBrowser_IsUsedByTheLiveCircuit()
    {
        var page = await OpenImportWithAStaleTokenAsync("renewed-circuit");

        await page.EvaluateAsync("token => window.keeptrackSession.push(token)", Fixture.IdToken);
        await page.GetByRole(AriaRole.Link, new PageGetByRoleOptions { Name = "Watch next" }).ClickAsync();

        await new WatchNextPage(page).WaitForReadyAsync();
    }

    private async Task<IPage> OpenImportWithAStaleTokenAsync(string label)
    {
        var cookie = Fixture.ForgeStaleTokenMemberCookie();
        Assert.SkipWhen(cookie is null, "Forging a stale-token cookie needs the in-process Blazor host (self-hosted integration mode only).");

        var page = await NewAnonymousPageAsync(label);
        await page.Context.AddCookiesAsync([cookie!]);

        // a frame received on the socket means the circuit answered, so the next navigation runs inside it
        var circuitReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        page.WebSocket += (_, socket) => socket.FrameReceived += (_, _) => circuitReady.TrySetResult();
        await page.GotoAsync("/import");
        await circuitReady.Task.WaitAsync(TimeSpan.FromSeconds(15), TestContext.Current.CancellationToken);
        await page.WaitForTimeoutAsync(1000);
        return page;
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
