using System.Threading.Tasks;
using Microsoft.Playwright;

namespace Keeptrack.BlazorApp.PlaywrightTests.Pages;

public class VideoGameDetailPage(IPage page) : ReferenceableDetailPageBase(page)
{
    /// <summary>
    /// The year field, which decides whether this game can be matched at all.
    /// It carries a <c>data-testid</c>, since its label is a bare <c>&lt;label&gt;</c> with no <c>for</c>/<c>id</c> pairing, the minimal test-id exception of the Add-form fields.
    /// </summary>
    public ILocator YearInput => Page.GetByTestId("year-input");

    /// <summary>The "More like this" section, absent when there is nothing to suggest.</summary>
    public ILocator SimilarGames => Page.GetByRole(AriaRole.Region, new PageGetByRoleOptions { Name = "More like this" });

    public ILocator SimilarGame(string title) => SimilarGames.Locator(".kt-grid-card").Filter(new LocatorFilterOptions { HasText = title });

    public Task DismissSimilarGameAsync(string title)
        => ClickUntilAsync(
            SimilarGame(title).GetByRole(AriaRole.Button, new LocatorGetByRoleOptions { Name = "Dismiss" }),
            () => Assertions.Expect(SimilarGame(title)).ToBeHiddenAsync(new LocatorAssertionsToBeHiddenOptions { Timeout = 10_000 }),
            maxAttempts: 2);
}
