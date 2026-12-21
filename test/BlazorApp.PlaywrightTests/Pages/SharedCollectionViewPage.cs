using System.Threading.Tasks;
using Microsoft.Playwright;

namespace Keeptrack.BlazorApp.PlaywrightTests.Pages;

/// <summary>
/// One owner's shared collection, read-only (<c>/account/manage/shared/{shareId}</c>): a tab per shared category.
/// Media tabs list items (with an "In collection" badge for what the caller already owns); personal tabs list items that each open a read-only detail page.
/// </summary>
public class SharedCollectionViewPage(IPage page) : PageBase(page)
{
    protected override async Task AssertReadyAsync()
    {
        await base.AssertReadyAsync();
        await Assertions.Expect(Page.Locator(".kt-spinner")).ToBeHiddenAsync();
        await Assertions.Expect(Page.Locator(".kt-tabs")).ToBeVisibleAsync();
    }

    public async Task SelectTabAsync(string label)
        => await Page.Locator(".kt-tab", new PageLocatorOptions { HasText = label }).ClickAsync();

    /// <summary>A list row (media or personal) containing the given item title.</summary>
    public ILocator Row(string itemTitle) => Page.Locator(".kt-item-row", new PageLocatorOptions { HasText = itemTitle });

    /// <summary>The "In collection" badge shown for a shared media item the caller already owns.</summary>
    public ILocator InCollectionBadge(string itemTitle) => Row(itemTitle).GetByText("In collection");

    /// <summary>
    /// The per-row "add to my collection" action.
    /// Present on media rows (copyable), absent on view-only collection rows (collectibles, gear), which a test pins with <c>ToHaveCountAsync(0)</c>.
    /// </summary>
    public ILocator AddButton(string itemTitle) => Row(itemTitle).GetByTestId("share-add");

    /// <summary>Opens a personal item's detail page (the personal rows are links).</summary>
    public Task<CarDetailPage> OpenCarAsync(string name) => OpenPersonalAsync(name, new CarDetailPage(Page));

    public Task<HouseDetailPage> OpenHouseAsync(string name) => OpenPersonalAsync(name, new HouseDetailPage(Page));

    private async Task<TPage> OpenPersonalAsync<TPage>(string name, TPage detail) where TPage : PageBase
    {
        await Row(name).ClickAsync();
        await detail.WaitForReadyAsync();
        return detail;
    }
}
