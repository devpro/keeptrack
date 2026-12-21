using System.Threading.Tasks;
using Microsoft.Playwright;

namespace Keeptrack.BlazorApp.PlaywrightTests.Pages;

public class HouseDetailPage(IPage page) : DetailPageBase(page)
{
    public ILocator EntryRow(string text) => Page.Locator("tbody tr", new PageLocatorOptions { HasText = text });

    public ILocator DeleteEntryButtons => Page.GetByRole(AriaRole.Button, new PageGetByRoleOptions { Name = "Delete this entry" });

    public ILocator EntryError => Modal.Locator(".alert-danger");

    private ILocator Modal => Page.Locator(".kt-modal");

    public Task OpenAddEntryAsync()
        => ClickUntilAsync(Page.GetByRole(AriaRole.Button, new PageGetByRoleOptions { Name = "+ Add entry" }), Modal);

    public Task OpenEditEntryAsync(string text)
        => ClickUntilAsync(EntryRow(text).GetByRole(AriaRole.Button, new LocatorGetByRoleOptions { Name = "Edit this entry" }), Modal);

    /// <summary>Types the description and saves, without waiting for the modal to close, since a refused save keeps it open.</summary>
    public async Task SaveEntryAsync(string description)
    {
        await Modal.Locator("textarea").FillAsync(description);
        await Modal.GetByRole(AriaRole.Button, new LocatorGetByRoleOptions { Name = "Save", Exact = true }).ClickAsync();
    }
}
