using Keeptrack.WebApi.Contracts.Dto;

namespace Keeptrack.BlazorApp.Components.Sharing;

/// <summary>
/// Human-readable labels for the sharing categories, in one place so the owner and recipient pages never drift on how a category is named.
/// </summary>
public static class SharingLabels
{
    public static string Category(ShareCategory category) => category switch
    {
        ShareCategory.TvShows => "TV shows",
        ShareCategory.VideoGames => "Video games",
        ShareCategory.Gears => "Gear",
        _ => category.ToString()
    };

    /// <summary>The category as one line of a grant, naming the write access when it has one.</summary>
    public static string Granted(ShareCategory category, ShareDto share) =>
        share.EditableCategories.Contains(category) ? $"{Category(category)} (can edit)" : Category(category);

    // The categories' display order, matching the nav menu (NavMenu.razor),
    // so tabs and summaries read the same everywhere, whatever order the owner clicked them in when creating the share.
    // Any category missing here sorts last.
    private static readonly ShareCategory[] s_displayOrder =
    [
        ShareCategory.Movies,
        ShareCategory.TvShows,
        ShareCategory.Books,
        ShareCategory.Albums,
        ShareCategory.VideoGames,
        ShareCategory.Cars,
        ShareCategory.Houses,
        ShareCategory.Health,
        ShareCategory.Collectibles,
        ShareCategory.Gears
    ];

    /// <summary>The given categories in the nav menu's display order, not their stored (click) order.</summary>
    public static IEnumerable<ShareCategory> Ordered(IEnumerable<ShareCategory> categories)
    {
        var order = s_displayOrder;
        return categories.OrderBy(c =>
        {
            var index = Array.IndexOf(order, c);
            return index < 0 ? int.MaxValue : index;
        });
    }
}
