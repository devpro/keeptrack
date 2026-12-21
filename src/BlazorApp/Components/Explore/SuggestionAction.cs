using Keeptrack.WebApi.Contracts.Dto;

namespace Keeptrack.BlazorApp.Components.Explore;

/// <summary>
/// Runs an add or a dismiss for one suggestion, shared by every page that shows suggestions.
/// </summary>
internal static class SuggestionAction
{
    /// <summary>
    /// Marks the suggestion busy while <paramref name="action"/> runs, and returns the message to show, null on success.
    /// A second click on a busy suggestion does nothing, since a second add would create a second item.
    /// </summary>
    public static async Task<string?> RunAsync(HashSet<string> busy, ExploreSuggestionDto item, Func<Task> action)
    {
        if (!busy.Add(item.ExternalId)) return null;
        try
        {
            await action();
            return null;
        }
        catch (Exception)
        {
            return "Something went wrong - please try again.";
        }
        finally
        {
            busy.Remove(item.ExternalId);
        }
    }
}
