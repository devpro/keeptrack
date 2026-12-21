using Keeptrack.WebApi.Contracts.Dto;

namespace Keeptrack.BlazorApp.Components.Inventory.Clients;

public class VideoGameApiClient(HttpClient http)
    : InventoryApiClientBase<VideoGameDto>(http, hasReference: true)
{
    protected override string ApiResourceName => "/api/video-games";

    public async Task<List<ExploreSuggestionDto>> GetSimilarAsync(string id) =>
        await Http.GetFromJsonAsync<List<ExploreSuggestionDto>>($"{ApiResourceName}/{Uri.EscapeDataString(id)}/similar") ?? [];
}
