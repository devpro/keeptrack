using System.Text;
using Keeptrack.BlazorApp.Components.Shared;
using Keeptrack.Common.System;
using Keeptrack.WebApi.Contracts.Dto;

namespace Keeptrack.BlazorApp.Components.Sharing;

/// <summary>A search, sort and filter query for one page of a shared category.</summary>
public sealed record SharedListQuery(string Search, int Page, int PageSize, string Sort, IReadOnlyDictionary<string, string> Filters);

/// <summary>
/// The recipient side of sharing (<c>/api/shared-with-me</c>): browses the collections others shared with the caller,
/// with the search, filter and sort of the caller's own lists, and copies media items into the caller's collection.
/// Authenticated like every other client, since the server matches the caller's email against each grant.
/// </summary>
public sealed class SharedWithMeApiClient(HttpClient http)
{
    public async Task<List<SharedCollectionSummaryDto>> GetSharedWithMeAsync()
    {
        var result = await http.GetFromJsonAsync<List<SharedCollectionSummaryDto>>("/api/shared-with-me");
        return result ?? [];
    }

    public Task<SharedCategoryPageDto<MovieDto>?> GetMoviesAsync(string shareId, SharedListQuery query) => GetPageAsync<MovieDto>(shareId, "movies", query);
    public Task<SharedCategoryPageDto<TvShowDto>?> GetTvShowsAsync(string shareId, SharedListQuery query) => GetPageAsync<TvShowDto>(shareId, "tv-shows", query);
    public Task<SharedCategoryPageDto<BookDto>?> GetBooksAsync(string shareId, SharedListQuery query) => GetPageAsync<BookDto>(shareId, "books", query);
    public Task<SharedCategoryPageDto<AlbumDto>?> GetAlbumsAsync(string shareId, SharedListQuery query) => GetPageAsync<AlbumDto>(shareId, "albums", query);
    public Task<SharedCategoryPageDto<VideoGameDto>?> GetVideoGamesAsync(string shareId, SharedListQuery query) => GetPageAsync<VideoGameDto>(shareId, "video-games", query);

    // Collection categories (collectibles, gear): the same read-only list as media, but never copyable.
    public Task<SharedCategoryPageDto<CollectibleDto>?> GetCollectiblesAsync(string shareId, SharedListQuery query) => GetPageAsync<CollectibleDto>(shareId, "collectibles", query);
    public Task<SharedCategoryPageDto<GearDto>?> GetGearAsync(string shareId, SharedListQuery query) => GetPageAsync<GearDto>(shareId, "gear", query);

    // Personal categories (cars, houses, health): a list plus a detail, never copyable.
    public async Task<List<CarDto>> GetCarsAsync(string shareId) => await GetListAsync<CarDto>(shareId, "cars");
    public async Task<List<HouseDto>> GetHousesAsync(string shareId) => await GetListAsync<HouseDto>(shareId, "houses");
    public async Task<List<HealthProfileDto>> GetHealthProfilesAsync(string shareId) => await GetListAsync<HealthProfileDto>(shareId, "health-profiles");

    public Task<SharedDetailDto<CarDto, CarHistoryDto, CarMetricsDto>?> GetCarAsync(string shareId, string carId) =>
        http.GetFromJsonAsync<SharedDetailDto<CarDto, CarHistoryDto, CarMetricsDto>>($"/api/shared-with-me/{shareId}/cars/{carId}");
    public Task<SharedDetailDto<HouseDto, HouseHistoryDto, HouseMetricsDto>?> GetHouseAsync(string shareId, string houseId) =>
        http.GetFromJsonAsync<SharedDetailDto<HouseDto, HouseHistoryDto, HouseMetricsDto>>($"/api/shared-with-me/{shareId}/houses/{houseId}");
    public Task<SharedDetailDto<HealthProfileDto, HealthRecordDto, HealthMetricsDto>?> GetHealthProfileAsync(string shareId, string profileId) =>
        http.GetFromJsonAsync<SharedDetailDto<HealthProfileDto, HealthRecordDto, HealthMetricsDto>>($"/api/shared-with-me/{shareId}/health-profiles/{profileId}");

    /// <summary>
    /// Adds a journal entry, or updates it when it has an id.
    /// It throws <see cref="ApiRequestException"/> with the API's own message, since the owner can revoke the grant while the page is open.
    /// </summary>
    /// <param name="segment">The journal's route segment, for example <c>cars</c>.</param>
    public async Task SaveEntryAsync<TEntry>(string shareId, string segment, string parentId, TEntry entry)
        where TEntry : IHasId
    {
        var url = $"/api/shared-with-me/{shareId}/{segment}/{Uri.EscapeDataString(parentId)}/history";
        var response = string.IsNullOrEmpty(entry.Id)
            ? await http.PostAsJsonAsync(url, entry)
            : await http.PutAsJsonAsync($"{url}/{entry.Id}", entry);
        await response.EnsureSuccessOrThrowAsync();
    }

    public Task<CopyResultDto<MovieDto>?> CopyMovieAsync(string shareId, string itemId) => CopyAsync<MovieDto>(shareId, "movies", itemId);
    public Task<CopyResultDto<TvShowDto>?> CopyTvShowAsync(string shareId, string itemId) => CopyAsync<TvShowDto>(shareId, "tv-shows", itemId);
    public Task<CopyResultDto<BookDto>?> CopyBookAsync(string shareId, string itemId) => CopyAsync<BookDto>(shareId, "books", itemId);
    public Task<CopyResultDto<AlbumDto>?> CopyAlbumAsync(string shareId, string itemId) => CopyAsync<AlbumDto>(shareId, "albums", itemId);
    public Task<CopyResultDto<VideoGameDto>?> CopyVideoGameAsync(string shareId, string itemId) => CopyAsync<VideoGameDto>(shareId, "video-games", itemId);

    private async Task<List<TDto>> GetListAsync<TDto>(string shareId, string segment)
    {
        var result = await http.GetFromJsonAsync<List<TDto>>($"/api/shared-with-me/{shareId}/{segment}");
        return result ?? [];
    }

    private Task<SharedCategoryPageDto<TDto>?> GetPageAsync<TDto>(string shareId, string segment, SharedListQuery query)
    {
        var url = new StringBuilder($"/api/shared-with-me/{shareId}/{segment}?page={query.Page}&pageSize={query.PageSize}");
        if (!string.IsNullOrEmpty(query.Search))
        {
            url.Append("&search=").Append(Uri.EscapeDataString(query.Search));
        }
        if (!string.IsNullOrEmpty(query.Sort))
        {
            url.Append("&sort=").Append(Uri.EscapeDataString(query.Sort));
        }
        foreach (var (key, value) in query.Filters)
        {
            url.Append('&').Append(Uri.EscapeDataString(key)).Append('=').Append(Uri.EscapeDataString(value));
        }

        return http.GetFromJsonAsync<SharedCategoryPageDto<TDto>>(url.ToString());
    }

    private async Task<CopyResultDto<TDto>?> CopyAsync<TDto>(string shareId, string segment, string itemId)
    {
        var response = await http.PostAsync($"/api/shared-with-me/{shareId}/{segment}/{itemId}/copy", null);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<CopyResultDto<TDto>>();
    }
}
