using System;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using AwesomeAssertions;
using Keeptrack.Common.System;
using Keeptrack.Testing.Shared.Authentication;
using Keeptrack.WebApi.IntegrationTests.Hosting;
using Xunit;

namespace Keeptrack.WebApi.IntegrationTests.Resources;

public abstract class ResourceTestBase<TFactory>(TFactory factory)
    : DatabaseTestBase<TFactory>(factory)
    where TFactory : KestrelWebAppFactory<Program>
{
    private const string MediaTypeJson = "application/json";

    private HttpClient _httpClient = null!;

    public override ValueTask InitializeAsync()
    {
        _httpClient = new HttpClient { BaseAddress = new Uri(Factory.ServerAddress) };
        return base.InitializeAsync();
    }

    public override async ValueTask DisposeAsync()
    {
        try
        {
            // the registered cleanups are HTTP calls on this very client, so it has to outlive them
            await base.DisposeAsync();
        }
        finally
        {
            _httpClient?.Dispose();
            GC.SuppressFinalize(this);
        }
    }

    /// <summary>
    /// Registers a resource created over the API for deletion when the test ends.
    /// Prefer <see cref="CreateAsync{T}"/>, which does this itself,
    /// and use this directly for the endpoints whose create response isn't the resource itself (an import commit, a share grant read back from a list).
    /// <para>
    /// The delete is status-agnostic on purpose: plenty of tests delete their own subject as part of what they assert (revoking a share, the cascade-delete cases),
    /// and a cleanup that insisted on 204 would turn that correct behavior into a failure.
    /// </para>
    /// </summary>
    protected void TrackResource(string resourceEndpoint, string? id)
    {
        if (string.IsNullOrEmpty(id)) return;

        TrackCleanup(async () =>
        {
            using var response = await _httpClient.DeleteAsync($"{resourceEndpoint.TrimEnd('/')}/{id}");
        });
    }

    /// <summary>
    /// Registers a "delete whatever this endpoint lists for this search term" cleanup.
    /// <para>
    /// This is the import endpoints' shape: a commit creates items the test never learns the ids of, so the only handle on them is the (unique, synthetic) title the fixture used.
    /// Registered before the commit rather than after, so a partially-successful commit is still cleaned up.
    /// Every list endpoint shares the one <c>PagedResult</c> shape, so this single helper serves all of them.
    /// </para>
    /// </summary>
    protected void TrackResourcesMatching<TDto>(string resourceEndpoint, string searchTerm)
        where TDto : IHasId
    {
        TrackCleanup(async () =>
        {
            var page = await GetAsync<PagedResult<TDto>>($"{resourceEndpoint}?search={Uri.EscapeDataString(searchTerm)}");
            foreach (var item in page.Items)
            {
                TrackResource(resourceEndpoint, item.Id);
            }
        });
    }

    /// <summary>
    /// Posts a new resource and registers it for deletion in one step, so there is no window in which a created item isn't yet tracked.
    /// This is the shape almost every test wants.
    /// </summary>
    protected async Task<T> CreateAsync<T>(string resourceEndpoint, T body, HttpStatusCode httpStatusCode = HttpStatusCode.Created)
        where T : IHasId
    {
        var created = await PostAsync(resourceEndpoint, body, httpStatusCode);
        TrackResource(resourceEndpoint, created.Id);
        return created;
    }

    protected async Task GetAsync(string url, HttpStatusCode httpStatusCode = HttpStatusCode.OK)
    {
        var response = await _httpClient.GetAsync(url);
        response.StatusCode.Should().Be(httpStatusCode);
    }

    protected async Task<T> GetAsync<T>(string url, HttpStatusCode httpStatusCode = HttpStatusCode.OK)
    {
        var response = await _httpClient.GetAsync(url);
        response.StatusCode.Should().Be(httpStatusCode);

        return await ReadJsonAsync<T>(response);
    }

    /// <summary>
    /// A GET whose answer comes from a live third-party provider (the reference-data search endpoints), which can be down or degraded while this codebase is perfectly correct.
    /// A 502 says the resilience pipeline gave up on the provider (see <c>ApiExceptionFilterAttribute</c>), so the test skips instead of failing CI over someone else's outage.
    /// <para>
    /// Only 502, since a 500 is this API failing and must still fail the test.
    /// </para>
    /// </summary>
    protected async Task<T> GetThroughLiveProviderAsync<T>(string url, string provider)
    {
        var response = await _httpClient.GetAsync(url);
        SkipWhenProviderUnavailable(response.StatusCode, provider);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        return await ReadJsonAsync<T>(response);
    }

    protected async Task<T> PostAsync<T>(string url, T body, HttpStatusCode httpStatusCode = HttpStatusCode.Created)
    {
        var response = await _httpClient.PostAsync(url, JsonBody(body));
        response.StatusCode.Should().Be(httpStatusCode);

        return await ReadJsonAsync<T>(response);
    }

    /// <summary>
    /// For endpoints whose request and response bodies differ in type (a create request DTO answered with the created resource),
    /// the single-type overload above covering the common CRUD case.
    /// </summary>
    protected async Task<TResult> PostAsync<TBody, TResult>(string url, TBody body, HttpStatusCode httpStatusCode = HttpStatusCode.OK)
    {
        var response = await _httpClient.PostAsync(url, JsonBody(body));
        response.StatusCode.Should().Be(httpStatusCode);

        return await ReadJsonAsync<TResult>(response);
    }

    protected async Task PutAsync<T>(string url, T body, HttpStatusCode httpStatusCode = HttpStatusCode.NoContent)
    {
        var response = await _httpClient.PutAsync(url, JsonBody(body));
        response.StatusCode.Should().Be(httpStatusCode);
    }

    /// <summary>
    /// For POST endpoints returning no body (204 No Content, like <c>POST /api/reference-data/link</c>),
    /// since the other <c>PostAsync</c> overloads assume a JSON body and would throw on an empty one.
    /// The status-check-only shape of <see cref="PutAsync{T}"/>, over POST.
    /// </summary>
    protected async Task PostNoContentAsync<T>(string url, T body, HttpStatusCode httpStatusCode = HttpStatusCode.NoContent)
    {
        var response = await _httpClient.PostAsync(url, JsonBody(body));
        response.StatusCode.Should().Be(httpStatusCode);
    }

    /// <summary>
    /// A no-body POST whose answer comes from a live provider, returning the resource it produced, with the 502-skips contract of <see cref="GetThroughLiveProviderAsync{T}"/>.
    /// It serves actions reaching a provider and answering with the updated item (the detail page's "check for reference match").
    /// </summary>
    protected async Task<T> PostThroughLiveProviderAsync<T>(string url, string provider)
    {
        var response = await _httpClient.PostAsync(url, null);
        SkipWhenProviderUnavailable(response.StatusCode, provider);
        response.StatusCode.Should().Be(HttpStatusCode.OK);

        return await ReadJsonAsync<T>(response);
    }

    /// <summary>
    /// The no-body POST counterpart of <see cref="GetThroughLiveProviderAsync{T}"/>,
    /// for the actions that reach the provider again after a search (linking re-fetches the chosen candidate's details).
    /// </summary>
    protected async Task PostNoContentThroughLiveProviderAsync<T>(string url, T body, string provider)
    {
        var response = await _httpClient.PostAsync(url, JsonBody(body));
        SkipWhenProviderUnavailable(response.StatusCode, provider);
        response.StatusCode.Should().Be(HttpStatusCode.NoContent);
    }

    private static void SkipWhenProviderUnavailable(HttpStatusCode statusCode, string provider) =>
        Assert.SkipWhen(statusCode == HttpStatusCode.BadGateway,
            $"{provider} could not be reached (502 Bad Gateway); skipping rather than failing on a third-party outage.");

    protected async Task<T> PostFileAsync<T>(string url, string fieldName, byte[] fileContent, string fileName, HttpStatusCode httpStatusCode = HttpStatusCode.OK)
    {
        using var content = new MultipartFormDataContent();
        using var byteContent = new ByteArrayContent(fileContent);
        content.Add(byteContent, fieldName, fileName);

        var response = await _httpClient.PostAsync(url, content);
        response.StatusCode.Should().Be(httpStatusCode);

        return await ReadJsonAsync<T>(response);
    }

    private static StringContent JsonBody<T>(T body) =>
        new(JsonSerializer.Serialize(body, JsonSerializerOptions.Web), Encoding.UTF8, MediaTypeJson);

    private static async Task<T> ReadJsonAsync<T>(HttpResponseMessage response)
    {
        var stringResponse = await response.Content.ReadAsStringAsync();
        stringResponse.Should().NotBeNullOrEmpty();
        var output = JsonSerializer.Deserialize<T>(stringResponse, JsonSerializerOptions.Web);
        output.Should().NotBeNull();
        return output;
    }

    protected async Task DeleteAsync(string url, HttpStatusCode httpStatusCode = HttpStatusCode.NoContent)
    {
        var response = await _httpClient.DeleteAsync(url);
        response.StatusCode.Should().Be(httpStatusCode);

        await response.Content.ReadAsStringAsync();
    }

    /// <summary>
    /// The signed-in caller's subject, the value the API stamps as <c>OwnerId</c> on everything this test creates (see <c>ControllerBaseExtensions.GetUserId</c>).
    /// Available after <see cref="Authenticate"/>, for the few cleanups that can only identify a document by its owner.
    /// </summary>
    protected string AuthenticatedUserId { get; private set; } = "";

    /// <summary>Signs in as the run's own identity, in the run's mode (see <see cref="TestAuthentication"/>).</summary>
    protected async Task Authenticate() => AuthenticateWith(await TestAuthentication.GetPrimaryTokenAsync());

    protected void AuthenticateWith(string token)
    {
        _httpClient.DefaultRequestHeaders.Clear();
        _httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        _httpClient.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        AuthenticatedUserId = ReadSubjectClaim(token);
    }

    /// <summary>
    /// Reads the <c>sub</c> claim straight out of the token's payload segment.
    /// No signature check: the API already validates the token on every call, and this only needs the same identity the server will derive, to scope a cleanup by owner.
    /// </summary>
    private static string ReadSubjectClaim(string token)
    {
        var payload = token.Split('.')[1];
        var padded = payload.Replace('-', '+').Replace('_', '/').PadRight((payload.Length + 3) / 4 * 4, '=');
        using var document = JsonDocument.Parse(Convert.FromBase64String(padded));
        return document.RootElement.GetProperty("sub").GetString()!;
    }
}

/// <summary>
/// The base for a resource test hosted by the standard factory, see <see cref="DatabaseTestBase"/>.
/// </summary>
public abstract class ResourceTestBase(KestrelWebAppFactory<Program> factory)
    : ResourceTestBase<KestrelWebAppFactory<Program>>(factory);
