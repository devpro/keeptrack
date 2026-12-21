using System;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Keeptrack.WebApi.ReferenceData;
using Xunit;

namespace Keeptrack.WebApi.UnitTests.ReferenceData;

/// <summary>
/// The details query and the similar games it carries, over a stubbed transport, since no live provider is called by a local run.
/// </summary>
[Trait("Category", "UnitTests")]
public class IgdbClientTest
{
    private sealed class StubHttpMessageHandler(string answer) : HttpMessageHandler
    {
        public string? LastQuery { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            LastQuery = await request.Content!.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(answer, Encoding.UTF8, "application/json") };
        }
    }

    private static (IgdbClient Client, StubHttpMessageHandler Handler) BuildClient(string answer)
    {
        var handler = new StubHttpMessageHandler(answer);
        var http = new HttpClient(handler) { BaseAddress = new Uri("https://api.igdb.com/v4/") };
        return (new IgdbClient(http, new IgdbSettings { ClientId = "id", ClientSecret = "secret" }), handler);
    }

    [Fact]
    public async Task GetGameDetailsAsync_MapsTheSimilarGames_FromTheSameQuery()
    {
        var (client, handler) = BuildClient("""
            [{"id":71,"name":"Portal","similar_games":[
              {"id":72,"name":"Portal 2","first_release_date":1303171200,"cover":{"id":1,"image_id":"co1rs4"},
               "rating":91.5,"rating_count":10,"aggregated_rating":95.0,"url":"https://www.igdb.com/games/portal-2"},
              {"id":73,"name":"Unrated"}]}]
            """);

        var details = await client.GetGameDetailsAsync("71", TestContext.Current.CancellationToken);

        handler.LastQuery.Should().Contain("similar_games.name").And.Contain("similar_games.url");
        details!.SimilarGames.Should().HaveCount(2);
        var game = details.SimilarGames![0];
        game.ExternalId.Should().Be("72");
        game.Title.Should().Be("Portal 2");
        game.Year.Should().Be(2011);
        game.ImageUrl.Should().EndWith("/co1rs4.jpg");
        game.Ratings.Should().Contain("igdb", 91.5).And.Contain("igdbcritic", 95.0);
        game.WebUrls.Should().Contain("igdb", "https://www.igdb.com/games/portal-2");
        details.SimilarGames[1].Ratings.Should().BeEmpty();
        details.SimilarGames[1].WebUrls.Should().BeEmpty();
    }

    /// <summary>One entry the provider did not expand must cost that entry, never the details of the game that lists it.</summary>
    [Fact]
    public async Task GetGameDetailsAsync_SkipsASimilarGame_ThatIsABareIdOrHasNoName()
    {
        var (client, _) = BuildClient("""[{"id":71,"name":"Portal","similar_games":[999,{"id":74},{"id":72,"name":"Portal 2"}]}]""");

        var details = await client.GetGameDetailsAsync("71", TestContext.Current.CancellationToken);

        details!.Title.Should().Be("Portal");
        details.SimilarGames.Should().ContainSingle().Which.ExternalId.Should().Be("72");
    }

    /// <summary>Empty rather than null, since IGDB does report similar games and this answer replaces a stored list.</summary>
    [Fact]
    public async Task GetGameDetailsAsync_ReportsAnEmptyList_WhenTheGameHasNoSimilarGames()
    {
        var (client, _) = BuildClient("""[{"id":71,"name":"Portal"}]""");

        var details = await client.GetGameDetailsAsync("71", TestContext.Current.CancellationToken);

        details!.SimilarGames.Should().NotBeNull().And.BeEmpty();
    }
}
