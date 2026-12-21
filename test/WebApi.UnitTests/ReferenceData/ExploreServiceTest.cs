using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Keeptrack.Domain.Models;
using Keeptrack.Domain.Repositories;
using Keeptrack.WebApi.ReferenceData;
using Moq;
using Xunit;

namespace Keeptrack.WebApi.UnitTests.ReferenceData;

/// <summary>
/// The Explore read path, which pages a stored provider ranking rather than calling a provider:
/// exclusions, the rank cursor, and which stored ordering/rating a domain's admin setting selects.
/// The catalogue mock honours the cursor exactly as the repository does, so the paging assertions here are about real behaviour and not about a stub returning a fixed list.
/// </summary>
[Trait("Category", "UnitTests")]
public class ExploreServiceTest
{
    private readonly Mock<IAppSettingRepository> _appSettingRepository = new();
    private readonly Mock<IExploreCatalogueRepository> _catalogueRepository = new();
    private readonly Mock<IMovieRepository> _movieRepository = new();
    private readonly Mock<ITvShowRepository> _tvShowRepository = new();
    private readonly Mock<IVideoGameRepository> _videoGameRepository = new();
    private readonly Mock<IMovieReferenceRepository> _movieReferenceRepository = new();
    private readonly Mock<ITvShowReferenceRepository> _tvShowReferenceRepository = new();
    private readonly Mock<IVideoGameReferenceRepository> _videoGameReferenceRepository = new();
    private readonly Mock<IExploreDismissalRepository> _dismissalRepository = new();

    private ExploreService CreateService()
    {
        // no admin override by default => the code default source per domain (tmdb / igdb) is used
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string>());
        var videoGameClient = FakeVideoGameReferenceClient.Empty();
        var videoGameClients = new ReferenceClientRegistry<IVideoGameReferenceClient>([videoGameClient], videoGameClient.ProviderKey);
        return new(
            _appSettingRepository.Object, _catalogueRepository.Object,
            _movieRepository.Object, _tvShowRepository.Object, _videoGameRepository.Object,
            _movieReferenceRepository.Object, _tvShowReferenceRepository.Object, _videoGameReferenceRepository.Object,
            _dismissalRepository.Object, new ExploreRankings(videoGameClients), new RatingSourceOptions(videoGameClients));
    }

    private static ExploreCatalogueEntryModel Entry(ExploreItemType type, string ranking, string externalId, int rank, params (string Source, double Value)[] ratings) =>
        new()
        {
            ItemType = type,
            Ranking = ranking,
            ExternalId = externalId,
            Rank = rank,
            Title = $"Title {externalId}",
            Year = 2000,
            Ratings = ratings.ToDictionary(r => r.Source, r => r.Value)
        };

    /// <summary>
    /// Stands the stored ranking up behind the repository mock, honouring the service's rank cursor and page size,
    /// so a test asserts paging continues from the right place rather than only that a call was made.
    /// </summary>
    private void Catalogue(ExploreItemType type, string ranking, params ExploreCatalogueEntryModel[] entries)
    {
        _catalogueRepository
            .Setup(r => r.FindRankedAsync(type, ranking, It.IsAny<int>(), It.IsAny<int>()))
            .ReturnsAsync((ExploreItemType _, string _, int afterRank, int take) =>
                entries.Where(e => e.Rank > afterRank).OrderBy(e => e.Rank).Take(take).ToList());
        _catalogueRepository.Setup(r => r.CountAsync(type, ranking)).ReturnsAsync(entries.Length);
    }

    // "this owner tracks nothing and has dismissed nothing", the starting point of every test not about the exclusion set
    private void NoExclusions(ExploreItemType type)
    {
        _dismissalRepository.Setup(r => r.FindDismissedExternalIdsAsync("owner", type, It.IsAny<string>())).ReturnsAsync([]);
        _movieRepository.Setup(r => r.FindLinkedReferenceIdsAsync("owner")).ReturnsAsync([]);
        _tvShowRepository.Setup(r => r.FindLinkedReferenceIdsAsync("owner")).ReturnsAsync([]);
        _videoGameRepository.Setup(r => r.FindLinkedReferenceIdsAsync("owner")).ReturnsAsync([]);
        _movieRepository.Setup(r => r.FindDistinctTitlesAsync("owner")).ReturnsAsync([]);
        _tvShowRepository.Setup(r => r.FindDistinctTitlesAsync("owner")).ReturnsAsync([]);
        _videoGameRepository.Setup(r => r.FindDistinctTitlesAsync("owner")).ReturnsAsync([]);
        _movieReferenceRepository.Setup(r => r.FindExternalIdsAsync(It.IsAny<IReadOnlyCollection<string>>(), It.IsAny<string>())).ReturnsAsync([]);
        _tvShowReferenceRepository.Setup(r => r.FindExternalIdsAsync(It.IsAny<IReadOnlyCollection<string>>(), It.IsAny<string>())).ReturnsAsync([]);
        _videoGameReferenceRepository.Setup(r => r.FindExternalIdsAsync(It.IsAny<IReadOnlyCollection<string>>(), It.IsAny<string>())).ReturnsAsync([]);
    }

    [Fact]
    public async Task GetSuggestionsAsync_ExcludesTitlesTheOwnerTracksOrHasDismissed_AndMapsTheRating()
    {
        NoExclusions(ExploreItemType.Movie);
        // owner tracks reference "ref-a", whose TMDB id is "100"
        _movieRepository.Setup(r => r.FindLinkedReferenceIdsAsync("owner")).ReturnsAsync(["ref-a"]);
        _movieReferenceRepository.Setup(r => r.FindExternalIdsAsync(It.Is<IReadOnlyCollection<string>>(c => c.Contains("ref-a")), "tmdb"))
            .ReturnsAsync(["100"]);
        _dismissalRepository.Setup(r => r.FindDismissedExternalIdsAsync("owner", ExploreItemType.Movie, "tmdb")).ReturnsAsync(["200"]);
        Catalogue(ExploreItemType.Movie, "tmdb",
            Entry(ExploreItemType.Movie, "tmdb", "100", 1, ("tmdb", 9.0)),
            Entry(ExploreItemType.Movie, "tmdb", "200", 2, ("tmdb", 8.8)),
            Entry(ExploreItemType.Movie, "tmdb", "300", 3, ("tmdb", 8.6)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        // 100 is tracked and 200 dismissed, so only 300 survives
        page.Items.Should().ContainSingle();
        page.Items[0].ExternalId.Should().Be("300");
        page.Items[0].Rating.Should().Be(8.6);
        page.Items[0].RatingScale.Should().Be(10);
    }

    [Fact]
    public async Task GetSuggestionsAsync_ExcludesATitleTheOwnerTracks_EvenWhenItHasNoReferenceLink()
    {
        NoExclusions(ExploreItemType.Movie);
        // An item the owner typed in or imported that never got linked has no provider id to exclude by, only its title.
        // Matching goes through TitleNormalizer, as forgiving as every other title match (case and surrounding whitespace), no more.
        _movieRepository.Setup(r => r.FindDistinctTitlesAsync("owner")).ReturnsAsync([" tITLE 1 "]);
        Catalogue(ExploreItemType.Movie, "tmdb",
            Entry(ExploreItemType.Movie, "tmdb", "1", 1, ("tmdb", 8.7)),
            Entry(ExploreItemType.Movie, "tmdb", "2", 2, ("tmdb", 8.6)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.ExternalId.Should().Be("2");
    }

    private static SimilarGameModel Similar(string externalId, string title) => new()
    {
        ExternalId = externalId,
        Title = title,
        Year = 2011,
        ImageUrl = "https://example.com/cover.jpg",
        Ratings = new Dictionary<string, double> { ["igdb"] = 91.5, ["igdbcritic"] = 80 },
        WebUrls = new Dictionary<string, string> { ["igdb"] = "https://www.igdb.com/games/similar" }
    };

    private void ReferenceWithSimilarGames(string provider, params SimilarGameModel[] games) =>
        _videoGameReferenceRepository.Setup(r => r.FindByIdAsync("ref-a")).ReturnsAsync(new VideoGameReferenceModel
        {
            Id = "ref-a",
            Title = "Portal",
            TitleNormalized = "portal",
            ExternalIds = new Dictionary<string, string> { [provider] = "71" },
            SimilarGames = new Dictionary<string, List<SimilarGameModel>> { [provider] = [.. games] }
        });

    [Fact]
    public async Task GetSimilarGamesAsync_KeepsTheProvidersOrder_AndMapsTheCard()
    {
        NoExclusions(ExploreItemType.VideoGame);
        ReferenceWithSimilarGames("igdb", Similar("9", "Nine"), Similar("2", "Two"));

        var games = await CreateService().GetSimilarGamesAsync("owner", "ref-a");

        games.Select(g => g.ExternalId).Should().Equal("9", "2");
        games[0].Title.Should().Be("Nine");
        games[0].Year.Should().Be(2011);
        games[0].ImageUrl.Should().Be("https://example.com/cover.jpg");
        games[0].Rating.Should().Be(91.5);
        games[0].RatingScale.Should().Be(100);
        games[0].ProviderUrl.Should().Be("https://www.igdb.com/games/similar");
        games[0].ProviderName.Should().Be("igdb", "the fake client is named after its key");
    }

    [Fact]
    public async Task GetSimilarGamesAsync_LeavesOutWhatTheOwnerTracksOrDismissed()
    {
        NoExclusions(ExploreItemType.VideoGame);
        ReferenceWithSimilarGames("igdb", Similar("1", "Tracked by id"), Similar("2", "Dismissed"), Similar("3", "Tracked: By Title"), Similar("4", "New"));
        _videoGameRepository.Setup(r => r.FindLinkedReferenceIdsAsync("owner")).ReturnsAsync(["ref-b"]);
        _videoGameReferenceRepository.Setup(r => r.FindExternalIdsAsync(It.Is<IReadOnlyCollection<string>>(c => c.Contains("ref-b")), "igdb")).ReturnsAsync(["1"]);
        _dismissalRepository.Setup(r => r.FindDismissedExternalIdsAsync("owner", ExploreItemType.VideoGame, "igdb")).ReturnsAsync(["2"]);
        _videoGameRepository.Setup(r => r.FindDistinctTitlesAsync("owner")).ReturnsAsync(["tracked by title"]);

        var games = await CreateService().GetSimilarGamesAsync("owner", "ref-a");

        games.Should().ContainSingle().Which.ExternalId.Should().Be("4");
    }

    /// <summary>Adding reads the id in the default provider's space, so a list of another provider's ids would add unrelated games.</summary>
    [Fact]
    public async Task GetSimilarGamesAsync_IgnoresTheListOfAProviderThatIsNotTheDefault()
    {
        NoExclusions(ExploreItemType.VideoGame);
        ReferenceWithSimilarGames("rawg", Similar("9", "Nine"));

        (await CreateService().GetSimilarGamesAsync("owner", "ref-a")).Should().BeEmpty();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("deleted")]
    public async Task GetSimilarGamesAsync_IsEmpty_WhenTheGameHasNoReference(string? referenceId)
    {
        NoExclusions(ExploreItemType.VideoGame);

        (await CreateService().GetSimilarGamesAsync("owner", referenceId)).Should().BeEmpty();
    }

    [Fact]
    public async Task GetSuggestionsAsync_StopsAtTheRequestedCount_AndReportsACursorToContinueFrom()
    {
        NoExclusions(ExploreItemType.Movie);
        Catalogue(ExploreItemType.Movie, "tmdb",
            [.. Enumerable.Range(1, 10).Select(i => Entry(ExploreItemType.Movie, "tmdb", $"m{i}", i, ("tmdb", 9.0)))]);

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 3, null, TestContext.Current.CancellationToken);

        page.Items.Select(s => s.ExternalId).Should().Equal(["m1", "m2", "m3"]);
        page.NextCursor.Should().Be(3, "the cursor is the rank of the last entry examined");
    }

    [Fact]
    public async Task GetSuggestionsAsync_ContinuesFromTheCursor_WithoutRepeatingOrSkipping()
    {
        NoExclusions(ExploreItemType.Movie);
        Catalogue(ExploreItemType.Movie, "tmdb",
            [.. Enumerable.Range(1, 10).Select(i => Entry(ExploreItemType.Movie, "tmdb", $"m{i}", i, ("tmdb", 9.0)))]);
        var service = CreateService();

        var first = await service.GetSuggestionsAsync(ExploreItemType.Movie, "owner", 4, null, TestContext.Current.CancellationToken);
        var second = await service.GetSuggestionsAsync(ExploreItemType.Movie, "owner", 4, first.NextCursor, TestContext.Current.CancellationToken);

        first.Items.Select(s => s.ExternalId).Should().Equal(["m1", "m2", "m3", "m4"]);
        second.Items.Select(s => s.ExternalId).Should().Equal(["m5", "m6", "m7", "m8"]);
    }

    [Fact]
    public async Task GetSuggestionsAsync_AdvancesTheCursorPastExcludedEntries_SoTheyAreNeverReExamined()
    {
        NoExclusions(ExploreItemType.Movie);
        // the whole tail after the single survivor is dismissed: the cursor must still reach the end of it,
        // or the next page would re-read and re-filter the same run of titles forever.
        _dismissalRepository.Setup(r => r.FindDismissedExternalIdsAsync("owner", ExploreItemType.Movie, "tmdb"))
            .ReturnsAsync(["m2", "m3", "m4"]);
        Catalogue(ExploreItemType.Movie, "tmdb",
            [.. Enumerable.Range(1, 4).Select(i => Entry(ExploreItemType.Movie, "tmdb", $"m{i}", i, ("tmdb", 9.0)))]);

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.ExternalId.Should().Be("m1");
        page.NextCursor.Should().BeNull("the ranking ran out, so there is nothing to continue from");
    }

    [Fact]
    public async Task GetSuggestionsAsync_BoundsTheScan_AndReportsWhereItStopped()
    {
        NoExclusions(ExploreItemType.Movie);
        var entries = Enumerable.Range(1, 2500).Select(i => Entry(ExploreItemType.Movie, "tmdb", $"m{i}", i)).ToArray();
        _dismissalRepository.Setup(r => r.FindDismissedExternalIdsAsync("owner", ExploreItemType.Movie, "tmdb"))
            .ReturnsAsync([.. entries.Select(e => e.ExternalId)]);
        Catalogue(ExploreItemType.Movie, "tmdb", entries);

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().BeEmpty();
        page.NextCursor.Should().Be(2000, "twenty round trips of a hundred entries");
        page.CataloguePending.Should().BeFalse();
    }

    [Fact]
    public async Task GetSuggestionsAsync_SuggestsATitleOnce_WhenTheRankingHoldsItTwice()
    {
        NoExclusions(ExploreItemType.Movie);
        Catalogue(ExploreItemType.Movie, "tmdb", Entry(ExploreItemType.Movie, "tmdb", "m1", 1), Entry(ExploreItemType.Movie, "tmdb", "m1", 2));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle();
    }

    [Fact]
    public async Task GetSuggestionsAsync_WhenTheRankingIsExhausted_ReportsNoCursor()
    {
        NoExclusions(ExploreItemType.Movie);
        Catalogue(ExploreItemType.Movie, "tmdb", Entry(ExploreItemType.Movie, "tmdb", "m1", 1, ("tmdb", 9.0)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle();
        page.NextCursor.Should().BeNull();
        page.CataloguePending.Should().BeFalse();
    }

    [Fact]
    public async Task GetSuggestionsAsync_WhenTheRankingHasNotBeenBuiltYet_SaysSo()
    {
        NoExclusions(ExploreItemType.Movie);
        Catalogue(ExploreItemType.Movie, "tmdb");

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        // "not built yet" (a fresh deployment before the first refresh pass) is an empty list too, but it means the opposite of "everything seen" to a user.
        page.Items.Should().BeEmpty();
        page.CataloguePending.Should().BeTrue();
    }

    [Fact]
    public async Task GetSuggestionsAsync_WhenTheOwnerTracksEverythingInTheRanking_IsNotReportedAsPending()
    {
        NoExclusions(ExploreItemType.Movie);
        _dismissalRepository.Setup(r => r.FindDismissedExternalIdsAsync("owner", ExploreItemType.Movie, "tmdb")).ReturnsAsync(["m1"]);
        Catalogue(ExploreItemType.Movie, "tmdb", Entry(ExploreItemType.Movie, "tmdb", "m1", 1, ("tmdb", 9.0)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().BeEmpty();
        page.CataloguePending.Should().BeFalse("the catalogue is built - this owner has simply run out of new titles");
    }

    [Fact]
    public async Task GetSuggestionsAsync_UsesTheTvShowRankingAndRepositories_ForTheTvShowDomain()
    {
        NoExclusions(ExploreItemType.TvShow);
        Catalogue(ExploreItemType.TvShow, "tmdb", Entry(ExploreItemType.TvShow, "tmdb", "tv1", 1, ("tmdb", 9.4)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.TvShow, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.ExternalId.Should().Be("tv1");
        _catalogueRepository.Verify(
            r => r.FindRankedAsync(ExploreItemType.Movie, It.IsAny<string>(), It.IsAny<int>(), It.IsAny<int>()), Times.Never);
    }

    [Fact]
    public async Task GetSuggestionsAsync_WhenImdbIsThePrimarySource_ShowsTheStoredImdbRating_KeepingTheTmdbOrdering()
    {
        var service = CreateService();
        // admin picked IMDb as the movie primary source
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string> { ["Movie"] = "imdb" });
        NoExclusions(ExploreItemType.Movie);
        // IMDb has no catalogue API, so there is no "imdb" ordering, and the entries are ranked by TMDB and carry both numbers.
        Catalogue(ExploreItemType.Movie, "tmdb",
            Entry(ExploreItemType.Movie, "tmdb", "20", 1, ("tmdb", 9.0), ("imdb", 7.0)),
            Entry(ExploreItemType.Movie, "tmdb", "10", 2, ("tmdb", 5.0), ("imdb", 8.5)));

        var page = await service.GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        // the shown value is IMDb's, but the ORDER stays TMDB's (no re-rank from partial IMDb coverage)
        page.Items.Select(s => s.ExternalId).Should().Equal(["20", "10"]);
        page.Items[0].Rating.Should().Be(7.0);
        page.Items[1].Rating.Should().Be(8.5);
    }

    [Fact]
    public async Task GetSuggestionsAsync_WhenImdbIsSelectedButAnEntryHasNoImdbRatingYet_ShowsNoRating()
    {
        var service = CreateService();
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string> { ["Movie"] = "imdb" });
        NoExclusions(ExploreItemType.Movie);
        // the IMDb backfill is bounded per pass, so an entry deep in the ranking can legitimately not have one yet.
        // Its TMDB number under an IMDb selection would be quietly wrong, so it shows none.
        Catalogue(ExploreItemType.Movie, "tmdb", Entry(ExploreItemType.Movie, "tmdb", "20", 1, ("tmdb", 9.0)));

        var page = await service.GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle();
        page.Items[0].Rating.Should().BeNull();
        page.Items[0].RatingScale.Should().BeNull();
    }

    [Fact]
    public async Task GetSuggestionsAsync_WhenExploreIsForcedToTmdb_ShowsTheTmdbRatingDespiteTheImdbPrimarySource()
    {
        var service = CreateService();
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string> { ["Movie"] = "imdb" });
        _appSettingRepository.Setup(r => r.GetExploreUseTmdbAsync()).ReturnsAsync(true);
        NoExclusions(ExploreItemType.Movie);
        Catalogue(ExploreItemType.Movie, "tmdb",
            Entry(ExploreItemType.Movie, "tmdb", "20", 1, ("tmdb", 9.0), ("imdb", 7.0)));

        var page = await service.GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.Rating.Should().Be(9.0);
    }

    [Fact]
    public async Task GetSuggestionsAsync_ForVideoGames_ReadsTheProvidersUserScoreRanking_ByDefault()
    {
        NoExclusions(ExploreItemType.VideoGame);
        Catalogue(ExploreItemType.VideoGame, "igdb",
            Entry(ExploreItemType.VideoGame, "igdb", "g1", 1, ("igdb", 92), ("igdbcritic", 96)),
            Entry(ExploreItemType.VideoGame, "igdb", "g2", 2, ("igdb", 88), ("igdbcritic", 92)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.VideoGame, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Select(s => s.ExternalId).Should().Equal(["g1", "g2"]);
        page.Items[0].Rating.Should().Be(92);
        page.Items[0].RatingScale.Should().Be(100);
    }

    [Fact]
    public async Task GetSuggestionsAsync_ForVideoGames_WhenTheCriticScoreIsThePrimarySource_ReadsTheCriticOrderedRanking()
    {
        var service = CreateService();
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string> { ["VideoGame"] = "igdbcritic" });
        NoExclusions(ExploreItemType.VideoGame);
        // Unlike TMDB, a game provider sorts differently per source, so each source is a separately stored ordering,
        // and reading the wrong one would show the right numbers in the wrong order.
        Catalogue(ExploreItemType.VideoGame, "igdbcritic",
            Entry(ExploreItemType.VideoGame, "igdbcritic", "g9", 1, ("igdb", 84), ("igdbcritic", 98)));

        var page = await service.GetSuggestionsAsync(ExploreItemType.VideoGame, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.ExternalId.Should().Be("g9");
        page.Items[0].Rating.Should().Be(98);
        page.Items[0].RatingScale.Should().Be(100);
        _catalogueRepository.Verify(
            r => r.FindRankedAsync(ExploreItemType.VideoGame, "igdb", It.IsAny<int>(), It.IsAny<int>()), Times.Never);
    }

    [Fact]
    public async Task GetSuggestionsAsync_ForVideoGames_FallsBackToTheRankingsOwnScore_WhenTheSelectedSourceIsOneTheProviderCannotReport()
    {
        var service = CreateService();
        // Metacritic stays selectable because references linked through RAWG still carry it, but the current discovery provider neither orders by it nor reports it.
        // Honouring the selection literally would leave every card with no number, so the ranking's own score is shown.
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string> { ["VideoGame"] = "metacritic" });
        NoExclusions(ExploreItemType.VideoGame);
        Catalogue(ExploreItemType.VideoGame, "igdb", Entry(ExploreItemType.VideoGame, "igdb", "g1", 1, ("igdb", 92)));

        var page = await service.GetSuggestionsAsync(ExploreItemType.VideoGame, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.Rating.Should().Be(92);
        page.Items[0].RatingScale.Should().Be(100);
    }

    [Fact]
    public async Task GetSuggestionsAsync_ForVideoGames_IsUnaffectedByTheForceTmdbExploreFlag()
    {
        var service = CreateService();
        // The flag only keeps movie and TV discovery off the IMDb backfill, and "tmdb" is not a video game rating source, so it must never leak into this domain's ranking.
        _appSettingRepository.Setup(r => r.GetExploreUseTmdbAsync()).ReturnsAsync(true);
        NoExclusions(ExploreItemType.VideoGame);
        Catalogue(ExploreItemType.VideoGame, "igdb", Entry(ExploreItemType.VideoGame, "igdb", "g1", 1, ("igdb", 92)));

        var page = await service.GetSuggestionsAsync(ExploreItemType.VideoGame, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.Rating.Should().Be(92);
    }

    [Fact]
    public async Task GetSuggestionsAsync_ForVideoGames_ExcludesGamesTheOwnerAlreadyTracks()
    {
        NoExclusions(ExploreItemType.VideoGame);
        _videoGameRepository.Setup(r => r.FindLinkedReferenceIdsAsync("owner")).ReturnsAsync(["ref-g"]);
        // the tracked game's reference is read in the discovery provider's id space, never a TMDB one
        _videoGameReferenceRepository.Setup(r => r.FindExternalIdsAsync(It.Is<IReadOnlyCollection<string>>(c => c.Contains("ref-g")), "igdb"))
            .ReturnsAsync(["g1"]);
        Catalogue(ExploreItemType.VideoGame, "igdb",
            Entry(ExploreItemType.VideoGame, "igdb", "g1", 1, ("igdb", 92)),
            Entry(ExploreItemType.VideoGame, "igdb", "g2", 2, ("igdb", 88)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.VideoGame, "owner", 24, null, TestContext.Current.CancellationToken);

        page.Items.Should().ContainSingle().Which.ExternalId.Should().Be("g2");
    }

    [Fact]
    public async Task DismissAsync_RecordsADismissalKeyedByTheDomainsDiscoveryProvider()
    {
        var service = CreateService();

        await service.DismissAsync(ExploreItemType.TvShow, "owner", "tv9");
        await service.DismissAsync(ExploreItemType.VideoGame, "owner", "g9");

        _dismissalRepository.Verify(r => r.AddAsync(It.Is<ExploreDismissalModel>(m =>
            m.OwnerId == "owner" && m.ItemType == ExploreItemType.TvShow && m.ExternalSource == "tmdb" && m.ExternalId == "tv9")), Times.Once);
        // A game provider's id and a TMDB id are both plain integers, so the provider is stored, never inferred, which also keeps dismissals under a previous provider unambiguous.
        _dismissalRepository.Verify(r => r.AddAsync(It.Is<ExploreDismissalModel>(m =>
            m.OwnerId == "owner" && m.ItemType == ExploreItemType.VideoGame && m.ExternalSource == "igdb" && m.ExternalId == "g9")), Times.Once);
    }

    [Fact]
    public async Task UndismissAsync_RemovesTheDismissal()
    {
        await CreateService().UndismissAsync(ExploreItemType.Movie, "owner", "42");

        _dismissalRepository.Verify(r => r.RemoveAsync("owner", ExploreItemType.Movie, "tmdb", "42"), Times.Once);
    }

    [Fact]
    public async Task GetSuggestionsAsync_LinksToTheSiteWhoseRatingTheCardShows()
    {
        var service = CreateService();
        NoExclusions(ExploreItemType.Movie);
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string> { ["Movie"] = "imdb" });
        Catalogue(ExploreItemType.Movie, "tmdb", Linked(
            Entry(ExploreItemType.Movie, "tmdb", "20", 1, ("tmdb", 9.0), ("imdb", 8.5)),
            ("tmdb", "https://www.themoviedb.org/movie/20"),
            ("imdb", "https://www.imdb.com/title/tt0020/")));

        var page = await service.GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        // Clicking through lands where the number came from, since a card showing an IMDb score that opens TMDB sends the reader where the number can't be checked.
        page.Items[0].ProviderUrl.Should().Be("https://www.imdb.com/title/tt0020/");
        page.Items[0].ProviderName.Should().Be("IMDb");
    }

    [Fact]
    public async Task GetSuggestionsAsync_FallsBackToTheDiscoveryProvidersPage_WhenTheDisplayedSourceHasNoneStored()
    {
        var service = CreateService();
        NoExclusions(ExploreItemType.Movie);
        _appSettingRepository.Setup(r => r.GetReferenceRatingSourcesAsync()).ReturnsAsync(new Dictionary<string, string> { ["Movie"] = "imdb" });
        // an entry the bounded IMDb backfill hasn't reached yet: it has TMDB's page but not IMDb's
        Catalogue(ExploreItemType.Movie, "tmdb", Linked(
            Entry(ExploreItemType.Movie, "tmdb", "20", 1, ("tmdb", 9.0)),
            ("tmdb", "https://www.themoviedb.org/movie/20")));

        var page = await service.GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        // the whole ranking is deeper than one pass of backfill, so "no IMDb link yet" is a normal state and must degrade to a working link rather than to no link at all
        page.Items[0].ProviderUrl.Should().Be("https://www.themoviedb.org/movie/20");
        page.Items[0].ProviderName.Should().Be("TMDB");
    }

    [Fact]
    public async Task GetSuggestionsAsync_ForAnEntryWithNoStoredPage_ReportsNoLinkAtAll()
    {
        NoExclusions(ExploreItemType.Movie);
        // written before links were stored, or by a provider that reported no page for it
        Catalogue(ExploreItemType.Movie, "tmdb", Entry(ExploreItemType.Movie, "tmdb", "20", 1, ("tmdb", 9.0)));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.Movie, "owner", 24, null, TestContext.Current.CancellationToken);

        // the card renders as plain text rather than as an anchor pointing nowhere
        page.Items[0].ProviderUrl.Should().BeNull();
        page.Items[0].ProviderName.Should().BeNull();
    }

    [Fact]
    public async Task GetSuggestionsAsync_NamesTheLinkedSiteFromTheRegisteredProvider()
    {
        NoExclusions(ExploreItemType.VideoGame);
        Catalogue(ExploreItemType.VideoGame, "igdb", Linked(
            Entry(ExploreItemType.VideoGame, "igdb", "g1", 1, ("igdb", 92)),
            ("igdb", "https://www.igdb.com/games/some-game")));

        var page = await CreateService().GetSuggestionsAsync(ExploreItemType.VideoGame, "owner", 24, null, TestContext.Current.CancellationToken);

        // taken from the registered client's own DisplayName, so a provider is never named twice in the code
        page.Items[0].ProviderName.Should().Be("igdb");
    }

    private static ExploreCatalogueEntryModel Linked(ExploreCatalogueEntryModel entry, params (string Source, string Url)[] links)
    {
        entry.WebUrls = links.ToDictionary(l => l.Source, l => l.Url);
        return entry;
    }
}
