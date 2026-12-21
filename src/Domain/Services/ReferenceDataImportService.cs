using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Keeptrack.Common.System;
using Keeptrack.Domain.Models;
using Keeptrack.Domain.Repositories;

namespace Keeptrack.Domain.Services;

/// <summary>
/// Imports a reference-data export (<c>ReferenceDataAdminController.Export</c>) into what the target database holds,
/// matching each document by its <b>provider id</b>, never by its exported <c>_id</c>.
/// <para>
/// A MongoDB <c>_id</c> is local to the database that minted it.
/// Upserting by it would land a work the target already resolved (TMDB 1396) as a second document,
/// which the unique indexes on <c>external_ids.*</c> reject, failing the import partway.
/// A provider id is the same fact everywhere, and the key <c>Resolve&lt;X&gt;Async</c> deduplicates on.
/// Matching on it keeps the target's <c>_id</c>, so every tenant's <c>ReferenceId</c> and every <see cref="CastMemberModel.PersonReferenceId"/> still resolves.
/// </para>
/// <para>
/// One algorithm covers the six collections and every provider, walking whatever keys <see cref="IHasExternalIds.ExternalIds"/> holds, without naming a provider.
/// The <c>_id</c> is the fallback only for a document with no provider id, which keeps re-importing it idempotent.
/// </para>
/// <para>
/// A match <b>merges</b> rather than replaces.
/// An export is a snapshot of one environment, and the target may know more: aliases its own tenants confirmed,
/// and ratings from a provider the exporter never called (an IMDb value costs a metered OMDb call).
/// Accumulated values are unioned, and a value the import lacks leaves the target's, never overwriting with nothing.
/// </para>
/// </summary>
public static class ReferenceDataImportService
{
    /// <param name="onCollectionStarted">
    /// Called as each collection starts, so the caller reports progress.
    /// An import runs as a background job, since a full export holds tens of thousands of documents.
    /// </param>
    /// <param name="cancellationToken">
    /// Checked per document.
    /// A cancelled import stays partly applied, which is safe because it is idempotent: re-running the zip matches what landed by provider id and updates it in place.
    /// </param>
    public static async Task<ReferenceDataImportSummary> ImportAsync(
        ReferenceDataImportPayload payload,
        ReferenceRepositorySet repositories,
        Func<ReferenceDataImportCollection, Task> onCollectionStarted,
        CancellationToken cancellationToken)
    {
        var summary = new ReferenceDataImportSummary();

        // People first: the other collections cite them by id, so a person the target holds under another _id is mapped before any document naming them is written.
        // Otherwise an imported cast row would point at an id that does not exist.
        var personIds = await ImportCollectionAsync(new CollectionImport<PersonReferenceModel>
        {
            Collection = ReferenceDataImportCollection.People,
            Imported = payload.People,
            FindAllAsync = repositories.People.FindAllAsync,
            UpsertAsync = repositories.People.UpsertAsync,
            Merge = MergePerson,
            Counts = summary.People
        }, summary, onCollectionStarted, cancellationToken);

        await ImportCollectionAsync(new CollectionImport<TvShowReferenceModel>
        {
            Collection = ReferenceDataImportCollection.TvShows,
            Imported = payload.TvShows,
            FindAllAsync = repositories.TvShows.FindAllAsync,
            UpsertAsync = repositories.TvShows.UpsertAsync,
            Merge = MergeTvShow,
            Counts = summary.TvShows,
            RemapPersonIds = show => RemapCast(show.Cast, personIds),
            IdentityOf = show => (show.Title, show.Year)
        }, summary, onCollectionStarted, cancellationToken);

        await ImportCollectionAsync(new CollectionImport<MovieReferenceModel>
        {
            Collection = ReferenceDataImportCollection.Movies,
            Imported = payload.Movies,
            FindAllAsync = repositories.Movies.FindAllAsync,
            UpsertAsync = repositories.Movies.UpsertAsync,
            Merge = MergeMovie,
            Counts = summary.Movies,
            RemapPersonIds = movie => RemapCast(movie.Cast, personIds),
            IdentityOf = movie => (movie.Title, movie.Year)
        }, summary, onCollectionStarted, cancellationToken);

        await ImportCollectionAsync(new CollectionImport<BookReferenceModel>
        {
            Collection = ReferenceDataImportCollection.Books,
            Imported = payload.Books,
            FindAllAsync = repositories.Books.FindAllAsync,
            UpsertAsync = repositories.Books.UpsertAsync,
            Merge = MergeBook,
            Counts = summary.Books,
            RemapPersonIds = book => book.AuthorReferenceId = Remap(book.AuthorReferenceId, personIds),
            IdentityOf = book => (book.Title, book.Year)
        }, summary, onCollectionStarted, cancellationToken);

        await ImportCollectionAsync(new CollectionImport<VideoGameReferenceModel>
        {
            Collection = ReferenceDataImportCollection.VideoGames,
            Imported = payload.VideoGames,
            FindAllAsync = repositories.VideoGames.FindAllAsync,
            UpsertAsync = repositories.VideoGames.UpsertAsync,
            Merge = MergeVideoGame,
            Counts = summary.VideoGames,
            IdentityOf = game => (game.Title, game.Year)
        }, summary, onCollectionStarted, cancellationToken);

        await ImportCollectionAsync(new CollectionImport<AlbumReferenceModel>
        {
            Collection = ReferenceDataImportCollection.Albums,
            Imported = payload.Albums,
            FindAllAsync = repositories.Albums.FindAllAsync,
            UpsertAsync = repositories.Albums.UpsertAsync,
            Merge = MergeAlbum,
            Counts = summary.Albums,
            RemapPersonIds = album => album.ArtistReferenceId = Remap(album.ArtistReferenceId, personIds),
            IdentityOf = album => (album.Title, album.Year)
        }, summary, onCollectionStarted, cancellationToken);

        return summary;
    }

    /// <summary>
    /// What one collection's import needs.
    /// The repositories share no base interface, so their two operations are delegates.
    /// </summary>
    private sealed class CollectionImport<T>
        where T : class, IHasExternalIds
    {
        public required ReferenceDataImportCollection Collection { get; init; }

        public required IReadOnlyList<T> Imported { get; init; }

        public required Func<Task<List<T>>> FindAllAsync { get; init; }

        public required Func<T, Task<T>> UpsertAsync { get; init; }

        public required Action<T, T> Merge { get; init; }

        public required ReferenceDataImportCounts Counts { get; init; }

        public Action<T>? RemapPersonIds { get; init; }

        /// <summary>Null for people, whose namesakes are routine and never reported.</summary>
        public Func<T, (string Title, int? Year)>? IdentityOf { get; init; }
    }

    /// <summary>
    /// The import algorithm, run once per collection.
    /// </summary>
    /// <returns>Exported <c>_id</c> to the <c>_id</c> the document actually landed under, so documents citing this collection can be remapped.</returns>
    private static async Task<Dictionary<string, string>> ImportCollectionAsync<T>(
        CollectionImport<T> import,
        ReferenceDataImportSummary summary,
        Func<ReferenceDataImportCollection, Task> onCollectionStarted,
        CancellationToken cancellationToken)
        where T : class, IHasExternalIds
    {
        await onCollectionStarted(import.Collection);

        var idMap = new Dictionary<string, string>(StringComparer.Ordinal);
        if (import.Imported.Count == 0) return idMap;

        // one read of the whole collection rather than a lookup per document, the volume the export reads anyway
        var existing = await import.FindAllAsync();
        var byExternalId = new Dictionary<string, T>(StringComparer.Ordinal);
        var byId = new Dictionary<string, T>(StringComparer.Ordinal);
        var knownTitles = new HashSet<string>(StringComparer.Ordinal);
        foreach (var document in existing)
        {
            Index(document, byExternalId, byId);
            RecordTitle(document, import.IdentityOf, knownTitles);
        }

        foreach (var document in import.Imported)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var exportedId = document.Id;
            // before matching/merging, so a kept-from-the-target cast list is never remapped a second time
            import.RemapPersonIds?.Invoke(document);

            var match = FindMatch(document, byExternalId, byId);
            if (match is not null)
            {
                import.Merge(match, document);
                document.Id = match.Id;
            }

            DropConflictingExternalIds(document, byExternalId, summary.SkippedExternalIds);

            var saved = await import.UpsertAsync(document);
            if (match is not null)
            {
                import.Counts.Updated++;
            }
            else
            {
                import.Counts.Created++;
                ReportPossibleDuplicate(saved, import, knownTitles, summary.PossibleDuplicates);
            }

            if (!string.IsNullOrEmpty(exportedId) && !string.IsNullOrEmpty(saved.Id)) idMap[exportedId] = saved.Id;
            // kept current, so two documents of one archive cannot both claim an id
            Index(saved, byExternalId, byId);
            RecordTitle(saved, import.IdentityOf, knownTitles);
        }

        return idMap;
    }

    private static void RecordTitle<T>(T document, Func<T, (string Title, int? Year)>? identityOf, HashSet<string> knownTitles)
    {
        if (identityOf is not null) knownTitles.Add(TitleKey(identityOf(document)));
    }

    /// <summary>
    /// A new document naming a work the target already knew means the two use different provider ids
    /// and could not match (see <see cref="ReferenceDataImportSummary.PossibleDuplicates"/>).
    /// </summary>
    private static void ReportPossibleDuplicate<T>(T created, CollectionImport<T> import, HashSet<string> knownTitles, List<string> possibleDuplicates)
        where T : class, IHasExternalIds
    {
        if (import.IdentityOf is null) return;

        var identity = import.IdentityOf(created);
        if (!knownTitles.Contains(TitleKey(identity))) return;

        var year = identity.Year is null ? "" : $" ({identity.Year})";
        possibleDuplicates.Add($"{import.Collection}:{identity.Title}{year}");
    }

    private static void Index<T>(T document, Dictionary<string, T> byExternalId, Dictionary<string, T> byId)
        where T : class, IHasExternalIds
    {
        foreach (var (provider, externalId) in document.ExternalIds)
        {
            byExternalId[ExternalKey(provider, externalId)] = document;
        }

        if (!string.IsNullOrEmpty(document.Id)) byId[document.Id] = document;
    }

    private static T? FindMatch<T>(T document, Dictionary<string, T> byExternalId, Dictionary<string, T> byId)
        where T : class, IHasExternalIds
    {
        // ordered so a document carrying several provider ids resolves to the same target document every run
        foreach (var (provider, externalId) in document.ExternalIds.OrderBy(pair => pair.Key, StringComparer.Ordinal))
        {
            if (byExternalId.TryGetValue(ExternalKey(provider, externalId), out var found)) return found;
        }

        return !string.IsNullOrEmpty(document.Id) && byId.TryGetValue(document.Id, out var byIdMatch) ? byIdMatch : null;
    }

    /// <summary>
    /// Removes any provider id another target document already holds.
    /// The write would otherwise hit that key's unique index and fail the import, with everything before the failure already written, since an import is not a transaction.
    /// </summary>
    private static void DropConflictingExternalIds<T>(T document, Dictionary<string, T> byExternalId, List<string> skipped)
        where T : class, IHasExternalIds
    {
        foreach (var (provider, externalId) in document.ExternalIds.ToList())
        {
            var key = ExternalKey(provider, externalId);
            if (byExternalId.TryGetValue(key, out var owner) && !ReferenceEquals(owner, document) && owner.Id != document.Id)
            {
                document.ExternalIds.Remove(provider);
                skipped.Add(key);
            }
        }
    }

    private static string ExternalKey(string provider, string externalId) => $"{provider}:{externalId}";

    /// <summary>
    /// The "same work" key for reporting duplicates only, never for matching, which is by provider id.
    /// Loose normalization notices a work two catalogues spell differently ("Mass Effect: Legendary Edition" and "Mass Effect Legendary Edition"),
    /// and the year keeps a remake apart from its original.
    /// </summary>
    private static string TitleKey((string Title, int? Year) identity) =>
        $"{TitleNormalizer.NormalizeLoose(identity.Title)}|{identity.Year}";

    private static void MergePerson(PersonReferenceModel existing, PersonReferenceModel imported)
    {
        MergeExternalIds(existing, imported);
        imported.Name = Coalesce(imported.Name, existing.Name)!;
        imported.ProfileImageUrl = Coalesce(imported.ProfileImageUrl, existing.ProfileImageUrl);
    }

    private static void MergeTvShow(TvShowReferenceModel existing, TvShowReferenceModel imported)
    {
        MergeExternalIds(existing, imported);
        MergeAliases(existing.MatchedAliases, imported.MatchedAliases);
        MergeRatings(existing.Ratings, imported.Ratings);
        MergeRatingsCheckedAt(existing.RatingsCheckedAt, imported.RatingsCheckedAt);
        imported.Year ??= existing.Year;
        imported.Synopsis = Coalesce(imported.Synopsis, existing.Synopsis);
        imported.ImageUrl = Coalesce(imported.ImageUrl, existing.ImageUrl);
        imported.Episodes = Coalesce(imported.Episodes, existing.Episodes);
        imported.Genres = Coalesce(imported.Genres, existing.Genres);
        imported.Cast = Coalesce(imported.Cast, existing.Cast);
        imported.LastEnrichedAt ??= existing.LastEnrichedAt;
    }

    private static void MergeMovie(MovieReferenceModel existing, MovieReferenceModel imported)
    {
        MergeExternalIds(existing, imported);
        MergeAliases(existing.MatchedAliases, imported.MatchedAliases);
        MergeRatings(existing.Ratings, imported.Ratings);
        MergeRatingsCheckedAt(existing.RatingsCheckedAt, imported.RatingsCheckedAt);
        imported.Year ??= existing.Year;
        imported.Synopsis = Coalesce(imported.Synopsis, existing.Synopsis);
        imported.ImageUrl = Coalesce(imported.ImageUrl, existing.ImageUrl);
        imported.Genres = Coalesce(imported.Genres, existing.Genres);
        imported.Cast = Coalesce(imported.Cast, existing.Cast);
        imported.LastEnrichedAt ??= existing.LastEnrichedAt;
    }

    private static void MergeBook(BookReferenceModel existing, BookReferenceModel imported)
    {
        MergeExternalIds(existing, imported);
        MergeAliases(existing.MatchedAliases, imported.MatchedAliases);
        MergeRatings(existing.Ratings, imported.Ratings);
        imported.Year ??= existing.Year;
        imported.Synopsis = Coalesce(imported.Synopsis, existing.Synopsis);
        imported.ImageUrl = Coalesce(imported.ImageUrl, existing.ImageUrl);
        imported.Language = Coalesce(imported.Language, existing.Language);
        imported.Isbn = Coalesce(imported.Isbn, existing.Isbn);
        imported.AuthorReferenceId = Coalesce(imported.AuthorReferenceId, existing.AuthorReferenceId);
        imported.Genres = Coalesce(imported.Genres, existing.Genres);
        imported.LastEnrichedAt ??= existing.LastEnrichedAt;
    }

    private static void MergeVideoGame(VideoGameReferenceModel existing, VideoGameReferenceModel imported)
    {
        MergeExternalIds(existing, imported);
        MergeAliases(existing.MatchedAliases, imported.MatchedAliases);
        MergeRatings(existing.Ratings, imported.Ratings);
        imported.Year ??= existing.Year;
        imported.Synopsis = Coalesce(imported.Synopsis, existing.Synopsis);
        imported.ImageUrl = Coalesce(imported.ImageUrl, existing.ImageUrl);
        imported.Platforms = Coalesce(imported.Platforms, existing.Platforms);
        // the import wins per provider, like the ratings
        foreach (var (provider, games) in existing.SimilarGames)
        {
            imported.SimilarGames.TryAdd(provider, games);
        }
        imported.Genres = Coalesce(imported.Genres, existing.Genres);
        imported.LastEnrichedAt ??= existing.LastEnrichedAt;
    }

    private static void MergeAlbum(AlbumReferenceModel existing, AlbumReferenceModel imported)
    {
        MergeExternalIds(existing, imported);
        MergeAliases(existing.MatchedAliases, imported.MatchedAliases);
        MergeRatings(existing.Ratings, imported.Ratings);
        imported.Year ??= existing.Year;
        imported.Synopsis = Coalesce(imported.Synopsis, existing.Synopsis);
        imported.ImageUrl = Coalesce(imported.ImageUrl, existing.ImageUrl);
        imported.ArtistReferenceId = Coalesce(imported.ArtistReferenceId, existing.ArtistReferenceId);
        imported.Tracks = Coalesce(imported.Tracks, existing.Tracks);
        imported.Genres = Coalesce(imported.Genres, existing.Genres);
        imported.LastEnrichedAt ??= existing.LastEnrichedAt;
    }

    /// <summary>
    /// Union, the import winning on a shared key.
    /// A target that adopted a second provider (an IGDB id on a RAWG-linked game) keeps it, or the next sync would adopt it again.
    /// </summary>
    private static void MergeExternalIds(IHasExternalIds existing, IHasExternalIds imported)
    {
        foreach (var (provider, externalId) in existing.ExternalIds)
        {
            imported.ExternalIds.TryAdd(provider, externalId);
        }
    }

    /// <summary>
    /// Union, since an alias is a fact someone confirmed, and the target's were confirmed by its own tenants.
    /// Same rule and equality as enrichment's <c>MergeMatchedAliases</c>.
    /// </summary>
    private static void MergeAliases(List<ReferenceMatchModel> existing, List<ReferenceMatchModel> imported)
    {
        foreach (var alias in existing.Where(alias => !imported.Any(m => m.Matches(alias.Title, alias.Year, alias.Creator, alias.Isbn))))
        {
            imported.Add(alias);
        }
    }

    /// <summary>
    /// The import wins per source, but a source only the target has is kept.
    /// An "imdb" value the exporter had no key to fetch is not discarded by an import that does not mention it.
    /// </summary>
    private static void MergeRatings(Dictionary<string, ReferenceRatingModel> existing, Dictionary<string, ReferenceRatingModel> imported)
    {
        foreach (var (source, rating) in existing)
        {
            imported.TryAdd(source, rating);
        }
    }

    /// <summary>
    /// The later attempt per source wins, since an older stamp in an import must never move the re-attempt window backwards.
    /// </summary>
    private static void MergeRatingsCheckedAt(Dictionary<string, DateTime> existing, Dictionary<string, DateTime> imported)
    {
        foreach (var (source, checkedAt) in existing)
        {
            if (!imported.TryGetValue(source, out var known) || known < checkedAt) imported[source] = checkedAt;
        }
    }

    private static void RemapCast(List<CastMemberModel> cast, Dictionary<string, string> personIds)
    {
        foreach (var member in cast)
        {
            member.PersonReferenceId = Remap(member.PersonReferenceId, personIds) ?? member.PersonReferenceId;
        }
    }

    private static string? Remap(string? personReferenceId, Dictionary<string, string> personIds) =>
        !string.IsNullOrEmpty(personReferenceId) && personIds.TryGetValue(personReferenceId, out var mapped)
            ? mapped
            : personReferenceId;

    private static string? Coalesce(string? imported, string? existing) => string.IsNullOrWhiteSpace(imported) ? existing : imported;

    private static List<T> Coalesce<T>(List<T> imported, List<T> existing) => imported.Count > 0 ? imported : existing;
}
