using Keeptrack.Domain.Repositories;

namespace Keeptrack.WebApi.ReferenceData;

/// <summary>
/// Keeps the shared reference collections up to date with their providers, since provider data (air dates, genres, covers, cast, ratings) changes after resolution.
/// Shared by the periodic sync (<see cref="ReferenceSyncBackgroundService"/>) and the admin's "sync now", so both run the same logic.
/// <para>
/// Finished shows are reconciled right after the TV domain, since they depend on the TV guides alone,
/// and a forced pass over the other four domains takes long enough that a page polling for the result is gone before it ends.
/// </para>
/// </summary>
// Each parameter is a dependency the container resolves, and a bundle of them would only hide the count.
#pragma warning disable S107
public partial class ReferenceSyncService(
    ITvShowReferenceRepository tvShowReferenceRepository,
    IMovieReferenceRepository movieReferenceRepository,
    IBookReferenceRepository bookReferenceRepository,
    IVideoGameReferenceRepository videoGameReferenceRepository,
    IAlbumReferenceRepository albumReferenceRepository,
    ReferenceEnrichmentService enrichmentService,
    TvShowStatusReconciliationService tvShowStatusReconciliationService,
    ILogger<ReferenceSyncService> logger)
#pragma warning restore S107
{
    /// <summary>
    /// The most documents one pass refreshes per domain.
    /// The cap is safe because the stalest documents come first (<c>FindStaleAsync</c>),
    /// so what a pass misses leads the next one, and a larger collection rotates over several passes.
    /// It bounds provider traffic per pass, which matters most after a bulk import, when every document is unenriched at once.
    /// </summary>
    private const int MaxDocumentsPerDomainPerPass = 500;

    /// <summary>
    /// Refreshes the references whose <c>LastEnrichedAt</c> is unset or older than <paramref name="staleAfter"/>,
    /// oldest first, up to <see cref="MaxDocumentsPerDomainPerPass"/> per domain.
    /// A failing document is logged and skipped, never aborting the run.
    /// <paramref name="fullFetch"/> skips TMDB's change check (see <see cref="ReferenceSyncWindows.FullFetch"/>), the other providers always fetching in full.
    /// </summary>
    public async Task<ReferenceSyncResultDto> SyncStaleReferencesAsync(TimeSpan staleAfter, Func<ReferenceSyncStage, Task>? onStageChanged = null,
        bool fullFetch = false, CancellationToken cancellationToken = default)
    {
        var cutoff = DateTime.UtcNow - staleAfter;
        var result = new ReferenceSyncResultDto();

        // one loop for five domains, each arm supplying only which collection to read and which refresh to run
        await SyncDomainAsync(onStageChanged, ReferenceSyncStage.SyncingTvShows, cutoff,
            tvShowReferenceRepository.FindStaleAsync, (r, ct) => enrichmentService.RefreshTvShowReferenceAsync(r, fullFetch, ct), r => r.Id,
            (checkedCount, updated) => (result.TvShowsChecked, result.TvShowsUpdated) = (checkedCount, updated), cancellationToken);
        try
        {
            result.FinishedShowsReopened = await tvShowStatusReconciliationService.ReconcileFinishedShowsAsync(cancellationToken);
        }
        // like a failing document, a failed reconciliation never costs the four domains still to sync
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogReconciliationFailed(logger, ex);
        }

        await SyncDomainAsync(onStageChanged, ReferenceSyncStage.SyncingMovies, cutoff,
            movieReferenceRepository.FindStaleAsync, (r, ct) => enrichmentService.RefreshMovieReferenceAsync(r, fullFetch, ct), r => r.Id,
            (checkedCount, updated) => (result.MoviesChecked, result.MoviesUpdated) = (checkedCount, updated), cancellationToken);

        await SyncDomainAsync(onStageChanged, ReferenceSyncStage.SyncingBooks, cutoff,
            bookReferenceRepository.FindStaleAsync, enrichmentService.RefreshBookReferenceAsync, r => r.Id,
            (checkedCount, updated) => (result.BooksChecked, result.BooksUpdated) = (checkedCount, updated), cancellationToken);

        await SyncDomainAsync(onStageChanged, ReferenceSyncStage.SyncingVideoGames, cutoff,
            videoGameReferenceRepository.FindStaleAsync, enrichmentService.RefreshVideoGameReferenceAsync, r => r.Id,
            (checkedCount, updated) => (result.VideoGamesChecked, result.VideoGamesUpdated) = (checkedCount, updated), cancellationToken);

        await SyncDomainAsync(onStageChanged, ReferenceSyncStage.SyncingAlbums, cutoff,
            albumReferenceRepository.FindStaleAsync, enrichmentService.RefreshAlbumReferenceAsync, r => r.Id,
            (checkedCount, updated) => (result.AlbumsChecked, result.AlbumsUpdated) = (checkedCount, updated), cancellationToken);

        return result;
    }

    /// <summary>
    /// The sync of one domain: announce the stage, read the stalest page, refresh each document, and report the two counts.
    /// </summary>
// The delegates are the whole difference between two domains, whose repositories share no interface.
#pragma warning disable S107
    private async Task SyncDomainAsync<TReference>(
        Func<ReferenceSyncStage, Task>? onStageChanged,
        ReferenceSyncStage stage,
        DateTime cutoff,
        Func<DateTime, int, Task<List<TReference>>> findStale,
        Func<TReference, CancellationToken, Task<(TReference Model, bool DataChanged)>> refresh,
        Func<TReference, string?> id,
        Action<int, int> report,
        CancellationToken cancellationToken)
#pragma warning restore S107
    {
        if (onStageChanged is not null) await onStageChanged(stage);

        var references = await findStale(cutoff, MaxDocumentsPerDomainPerPass);
        var updated = 0;

        foreach (var reference in references)
        {
            try
            {
                var (_, changed) = await refresh(reference, cancellationToken);
                if (changed) updated++;
            }
            // cancellation is not caught, since a shutdown is not one failing document, and swallowing it would walk the rest of the page against a container being disposed
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                LogRefreshFailed(logger, ex, id(reference), stage);
            }
        }

        report(references.Count, updated);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to reconcile finished TV shows during the reference sync")]
    private static partial void LogReconciliationFailed(ILogger logger, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to refresh reference {ReferenceId} during {Stage}")]
    private static partial void LogRefreshFailed(ILogger logger, Exception exception, string? referenceId, ReferenceSyncStage stage);
}
