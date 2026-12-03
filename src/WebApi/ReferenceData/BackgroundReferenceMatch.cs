namespace Keeptrack.WebApi.ReferenceData;

/// <summary>
/// A best-effort reference match started on its own DI scope rather than awaited,
/// so a create or a bulk import does not wait on a provider call per item, and a failed lookup never fails the request.
/// </summary>
public static partial class BackgroundReferenceMatch
{
    public static void Start<TService>(IServiceScopeFactory scopeFactory, ILogger logger, string itemType, string title, Func<TService, Task> match)
        where TService : notnull
    {
        _ = Task.Run(async () =>
        {
            try
            {
                using var scope = scopeFactory.CreateScope();
                await match(scope.ServiceProvider.GetRequiredService<TService>());
            }
            catch (Exception ex)
            {
                LogMatchFailed(logger, ex, itemType, title);
            }
        });
    }

    // keeps the format prefix and the Title name, which the integration suite's AutomaticMatchFailureLog reads to recognise a provider outage
    [LoggerMessage(Level = LogLevel.Warning, Message = "Background reference-data match failed for {ItemType} '{Title}'.")]
    private static partial void LogMatchFailed(ILogger logger, Exception exception, string itemType, string title);
}
