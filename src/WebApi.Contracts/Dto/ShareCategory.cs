namespace Keeptrack.WebApi.Contracts.Dto;

/// <summary>
/// One category of a collection that can be shared as a whole with another user.
/// A copy of the Domain enum, mapped by name, so member names stay identical.
/// </summary>
public enum ShareCategory
{
    /// <summary>The caller's movies.</summary>
    Movies,

    /// <summary>The caller's TV shows.</summary>
    TvShows,

    /// <summary>The caller's books.</summary>
    Books,

    /// <summary>The caller's albums.</summary>
    Albums,

    /// <summary>The caller's video games.</summary>
    VideoGames,

    /// <summary>The caller's collectibles (view-only list, never copyable).</summary>
    Collectibles,

    /// <summary>The caller's gear (view-only list, never copyable).</summary>
    Gears,

    /// <summary>The caller's cars (personal, never copyable, journal entries editable when the grant allows it).</summary>
    Cars,

    /// <summary>The caller's houses (personal, never copyable, journal entries editable when the grant allows it).</summary>
    Houses,

    /// <summary>The caller's health journal (personal, view-only, never copyable).</summary>
    Health
}
