using Keeptrack.Infrastructure.MongoDb.Entities;
using Keeptrack.Infrastructure.MongoDb.Mappers;
using Keeptrack.Infrastructure.MongoDb.Repositories;
using Microsoft.Extensions.DependencyInjection.Extensions;
using MongoDB.Bson.Serialization.Conventions;
using MongoDB.Driver;

namespace Keeptrack.WebApi.DependencyInjection;

internal static class InfrastructureServiceCollectionExtensions
{
    internal static void AddMongoDbInfrastructure(this IServiceCollection services, AppConfiguration configuration)
    {
        services.AddSingleton<IMongoClient>(sp =>
        {
            var pack = new ConventionPack
            {
                new CamelCaseElementNameConvention(),
                // topLevelOnly defaults to true, which would store the members of an enum list as numbers
                new EnumRepresentationConvention(BsonType.String, topLevelOnly: false),
                new IgnoreExtraElementsConvention(true),
                new IgnoreIfNullConvention(true)
            };
            ConventionRegistry.Register("Conventions", pack, t => true);
            return new MongoClient(configuration.ConnectionString);
        });

        services.AddSingleton<IMongoDatabase>(sp =>
            sp.GetRequiredService<IMongoClient>().GetDatabase(configuration.DatabaseName));

        services.AddSingleton<IStorageMapper<Domain.Models.BookModel, Book>, BookStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.MovieModel, Movie>, MovieStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.TvShowModel, TvShow>, TvShowStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.AlbumModel, Album>, AlbumStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.EpisodeModel, Episode>, EpisodeStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.SongModel, Song>, SongStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.PlaylistModel, Playlist>, PlaylistStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.VideoGameModel, VideoGame>, VideoGameStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.CarModel, Car>, CarStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.CarHistoryModel, CarHistory>, CarHistoryStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.CarStationModel, CarStation>, CarStationStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.HouseModel, House>, HouseStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.HouseHistoryModel, HouseHistory>, HouseHistoryStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.HealthProfileModel, HealthProfile>, HealthProfileStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.HealthRecordModel, HealthRecord>, HealthRecordStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.CollectibleModel, Collectible>, CollectibleStorageMapper>();
        services.AddSingleton<IStorageMapper<Domain.Models.GearModel, Gear>, GearStorageMapper>();

        services.AddSingleton<BackgroundJobStorageMapper>();
        services.AddSingleton<WishlistShareStorageMapper>();
        services.AddSingleton<ShareStorageMapper>();
        services.AddSingleton<UserPreferencesStorageMapper>();
        services.AddSingleton<TvShowReferenceStorageMapper>();
        services.AddSingleton<MovieReferenceStorageMapper>();
        services.AddSingleton<PersonReferenceStorageMapper>();
        services.AddSingleton<BookReferenceStorageMapper>();
        services.AddSingleton<VideoGameReferenceStorageMapper>();
        services.AddSingleton<AlbumReferenceStorageMapper>();
        services.AddSingleton<ExploreCatalogueEntryStorageMapper>();

        services.TryAddScoped<Domain.Repositories.IBackgroundJobRepository, BackgroundJobRepository>();
        services.TryAddScoped<Domain.Repositories.IWishlistShareRepository, WishlistShareRepository>();
        services.TryAddScoped<Domain.Repositories.IExploreDismissalRepository, ExploreDismissalRepository>();
        services.TryAddScoped<Domain.Repositories.IExploreCatalogueRepository, ExploreCatalogueRepository>();
        services.TryAddScoped<Domain.Repositories.IShareRepository, ShareRepository>();
        services.TryAddScoped<Domain.Repositories.ILeaseRepository, LeaseRepository>();
        services.TryAddScoped<Domain.Repositories.IProviderQuotaRepository, ProviderQuotaRepository>();
        services.TryAddScoped<Domain.Repositories.IAppSettingRepository, AppSettingRepository>();
        services.TryAddScoped<Domain.Repositories.IUserPreferencesRepository, UserPreferencesRepository>();
        services.TryAddScoped<Domain.Repositories.IAlbumRepository, AlbumRepository>();
        services.TryAddScoped<Domain.Repositories.ISongRepository, SongRepository>();
        services.TryAddScoped<Domain.Repositories.IPlaylistRepository, PlaylistRepository>();
        services.TryAddScoped<Domain.Repositories.IBookRepository, BookRepository>();
        services.TryAddScoped<Domain.Repositories.ICarRepository, CarRepository>();
        services.TryAddScoped<Domain.Repositories.ICarHistoryRepository, CarHistoryRepository>();
        services.TryAddScoped<Domain.Repositories.ICarStationRepository, CarStationRepository>();
        services.TryAddScoped<Domain.Repositories.IHouseRepository, HouseRepository>();
        services.TryAddScoped<Domain.Repositories.IHouseHistoryRepository, HouseHistoryRepository>();
        services.TryAddScoped<Domain.Repositories.IHealthProfileRepository, HealthProfileRepository>();
        services.TryAddScoped<Domain.Repositories.IHealthRecordRepository, HealthRecordRepository>();
        services.TryAddScoped<Domain.Repositories.ICollectibleRepository, CollectibleRepository>();
        services.TryAddScoped<Domain.Repositories.IGearRepository, GearRepository>();
        services.TryAddScoped<Domain.Repositories.IEpisodeRepository, EpisodeRepository>();
        services.TryAddScoped<Domain.Repositories.IMovieRepository, MovieRepository>();
        services.TryAddScoped<Domain.Repositories.ITvShowRepository, TvShowRepository>();
        services.TryAddScoped<Domain.Repositories.IVideoGameRepository, VideoGameRepository>();
        services.TryAddScoped<Domain.Repositories.ITvShowReferenceRepository, TvShowReferenceRepository>();
        services.TryAddScoped<Domain.Repositories.IMovieReferenceRepository, MovieReferenceRepository>();
        services.TryAddScoped<Domain.Repositories.IPersonReferenceRepository, PersonReferenceRepository>();
        services.TryAddScoped<Domain.Repositories.IBookReferenceRepository, BookReferenceRepository>();
        services.TryAddScoped<Domain.Repositories.IVideoGameReferenceRepository, VideoGameReferenceRepository>();
        services.TryAddScoped<Domain.Repositories.IAlbumReferenceRepository, AlbumReferenceRepository>();
    }
}
