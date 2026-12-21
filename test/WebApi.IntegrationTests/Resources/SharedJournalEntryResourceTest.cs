using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;
using AwesomeAssertions;
using Keeptrack.Common.System;
using Keeptrack.Testing.Shared.Authentication;
using Keeptrack.WebApi.Contracts.Dto;
using Keeptrack.WebApi.IntegrationTests.Hosting;
using Xunit;

namespace Keeptrack.WebApi.IntegrationTests.Resources;

/// <summary>
/// A household member adding and editing the entries of a journal shared with them.
/// The owner and the member are two identities, since a self-share cannot tell whose data an entry was written to.
/// </summary>
public class SharedJournalEntryResourceTest(LocalAuthenticationWebAppFactory factory)
    : ResourceTestBase<LocalAuthenticationWebAppFactory>(factory)
{
    private readonly string _ownerToken = MemberToken(NewEmail());

    private readonly string _memberEmail = NewEmail();

    private string HouseholdToken => MemberToken(_memberEmail);

    public override ValueTask InitializeAsync()
    {
        Assert.SkipWhen(!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("KESTREL_WEBAPP_URL")),
            "An external host does not hold this run's generated signing key.");
        return base.InitializeAsync();
    }

    [Fact]
    public async Task CarEntries_CanBeAddedAndEditedByTheMember_AndStayTheOwners()
    {
        AuthenticateWith(_ownerToken);
        var car = await CreateAsync("/api/cars", NewCar());
        var share = await ShareAsync([ShareCategory.Cars], [ShareCategory.Cars]);
        share.EditableCategories.Should().Equal(ShareCategory.Cars);
        CleanUpAsOwner();

        AuthenticateWith(HouseholdToken);
        var url = $"/api/shared-with-me/{share.Id}/cars/{car.Id}";
        var added = await PostAsync($"{url}/history", NewCarEntry(car.Id!, 40));
        added.Id.Should().NotBeNullOrEmpty();
        added.Cost = 42;
        await PutAsync($"{url}/history/{added.Id}", added);

        var detail = await GetAsync<SharedDetailDto<CarDto, CarHistoryDto, CarMetricsDto>>(url);
        detail.CanEditEntries.Should().BeTrue();
        detail.Children.Should().ContainSingle().Which.Cost.Should().Be(42);
        detail.Metrics.TotalCost.Should().Be(42);
        (await GetAsync<PagedResult<CarHistoryDto>>($"/api/car-history?CarId={car.Id}")).Items.Should().BeEmpty("the entry is not the member's");

        AuthenticateWith(_ownerToken);
        (await GetAsync<PagedResult<CarHistoryDto>>($"/api/car-history?CarId={car.Id}")).Items
            .Should().ContainSingle().Which.Id.Should().Be(added.Id);
    }

    [Fact]
    public async Task HouseEntries_CanBeAddedAndEditedByTheMember()
    {
        AuthenticateWith(_ownerToken);
        var house = await CreateAsync("/api/houses", new HouseDto { Name = $"Household {Guid.NewGuid():N}", PropertyType = PropertyType.House });
        var share = await ShareAsync([ShareCategory.Houses], [ShareCategory.Houses]);
        CleanUpAsOwner();

        AuthenticateWith(HouseholdToken);
        var url = $"/api/shared-with-me/{share.Id}/houses/{house.Id}";
        var added = await PostAsync($"{url}/history", new HouseHistoryDto
        {
            HouseId = house.Id!,
            HistoryDate = new DateOnly(2026, 1, 15),
            EventType = HouseEventType.Maintenance,
            Cost = 90
        });
        added.Provider = "Plumber";
        await PutAsync($"{url}/history/{added.Id}", added);

        var detail = await GetAsync<SharedDetailDto<HouseDto, HouseHistoryDto, HouseMetricsDto>>(url);
        detail.CanEditEntries.Should().BeTrue();
        detail.Children.Should().ContainSingle().Which.Provider.Should().Be("Plumber");
    }

    [Fact]
    public async Task Member_CanNeverDeleteAnEntry()
    {
        AuthenticateWith(_ownerToken);
        var car = await CreateAsync("/api/cars", NewCar());
        var entry = await CreateAsync("/api/car-history", NewCarEntry(car.Id!, 40));
        var share = await ShareAsync([ShareCategory.Cars], [ShareCategory.Cars]);
        CleanUpAsOwner();

        AuthenticateWith(HouseholdToken);
        await DeleteAsync($"/api/shared-with-me/{share.Id}/cars/{car.Id}/history/{entry.Id}", HttpStatusCode.MethodNotAllowed);
        // the owner's own endpoint is scoped to the caller, so it answers but removes nothing
        await DeleteAsync($"/api/car-history/{entry.Id}");

        AuthenticateWith(_ownerToken);
        await GetAsync($"/api/car-history/{entry.Id}");
    }

    [Fact]
    public async Task ReadOnlyGrant_RefusesEveryWrite()
    {
        AuthenticateWith(_ownerToken);
        var car = await CreateAsync("/api/cars", NewCar());
        var entry = await CreateAsync("/api/car-history", NewCarEntry(car.Id!, 40));
        // editable houses must not open the cars of the same grant
        var share = await ShareAsync([ShareCategory.Cars, ShareCategory.Houses], [ShareCategory.Houses]);
        CleanUpAsOwner();

        AuthenticateWith(HouseholdToken);
        var url = $"/api/shared-with-me/{share.Id}/cars/{car.Id}";
        entry.Cost = 1;
        await PostNoContentAsync($"{url}/history", NewCarEntry(car.Id!, 1), HttpStatusCode.Forbidden);
        await PutAsync($"{url}/history/{entry.Id}", entry, HttpStatusCode.Forbidden);

        var detail = await GetAsync<SharedDetailDto<CarDto, CarHistoryDto, CarMetricsDto>>(url);
        detail.CanEditEntries.Should().BeFalse();
        detail.Children.Should().ContainSingle().Which.Cost.Should().Be(40);
    }

    [Fact]
    public async Task Writes_AreNotFound_ForAStranger_AndAfterRevocation()
    {
        AuthenticateWith(_ownerToken);
        var car = await CreateAsync("/api/cars", NewCar());
        var entry = await CreateAsync("/api/car-history", NewCarEntry(car.Id!, 40));
        var share = await ShareAsync([ShareCategory.Cars], [ShareCategory.Cars]);
        CleanUpAsOwner();
        var url = $"/api/shared-with-me/{share.Id}/cars/{car.Id}/history";

        AuthenticateWith(MemberToken(NewEmail()));
        await PostNoContentAsync(url, NewCarEntry(car.Id!, 1), HttpStatusCode.NotFound);
        await PutAsync($"{url}/{entry.Id}", entry, HttpStatusCode.NotFound);

        AuthenticateWith(_ownerToken);
        await DeleteAsync($"/api/shares/{share.Id}");

        AuthenticateWith(HouseholdToken);
        await PostNoContentAsync(url, NewCarEntry(car.Id!, 1), HttpStatusCode.NotFound);
        await PutAsync($"{url}/{entry.Id}", entry, HttpStatusCode.NotFound);
    }

    [Fact]
    public async Task Writes_TakeTheParentFromTheRoute_NeverFromTheBody()
    {
        AuthenticateWith(_ownerToken);
        var car = await CreateAsync("/api/cars", NewCar());
        var otherCar = await CreateAsync("/api/cars", NewCar());
        var otherEntry = await CreateAsync("/api/car-history", NewCarEntry(otherCar.Id!, 40));
        var share = await ShareAsync([ShareCategory.Cars], [ShareCategory.Cars]);
        CleanUpAsOwner();

        AuthenticateWith(HouseholdToken);
        var url = $"/api/shared-with-me/{share.Id}/cars";
        var spoofed = NewCarEntry(otherCar.Id!, 10);
        // an id in the body must not choose the new document's
        spoofed.Id = otherEntry.Id;
        var added = await PostAsync($"{url}/{car.Id}/history", spoofed);
        added.CarId.Should().Be(car.Id);
        added.Id.Should().NotBe(otherEntry.Id);

        added.CarId = otherCar.Id!;
        await PutAsync($"{url}/{car.Id}/history/{added.Id}", added);
        (await GetAsync<SharedDetailDto<CarDto, CarHistoryDto, CarMetricsDto>>($"{url}/{car.Id}")).Children.Should().ContainSingle();

        // an entry is only reachable through its own car, and a car only through its owner's grant
        await PutAsync($"{url}/{car.Id}/history/{otherEntry.Id}", otherEntry, HttpStatusCode.NotFound);
        await PutAsync($"{url}/{car.Id}/history/not-an-id", otherEntry, HttpStatusCode.NotFound);
        var ownCar = await CreateAsync("/api/cars", NewCar());
        await PostNoContentAsync($"{url}/{ownCar.Id}/history", NewCarEntry(ownCar.Id!, 1), HttpStatusCode.NotFound);
    }

    [Theory]
    [InlineData(ShareCategory.Health, ShareCategory.Health)]
    [InlineData(ShareCategory.Movies, ShareCategory.Movies)]
    [InlineData(ShareCategory.Cars, ShareCategory.Houses)]
    public async Task Create_RefusesAnEditableCategory_WithNoSharedJournal(ShareCategory included, ShareCategory editable)
    {
        AuthenticateWith(_ownerToken);
        await PostNoContentAsync("/api/shares", new CreateShareRequestDto
        {
            RecipientEmail = _memberEmail,
            IncludedCategories = [included],
            EditableCategories = [editable]
        }, HttpStatusCode.BadRequest);
    }

    private async Task<ShareDto> ShareAsync(List<ShareCategory> included, List<ShareCategory> editable)
    {
        var share = await PostAsync<CreateShareRequestDto, ShareDto>("/api/shares", new CreateShareRequestDto
        {
            RecipientEmail = _memberEmail,
            IncludedCategories = included,
            EditableCategories = editable
        });
        TrackResource("/api/shares", share.Id);
        return share;
    }

    /// <summary>
    /// Restores the owner's identity before the tracked deletions, which run as whoever signed in last.
    /// Cleanups run last registered first, so it comes after everything the owner created, and deleting a parent removes the member's entries with it.
    /// </summary>
    private void CleanUpAsOwner() => TrackCleanup(() =>
    {
        AuthenticateWith(_ownerToken);
        return Task.CompletedTask;
    });

    private static string NewEmail() => $"household-{Guid.NewGuid():N}@keeptrack.test";

    private static string MemberToken(string email) => TestAuthentication.IssueLocalToken(email, "member");

    private static CarDto NewCar() => new() { Name = $"Household {Guid.NewGuid():N}", EnergyType = CarEnergyType.Combustion };

    private static CarHistoryDto NewCarEntry(string carId, double cost) => new()
    {
        CarId = carId,
        HistoryDate = new DateTime(2026, 1, 15, 0, 0, 0, DateTimeKind.Utc),
        EventType = CarHistoryType.Maintenance,
        Cost = cost
    };
}
