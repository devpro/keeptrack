using System;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Keeptrack.BlazorApp.Components.Account;
using Keeptrack.Common.Hosting.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Keeptrack.BlazorApp.UnitTests.Account;

[Trait("Category", "UnitTests")]
public class CircuitServicesHandlerTest
{
    private readonly IServiceProvider _services = new ServiceCollection().BuildServiceProvider();

    private readonly CircuitServicesAccessor _accessor = new();

    private readonly CircuitApiToken _apiToken = new();

    [Fact]
    public async Task InboundActivity_SeesTheCircuitServices_OnlyWhileItRuns()
    {
        IServiceProvider? seen = null;
        var activity = CreateHandler().CreateInboundActivityHandler(_ =>
        {
            seen = _accessor.Services;
            return Task.CompletedTask;
        });

        await activity(null!);

        seen.Should().BeSameAs(_services);
        _accessor.Services.Should().BeNull();
    }

    [Fact]
    public async Task ConnectionUp_DropsThePushedToken_SinceTheNewCookieCanBeNewer()
    {
        var issuer = new LocalTokenIssuer(new LocalTokenSettings { SigningKey = LocalSigningKey.Generate(), Issuer = "tests", Audience = "tests" });
        _apiToken.TryRenew(issuer.Issue("ada@example.com", null, DateTimeOffset.UtcNow, TimeSpan.FromHours(1)), "ada@example.com").Should().BeTrue();

        await CreateHandler().OnConnectionUpAsync(null!, CancellationToken.None);

        _apiToken.Value.Should().BeNull();
    }

    private CircuitServicesHandler CreateHandler() => new(_services, _accessor, _apiToken);
}
