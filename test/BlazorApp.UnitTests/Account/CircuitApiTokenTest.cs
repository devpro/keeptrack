using System;
using AwesomeAssertions;
using Keeptrack.BlazorApp.Components.Account;
using Keeptrack.Common.Hosting.Authentication;
using Xunit;

namespace Keeptrack.BlazorApp.UnitTests.Account;

[Trait("Category", "UnitTests")]
public class CircuitApiTokenTest
{
    private const string User = "ada@example.com";

    private readonly CircuitApiToken _token = new();

    [Fact]
    public void TryRenew_WithATokenOfTheSameUser_AdoptsIt()
    {
        var renewed = TokenOf(User);

        _token.TryRenew(renewed, User).Should().BeTrue();

        _token.Value.Should().Be(renewed);
    }

    [Fact]
    public void TryRenew_WithATokenOfAnotherUser_KeepsTheCurrentOne()
    {
        var current = TokenOf(User);
        _token.TryRenew(current, User);

        _token.TryRenew(TokenOf("eve@example.com"), User).Should().BeFalse();

        _token.Value.Should().Be(current);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not a token")]
    [InlineData("stale.api.token")]
    public void TryRenew_WithAnUnreadableToken_IsIgnored(string? token)
    {
        _token.TryRenew(token, User).Should().BeFalse();

        _token.Value.Should().BeNull();
    }

    [Fact]
    public void TryRenew_WithNoSignedInUser_IsIgnored()
    {
        _token.TryRenew(TokenOf(User), null).Should().BeFalse();

        _token.Value.Should().BeNull();
    }

    private static string TokenOf(string email) =>
        new LocalTokenIssuer(new LocalTokenSettings { SigningKey = LocalSigningKey.Generate(), Issuer = "tests", Audience = "tests" })
            .Issue(email, null, DateTimeOffset.UtcNow, TimeSpan.FromHours(1));
}
