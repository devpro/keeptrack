using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using AwesomeAssertions;
using Keeptrack.WebApi.ReferenceData;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Keeptrack.WebApi.UnitTests.ReferenceData;

/// <summary>
/// The failure log line is a contract: the integration suite's <c>AutomaticMatchFailureLog</c> reads its format prefix and its <c>Title</c> value
/// to tell a provider outage from a broken link.
/// </summary>
[Trait("Category", "UnitTests")]
public class BackgroundReferenceMatchTest
{
    private static readonly TimeSpan s_timeout = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task Start_RunsTheMatch_OnAServiceFromAScopeDisposedAfterIt()
    {
        using var provider = new ServiceCollection().AddScoped<ScopedService>().BuildServiceProvider();
        var matched = new TaskCompletionSource<ScopedService>(TaskCreationOptions.RunContinuationsAsynchronously);

        BackgroundReferenceMatch.Start<ScopedService>(provider.GetRequiredService<IServiceScopeFactory>(), new RecordingLogger(), "album", "Kind of Blue", service =>
        {
            matched.SetResult(service);
            return Task.CompletedTask;
        });

        var service = await matched.Task.WaitAsync(s_timeout, TestContext.Current.CancellationToken);
        Func<Task> disposal = () => service.Disposed.Task;
        await disposal.Should().CompleteWithinAsync(s_timeout);
    }

    [Fact]
    public async Task Start_LogsAWarningWithTheTitle_WhenTheMatchThrows()
    {
        using var provider = new ServiceCollection().AddScoped<ScopedService>().BuildServiceProvider();
        var logger = new RecordingLogger();
        var failure = new InvalidOperationException("provider down");

        BackgroundReferenceMatch.Start<ScopedService>(provider.GetRequiredService<IServiceScopeFactory>(), logger, "album", "Kind of Blue", _ => throw failure);

        var entry = await logger.Logged.Task.WaitAsync(s_timeout, TestContext.Current.CancellationToken);
        entry.Level.Should().Be(LogLevel.Warning);
        entry.Exception.Should().BeSameAs(failure);
        entry.Values["{OriginalFormat}"].Should().BeOfType<string>().Which.Should().StartWith("Background reference-data match failed");
        entry.Values["Title"].Should().Be("Kind of Blue");
        entry.Values["ItemType"].Should().Be("album");
    }

    private sealed class ScopedService : IDisposable
    {
        public TaskCompletionSource Disposed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public void Dispose() => Disposed.TrySetResult();
    }

    private sealed record LogEntry(LogLevel Level, Exception? Exception, Dictionary<string, object?> Values);

    private sealed class RecordingLogger : ILogger
    {
        public TaskCompletionSource<LogEntry> Logged { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            var values = state is IReadOnlyList<KeyValuePair<string, object?>> pairs ? pairs.ToDictionary(p => p.Key, p => p.Value) : [];
            Logged.TrySetResult(new LogEntry(logLevel, exception, values));
        }
    }
}
