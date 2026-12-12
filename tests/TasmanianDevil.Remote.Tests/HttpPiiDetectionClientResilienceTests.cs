using System.Net;
using System.Net.Http.Headers;
using TasmanianDevil.Remote;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Remote.Tests;

/// <summary>Retry, error classification and response validation of <see cref="HttpPiiDetectionClient"/>.</summary>
public class HttpPiiDetectionClientResilienceTests
{
    private const string SecretKey = "super-secret-api-key";
    private const string AnalyzedText = "Maximilian Testperson lives at 1 Synthetic Street";

    // ---- retry ----------------------------------------------------------------------------------

    [Fact]
    public async Task DetectAsync_ShouldRetryA429_AndSucceed_WaitingForRetryAfterSeconds()
    {
        var handler = new ScriptedHandler(
            ScriptedHandler.Status(HttpStatusCode.TooManyRequests, r => r.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(2))),
            ScriptedHandler.Json(HttpStatusCode.OK, """{ "entities": [ { "type": "PERSON", "start": 0, "end": 21, "score": 0.9 } ] }"""));
        var (client, delays) = BuildClient(handler);

        var result = await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        result.Should().ContainSingle().Which.Should().Be(new RemotePiiEntity("PERSON", 0, 21, 0.9));
        handler.Calls.Should().Be(2);
        handler.RequestBodies[1].Should().Be(handler.RequestBodies[0], "the retry re-sends the same request");
        delays.Should().Equal(TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task DetectAsync_ShouldHonourAnHttpDateRetryAfter()
    {
        var now = new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.Zero);
        var handler = new ScriptedHandler(
            ScriptedHandler.Status(HttpStatusCode.ServiceUnavailable, r => r.Headers.RetryAfter = new RetryConditionHeaderValue(now.AddSeconds(3))),
            ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler);
        client.TimeProvider = new FixedTimeProvider(now);

        await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        delays.Should().Equal(TimeSpan.FromSeconds(3));
    }

    [Fact]
    public async Task DetectAsync_ShouldNotWait_WhenTheRetryAfterDateIsInThePast()
    {
        var now = new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.Zero);
        var handler = new ScriptedHandler(
            ScriptedHandler.Status(HttpStatusCode.TooManyRequests, r => r.Headers.RetryAfter = new RetryConditionHeaderValue(now.AddMinutes(-5))),
            ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler);
        client.TimeProvider = new FixedTimeProvider(now);

        await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        delays.Should().Equal(TimeSpan.Zero);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DetectAsync_ShouldCapAHostileRetryAfter_AtMaxRetryDelay(bool asDate)
    {
        var now = new DateTimeOffset(2026, 12, 11, 10, 0, 0, TimeSpan.Zero);
        var retryAfter = asDate ? new RetryConditionHeaderValue(now.AddDays(1)) : new RetryConditionHeaderValue(TimeSpan.FromHours(1));
        var handler = new ScriptedHandler(
            ScriptedHandler.Status(HttpStatusCode.TooManyRequests, r => r.Headers.RetryAfter = retryAfter),
            ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler, maxRetryDelay: TimeSpan.FromSeconds(4));
        client.TimeProvider = new FixedTimeProvider(now);

        await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        delays.Should().Equal(TimeSpan.FromSeconds(4));
    }

    [Fact]
    public async Task DetectAsync_ShouldBackOffExponentially_WhenThereIsNoRetryAfter()
    {
        var handler = new ScriptedHandler(
            ScriptedHandler.Status(HttpStatusCode.InternalServerError),
            ScriptedHandler.Status(HttpStatusCode.BadGateway),
            ScriptedHandler.Status(HttpStatusCode.ServiceUnavailable),
            ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler, maxRetries: 3);

        await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        handler.Calls.Should().Be(4);
        delays.Should().Equal(TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2));
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task DetectAsync_ShouldGiveUpAfterMaxRetries_AndThrowATransientException(HttpStatusCode status)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var (client, delays) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<RemotePiiException>()).Which;
        exception.StatusCode.Should().Be(status);
        exception.IsTransient.Should().BeTrue();
        handler.Calls.Should().Be(3, "the default is two retries after the first attempt");
        delays.Should().HaveCount(2);
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    [InlineData(HttpStatusCode.UnprocessableEntity)]
    public async Task DetectAsync_ShouldNeverRetryA4xxOtherThan429(HttpStatusCode status)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(status), ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<RemotePiiException>()).Which;
        exception.StatusCode.Should().Be(status);
        exception.IsTransient.Should().BeFalse();
        handler.Calls.Should().Be(1);
        delays.Should().BeEmpty();
    }

    [Fact]
    public async Task DetectAsync_ShouldNotRetry_WhenMaxRetriesIsZero()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(HttpStatusCode.TooManyRequests), ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler, maxRetries: 0);

        var act = async () => await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        await act.Should().ThrowAsync<RemotePiiException>();
        handler.Calls.Should().Be(1);
        delays.Should().BeEmpty();
    }

    [Fact]
    public async Task DetectAsync_ShouldRetryATransportFailure_AndSucceed()
    {
        var handler = new ScriptedHandler(
            ScriptedHandler.Throw(new HttpRequestException("connection reset")),
            ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler);

        await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        handler.Calls.Should().Be(2);
        delays.Should().Equal(TimeSpan.FromMilliseconds(500));
    }

    [Fact]
    public async Task DetectAsync_ShouldRethrowTheTransportFailure_OnceRetriesAreExhausted()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Throw(new HttpRequestException("connection refused")));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        await act.Should().ThrowAsync<HttpRequestException>();
        handler.Calls.Should().Be(3);
    }

    [Fact]
    public async Task DetectAsync_ShouldNotRetry_AfterTheCallersTokenIsCanceled()
    {
        using var cts = new CancellationTokenSource();
        var handler = new ScriptedHandler(ScriptedHandler.Status(HttpStatusCode.TooManyRequests), ScriptedHandler.EmptySuccess());
        var (client, _) = BuildClient(handler);

        // the caller gives up while the client is waiting to retry
        client.DelayAsync = (_, ct) =>
        {
            cts.Cancel();
            ct.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        };

        var act = async () => await client.DetectAsync(AnalyzedText, "en", ["PERSON"], cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        handler.Calls.Should().Be(1);
    }

    [Theory]
    [InlineData(-1, 5)]
    [InlineData(2, -1)]
    public void Ctor_ShouldRejectInvalidRetryOptions(int maxRetries, int maxRetryDelaySeconds)
    {
        using var httpClient = new HttpClient();

        var act = () => new HttpPiiDetectionClient(httpClient, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = "https://detector.example.com/detect",
            MaxRetries = maxRetries,
            MaxRetryDelay = TimeSpan.FromSeconds(maxRetryDelaySeconds),
        });

        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Options_ShouldDefaultToABoundedRetryPolicy_AndFailClosed()
    {
        DefaultOptions.MaxRetries.Should().Be(2);
        DefaultOptions.MaxRetryDelay.Should().Be(TimeSpan.FromSeconds(5));
        DefaultOptions.FailOpen.Should().BeFalse();
    }

    // ---- error detail ---------------------------------------------------------------------------

    [Fact]
    public async Task DetectAsync_ShouldNotLeakTheKeyTheTextOrTheErrorBody_InTheException()
    {
        // a FastAPI-style validation error echoes the submitted input back in its body
        var handler = new ScriptedHandler(ScriptedHandler.Json(
            HttpStatusCode.UnprocessableEntity,
            $$"""{ "detail": [ { "msg": "value is not a valid list", "input": "{{AnalyzedText}}" } ] }"""));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<RemotePiiException>()).Which;
        exception.Message.Should().Be("The remote PII detector responded with HTTP 422.");
        exception.ToString().Should().NotContain(SecretKey).And.NotContain("Testperson").And.NotContain("valid list");
    }

    // ---- an HTTP 200 that is not an answer ------------------------------------------------------

    [Theory]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("""{ "error": "model not loaded" }""")]
    [InlineData("""{ "detail": "Unprocessable" }""")]
    [InlineData("""{ "entities": null }""")]
    [InlineData("""{ "entities": [ null ] }""")]
    [InlineData("""{ "entities": [ { "start": 0, "end": 4, "score": 0.9 } ] }""")]
    [InlineData("""{ "entities": "none" }""")]
    [InlineData("""{ "redactedText": "leaky Testperson" }""")]
    [InlineData("[]")]
    [InlineData("")]
    [InlineData("<html>gateway</html>")]
    [InlineData("""{ "entities": [ """)]
    public async Task DetectAsync_ShouldThrow_WhenA200DoesNotFollowTheContract(string body)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body));
        var (client, delays) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<RemotePiiException>()).Which;
        exception.IsTransient.Should().BeFalse();
        exception.StatusCode.Should().BeNull();
        exception.InnerException.Should().BeNull();
        exception.ToString().Should().NotContain("Testperson").And.NotContain("gateway").And.NotContain("model not loaded").And.NotContain(SecretKey);
        handler.Calls.Should().Be(1, "a malformed success response is not retried");
        delays.Should().BeEmpty();
    }

    [Fact]
    public async Task DetectAsync_ShouldReturnEmpty_OnlyForAnExplicitEmptyEntitiesArray()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, """{ "entities": [], "redactedText": null }"""));
        var (client, _) = BuildClient(handler);

        var result = await client.DetectAsync(AnalyzedText, "en", ["PERSON"]);

        result.Should().BeEmpty();
    }

    private static readonly RemotePiiOptions DefaultOptions = new() { SupportedEntities = [] };

    private static (HttpPiiDetectionClient Client, List<TimeSpan> Delays) BuildClient(
        ScriptedHandler handler, int? maxRetries = null, TimeSpan? maxRetryDelay = null)
    {
        var options = new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = "https://detector.example.com/detect",
            AuthHeaderName = "X-Api-Key",
            AuthHeaderValue = SecretKey,
            MaxRetries = maxRetries ?? DefaultOptions.MaxRetries,
            MaxRetryDelay = maxRetryDelay ?? DefaultOptions.MaxRetryDelay,
        };

        // record the waits instead of sleeping
        var delays = new List<TimeSpan>();
        var client = new HttpPiiDetectionClient(new HttpClient(handler), options)
        {
            DelayAsync = (wait, _) =>
            {
                delays.Add(wait);
                return Task.CompletedTask;
            },
        };

        return (client, delays);
    }
}
