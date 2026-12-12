using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using TasmanianDevil.Azure;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Azure.Tests;

/// <summary>Retry, error classification and response validation of <see cref="AzurePiiClient"/>.</summary>
public class AzurePiiResilienceTests
{
    private const string SecretKey = "super-secret-subscription-key";
    private const string AnalyzedText = "Maximilian Testperson lives at 1 Synthetic Street";

    // the body the live service returns for a wrong key or a resource that does not serve Language
    private const string Real401Body =
        """{"error":{"code":"401","message":"Access denied due to invalid subscription key or wrong API endpoint. Make sure to provide a valid key for an active subscription and use a correct regional API endpoint for your resource."}}""";

    // ---- retry ----------------------------------------------------------------------------------

    [Fact]
    public async Task DetectAsync_ShouldRetryA429_AndSucceed_WaitingForRetryAfterSeconds()
    {
        var handler = new ScriptedHandler(
            ScriptedHandler.Status(HttpStatusCode.TooManyRequests, r => r.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(2))),
            ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler);

        var result = await client.DetectAsync(AnalyzedText, "en");

        result.Entities.Should().BeEmpty();
        handler.Calls.Should().Be(2);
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

        await client.DetectAsync(AnalyzedText, "en");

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

        await client.DetectAsync(AnalyzedText, "en");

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

        await client.DetectAsync(AnalyzedText, "en");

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

        await client.DetectAsync(AnalyzedText, "en");

        handler.Calls.Should().Be(4);
        delays.Should().Equal(TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2));
    }

    [Fact]
    public async Task DetectAsync_ShouldCapTheExponentialBackoff_AtMaxRetryDelay()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(HttpStatusCode.InternalServerError));
        var (client, delays) = BuildClient(handler, maxRetries: 6, maxRetryDelay: TimeSpan.FromSeconds(1));

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        await act.Should().ThrowAsync<AzurePiiException>();
        delays.Should().HaveCount(6).And.OnlyContain(d => d <= TimeSpan.FromSeconds(1));
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task DetectAsync_ShouldGiveUpAfterMaxRetries_AndThrowATransientException(HttpStatusCode status)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var (client, delays) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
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
    [InlineData(HttpStatusCode.RequestTimeout)]
    public async Task DetectAsync_ShouldNeverRetryA4xxOtherThan429(HttpStatusCode status)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(status), ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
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

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        await act.Should().ThrowAsync<AzurePiiException>();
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

        await client.DetectAsync(AnalyzedText, "en");

        handler.Calls.Should().Be(2);
        delays.Should().Equal(TimeSpan.FromMilliseconds(500));
    }

    [Fact]
    public async Task DetectAsync_ShouldRethrowTheTransportFailure_OnceRetriesAreExhausted()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Throw(new HttpRequestException("connection refused")));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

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

        var act = async () => await client.DetectAsync(AnalyzedText, "en", cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
        handler.Calls.Should().Be(1);
    }

    [Fact]
    public async Task DetectAsync_ShouldNotRetryATransportFailure_WhenTheCallersTokenIsAlreadyCanceled()
    {
        using var cts = new CancellationTokenSource();
        var handler = new ScriptedHandler(
            () =>
            {
                cts.Cancel();
                throw new HttpRequestException("connection reset");
            },
            ScriptedHandler.EmptySuccess());
        var (client, delays) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en", cts.Token);

        // HttpClient itself reports a failure under a canceled token as a cancellation
        await act.Should().ThrowAsync<OperationCanceledException>();
        handler.Calls.Should().Be(1);
        delays.Should().BeEmpty();
    }

    [Fact]
    public async Task DetectAsync_ShouldPassTheCallersTokenToTheRetryWait()
    {
        using var cts = new CancellationTokenSource();
        var handler = new ScriptedHandler(ScriptedHandler.Status(HttpStatusCode.TooManyRequests), ScriptedHandler.EmptySuccess());
        var (client, _) = BuildClient(handler);
        CancellationToken observed = default;
        client.DelayAsync = (_, ct) =>
        {
            observed = ct;
            return Task.CompletedTask;
        };

        await client.DetectAsync(AnalyzedText, "en", cts.Token);

        observed.Should().Be(cts.Token);
    }

    [Theory]
    [InlineData(-1, 5)]
    [InlineData(2, -1)]
    public void Ctor_ShouldRejectInvalidRetryOptions(int maxRetries, int maxRetryDelaySeconds)
    {
        using var httpClient = new HttpClient();

        var act = () => new AzurePiiClient(httpClient, new AzurePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            MaxRetries = maxRetries,
            MaxRetryDelay = TimeSpan.FromSeconds(maxRetryDelaySeconds),
        });

        act.Should().Throw<ArgumentException>();
    }

    // ---- error detail ---------------------------------------------------------------------------

    [Fact]
    public async Task DetectAsync_ShouldSurfaceTheServiceCodeAndStatus_ForA401_WithoutLeakingTheKeyTheTextOrTheBody()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.Unauthorized, Real401Body));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.StatusCode.Should().Be(HttpStatusCode.Unauthorized);
        exception.Code.Should().Be("401");
        exception.OuterCode.Should().Be("401");

        // status and codes only: the service's free-text message is body text and stays out
        exception.Message.Should().Be("Azure AI Language request failed with HTTP 401 (401).");
        exception.ToString().Should().NotContain(SecretKey).And.NotContain("Testperson").And.NotContain("Synthetic Street").And.NotContain("Access denied");
    }

    [Fact]
    public async Task DetectAsync_ShouldStillThrow_WhenTheErrorBodyIsNotJson()
    {
        var handler = new ScriptedHandler(() => new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            Content = new StringContent($"<html>forbidden: {AnalyzedText}</html>"),
        });
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.StatusCode.Should().Be(HttpStatusCode.Forbidden);
        exception.Code.Should().BeNull();
        exception.Message.Should().Be("Azure AI Language request failed with HTTP 403.");
    }

    [Fact]
    public async Task DetectAsync_ShouldSurfaceTheInnermostAndTheOuterErrorCode_OfADocumentError()
    {
        // the shape the service documents for a per-document failure: a generic outer code, the
        // specific reason in innererror
        const string body = """
            {
                "kind": "PiiEntityRecognitionResults",
                "results": {
                    "documents": [],
                    "errors": [
                        {
                            "id": "1",
                            "error": {
                                "code": "InvalidArgument",
                                "message": "Invalid Language Code.",
                                "innererror": {
                                    "code": "UnsupportedLanguageCode",
                                    "message": "Invalid language code. Supported languages: de,en,es,fr."
                                }
                            }
                        }
                    ],
                    "modelVersion": "2025-01-01"
                }
            }
            """;
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "xx");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().Be("UnsupportedLanguageCode");
        exception.OuterCode.Should().Be("InvalidArgument");
        exception.Message.Should().Be("Azure AI Language rejected a document (InvalidArgument > UnsupportedLanguageCode).");
        exception.StatusCode.Should().BeNull();
        exception.IsTransient.Should().BeFalse();
    }

    [Theory]
    [InlineData("""{ "code": "InvalidArgument", "message": "outer" }""", "InvalidArgument", "(InvalidArgument).")]
    [InlineData("""{ "code": "InvalidArgument", "message": "outer", "innererror": { "code": "InvalidDocument" } }""", "InvalidDocument", "(InvalidArgument > InvalidDocument).")]
    [InlineData("""{ "code": "InvalidArgument", "message": "outer", "innererror": { "message": "no code here" } }""", "InvalidArgument", "(InvalidArgument).")]
    [InlineData("""{ "code": "InvalidArgument", "message": "outer", "innererror": { "code": "A", "message": "a", "innererror": { "code": "B", "message": "b" } } }""", "B", "(InvalidArgument > B).")]
    public async Task DetectAsync_ShouldFallBackLevelByLevel_WhenInnerErrorIsPartial(string error, string expectedCode, string expectedEnding)
    {
        var body = $$"""{ "results": { "documents": [], "errors": [ { "id": "1", "error": {{error}} } ] } }""";
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().Be(expectedCode);
        exception.OuterCode.Should().Be("InvalidArgument");
        exception.Message.Should().EndWith(expectedEnding);
    }

    // ---- an HTTP 200 that is not an answer ------------------------------------------------------

    [Theory]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("""{ "results": null }""")]
    [InlineData("""{ "results": { "documents": [], "errors": [] } }""")]
    [InlineData("""{ "results": { "documents": null, "errors": null } }""")]
    [InlineData("""{ "results": { "documents": [ null ] } }""")]
    [InlineData("""{ "results": { "documents": [ { "id": "2", "entities": [] } ] } }""")]
    [InlineData("""{ "results": { "documents": [ { "entities": [] } ] } }""")]
    [InlineData("""{ "results": { "documents": [ { "id": "1", "entities": [ null ] } ] } }""")]
    [InlineData("""{ "results": { "documents": [ { "id": "1", "entities": [ { "offset": 0, "length": 4 } ] } ] } }""")]
    [InlineData("""{ "error": { "code": "InternalServerError", "message": "model not loaded" } }""")]
    [InlineData("""{ "error": { "code": "x" }, "results": { "documents": [ { "id": "1", "entities": [] } ] } }""")]
    [InlineData("")]
    [InlineData("<html>gateway</html>")]
    [InlineData("""{ "results": { "documents": [ { "id": "1", "entities": [] } ] }""")]
    public async Task DetectAsync_ShouldThrow_WhenA200DoesNotCarryAResultForTheSubmittedDocument(string body)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body));
        var (client, delays) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.IsTransient.Should().BeFalse();
        exception.InnerException.Should().BeNull();
        exception.ToString().Should().NotContain("Testperson").And.NotContain("gateway").And.NotContain(SecretKey);
        handler.Calls.Should().Be(1, "a malformed success response is not retried");
        delays.Should().BeEmpty();
    }
    // a span that does not fit the submitted document means the answer does not describe that
    // document; dropping the entity would hide a detection, so the call fails
    [Theory]
    [InlineData(2, 2147483647)]
    [InlineData(2147483647, 2147483647)]
    [InlineData(-1, 3)]
    [InlineData(0, 0)]
    public async Task DetectAsync_ShouldThrow_WhenAnEntitySpanDoesNotFitTheDocument(int offset, int length)
    {
        var body = $$"""
            { "results": { "documents": [ { "id": "1", "entities": [
                { "text": "Maximilian", "category": "Person", "offset": 0, "length": 10, "confidenceScore": 0.9 },
                { "text": "x", "category": "Person", "offset": {{offset.ToString(CultureInfo.InvariantCulture)}}, "length": {{length.ToString(CultureInfo.InvariantCulture)}}, "confidenceScore": 0.9 }
            ] } ] } }
            """;
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        await act.Should().ThrowAsync<AzurePiiException>();
    }

    [Theory]
    [InlineData("""{ "results": { "documents": [ { "id": "1" } ] } }""")]
    [InlineData("""{ "results": { "documents": [ { "id": "1", "entities": null } ] } }""")]
    [InlineData("""{ "results": { "documents": [ { "id": "1", "entities": [ { "text": "x", "category": null, "offset": 0, "length": 1, "confidenceScore": 0.9 } ] } ] } }""")]
    [InlineData("""{ "results": { "documents": [ { "id": "1", "entities": [ { "text": "x", "offset": 0, "length": 1, "confidenceScore": 0.9 } ] } ] } }""")]
    public async Task DetectAsync_ShouldThrowAzurePiiException_WhenADocumentResultIsMalformed(string body)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body));
        var (client, _) = BuildClient(handler);

        var act = async () => await client.DetectAsync(AnalyzedText, "en");

        await act.Should().ThrowAsync<AzurePiiException>();
    }

    private static (AzurePiiClient Client, List<TimeSpan> Delays) BuildClient(
        ScriptedHandler handler, int? maxRetries = null, TimeSpan? maxRetryDelay = null)
    {
        var options = new AzurePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = SecretKey,
            MaxRetries = maxRetries ?? DefaultOptions.MaxRetries,
            MaxRetryDelay = maxRetryDelay ?? DefaultOptions.MaxRetryDelay,
        };

        // record the waits instead of sleeping
        var delays = new List<TimeSpan>();
        var client = new AzurePiiClient(new HttpClient(handler), options)
        {
            DelayAsync = (wait, _) =>
            {
                delays.Add(wait);
                return Task.CompletedTask;
            },
        };

        return (client, delays);
    }

    // only read for its defaults, so the tests above exercise whatever the package ships with
    private static readonly AzurePiiOptions DefaultOptions = new() { SupportedEntities = [], Endpoint = "https://unused" };

    [Fact]
    public void Options_ShouldDefaultToABoundedRetryPolicy()
    {
        DefaultOptions.MaxRetries.Should().Be(2);
        DefaultOptions.MaxRetryDelay.Should().Be(TimeSpan.FromSeconds(5));
    }
}
