using System.Net;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Recognizers.Generic;
using TasmanianDevil.Remote;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Remote.Tests;

public class RemotePiiRecognizerTests
{
    [Fact]
    public void SupportedLanguage_ShouldOverride_OptionsSupportedLanguage_WhenProvided()
    {
        var recognizer = new RemotePiiRecognizer(
            new StubPiiDetectionClient([]),
            new RemotePiiOptions { SupportedEntities = ["PERSON"], SupportedLanguage = "en" },
            supportedLanguage: "de");

        recognizer.SupportedLanguage.Should().Be("de");
    }

    [Fact]
    public void SupportedLanguage_ShouldFallBackToOptions_WhenOverrideIsNull()
    {
        var recognizer = new RemotePiiRecognizer(
            new StubPiiDetectionClient([]),
            new RemotePiiOptions { SupportedEntities = ["PERSON"], SupportedLanguage = "fr" });

        recognizer.SupportedLanguage.Should().Be("fr");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldMapRemoteEntities_ToRecognizerResults()
    {
        var client = new StubPiiDetectionClient(
            [new RemotePiiEntity("PERSON", 8, 12, 0.95)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        var results = await recognizer.AnalyzeAsync("call me John please", ["PERSON"]);

        results.Should().ContainSingle();
        results[0].EntityType.Should().Be("PERSON");
        results[0].Start.Should().Be(8);
        results[0].End.Should().Be(12);
        results[0].Score.Should().Be(0.95);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldRemapEntityType_ViaCategoryMap()
    {
        var client = new StubPiiDetectionClient([new RemotePiiEntity("NAME", 0, 4, 0.9)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            CategoryMap = new Dictionary<string, string> { ["NAME"] = "PERSON" },
        });

        var results = await recognizer.AnalyzeAsync("John said hi", ["PERSON"]);

        results.Should().ContainSingle(r => r.EntityType == "PERSON");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrow_WhenTheRemoteReturnsOffsetsThatDoNotFitTheText()
    {
        // silently dropping the entity would hide a detection; even fail-open does not cover this
        var client = new StubPiiDetectionClient([new RemotePiiEntity("PERSON", 100, 200, 0.9)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"], FailOpen = true });

        var act = async () => await recognizer.AnalyzeAsync("short text", ["PERSON"]);

        await act.Should().ThrowAsync<RemotePiiException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldDropEntityType_NotAmongTheRequestedEntities()
    {
        // the remote server declares (and is asked for) only PERSON, but misbehaves and also returns
        // an ADDRESS span - AnalyzerEngine trusts recognizers to only emit what was requested, so the
        // recognizer itself must drop anything outside that set
        var client = new StubPiiDetectionClient(
        [
            new RemotePiiEntity("PERSON", 0, 4, 0.9),
            new RemotePiiEntity("ADDRESS", 5, 15, 0.9),
        ]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON", "ADDRESS"] });

        var results = await recognizer.AnalyzeAsync("John 221B Baker", ["PERSON"]);

        results.Should().ContainSingle();
        results[0].EntityType.Should().Be("PERSON");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldClampScore_ToTheValidRange()
    {
        var client = new StubPiiDetectionClient([new RemotePiiEntity("PERSON", 0, 4, 1.5)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        var results = await recognizer.AnalyzeAsync("John said hi", ["PERSON"]);

        results.Should().ContainSingle();
        results[0].Score.Should().Be(EntityRecognizer.MaxScore);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldOnlyRequestSupportedEntities_FromTheClient()
    {
        var client = new StubPiiDetectionClient([]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        await recognizer.AnalyzeAsync("text", ["PERSON", "CREDIT_CARD"]);

        client.LastRequestedEntities.Should().BeEquivalentTo(["PERSON"]);
    }

    // ---- fail-closed by default -----------------------------------------------------------------

    public static TheoryData<Exception> AnyClientFailure => new()
    {
        new InvalidOperationException("remote is down"),
        new HttpRequestException("connection refused"),
        new HttpRequestException("unauthorized", null, HttpStatusCode.Unauthorized),
        new RemotePiiException("HTTP 503", HttpStatusCode.ServiceUnavailable, isTransient: true),
        new TimeoutException("too slow"),
    };

    [Theory]
    [MemberData(nameof(AnyClientFailure))]
    public async Task AnalyzeAsync_ShouldPropagateEveryClientFailure_ByDefault(Exception failure)
    {
        var client = new StubPiiDetectionClient(throwing: failure);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        (await act.Should().ThrowAsync<Exception>()).Which.Should().BeSameAs(failure);
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, 1)]
    [InlineData(HttpStatusCode.TooManyRequests, 3)]
    [InlineData(HttpStatusCode.InternalServerError, 3)]
    public async Task AnalyzeAsync_ShouldThrowByDefault_OnAnErrorStatus_OverHttp(HttpStatusCode status, int expectedRequests)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var recognizer = BuildHttpRecognizer(handler);

        var act = async () => await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        (await act.Should().ThrowAsync<RemotePiiException>()).Which.StatusCode.Should().Be(status);
        handler.Calls.Should().Be(expectedRequests);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("""{ "error": "model not loaded" }""")]
    [InlineData("""{ "detail": "Unprocessable" }""")]
    public async Task AnalyzeAsync_ShouldThrow_WhenA200DoesNotFollowTheContract_WhateverFailOpenSays(string body)
    {
        foreach (var failOpen in new[] { false, true })
        {
            var recognizer = BuildHttpRecognizer(new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body)), failOpen);

            var act = async () => await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

            await act.Should().ThrowAsync<RemotePiiException>();
        }
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrowTimeoutException_NotCancellation_WhenTheInternalTimeoutFires()
    {
        var client = new StubPiiDetectionClient(delay: TimeSpan.FromSeconds(30));
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Timeout = TimeSpan.FromMilliseconds(50),
        });

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<TimeoutException>()).Which;
        exception.Message.Should().Contain("timeout");
        exception.InnerException.Should().BeAssignableTo<OperationCanceledException>();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnalyzeAsync_ShouldPropagateCancellation_WhenCallerTokenIsCanceled(bool failOpen)
    {
        Exception? observed = null;
        var client = new StubPiiDetectionClient(delay: TimeSpan.FromSeconds(30));
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            FailOpen = failOpen,
            OnError = ex => observed = ex,
        });
        using var cts = new CancellationTokenSource();

        var task = recognizer.AnalyzeAsync("text", ["PERSON"], cts.Token).AsTask();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        observed.Should().BeNull();
    }

    // ---- blank input ----------------------------------------------------------------------------

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(" \t\r\n ")]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WithoutCallingTheClient_ForBlankText(string? text)
    {
        // a throwing client proves the point: had it been called, fail-closed would have thrown
        var client = new StubPiiDetectionClient(throwing: new InvalidOperationException("must not be called"));
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        var results = await recognizer.AnalyzeAsync(text!, ["PERSON"]);

        results.Should().BeEmpty();
        client.Calls.Should().Be(0);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldMakeNoHttpCall_ForBlankText()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(HttpStatusCode.InternalServerError));
        var recognizer = BuildHttpRecognizer(handler);

        (await recognizer.AnalyzeAsync("  \n ", ["PERSON"])).Should().BeEmpty();

        handler.Calls.Should().Be(0);
    }

    // ---- fail-open: an explicit opt-in, for transient conditions only ---------------------------

    public static TheoryData<Exception> TransientClientFailure => new()
    {
        new HttpRequestException("connection refused"),
        new HttpRequestException("throttled", null, HttpStatusCode.TooManyRequests),
        new HttpRequestException("bad gateway", null, HttpStatusCode.BadGateway),
        new RemotePiiException("HTTP 503", HttpStatusCode.ServiceUnavailable, isTransient: true),
        new TimeoutException("too slow"),
    };

    [Theory]
    [MemberData(nameof(TransientClientFailure))]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WhenFailOpenAndTheFailureIsTransient(Exception failure)
    {
        var client = new StubPiiDetectionClient(throwing: failure);
        Exception? observed = null;
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            FailOpen = true,
            OnError = ex => observed = ex,
        });

        var results = await recognizer.AnalyzeAsync("text", ["PERSON"]);

        results.Should().BeEmpty();
        observed.Should().BeSameAs(failure);
    }

    public static TheoryData<Exception> NonTransientClientFailure => new()
    {
        new InvalidOperationException("bug"),
        new HttpRequestException("bad request", null, HttpStatusCode.BadRequest),
        new HttpRequestException("unauthorized", null, HttpStatusCode.Unauthorized),
        new HttpRequestException("forbidden", null, HttpStatusCode.Forbidden),
        new HttpRequestException("not found", null, HttpStatusCode.NotFound),
        new RemotePiiException("HTTP 401", HttpStatusCode.Unauthorized, isTransient: false),
        new RemotePiiException("no entities property"),
        new System.Text.Json.JsonException("malformed"),
    };

    [Theory]
    [MemberData(nameof(NonTransientClientFailure))]
    public async Task AnalyzeAsync_ShouldThrow_EvenWhenFailOpen_WhenTheFailureIsNotTransient(Exception failure)
    {
        var client = new StubPiiDetectionClient(throwing: failure);
        Exception? observed = null;
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            FailOpen = true,
            OnError = ex => observed = ex,
        });

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        (await act.Should().ThrowAsync<Exception>()).Which.Should().BeSameAs(failure);
        observed.Should().BeNull("OnError is only for failures that were swallowed");
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task AnalyzeAsync_ShouldThrow_EvenWhenFailOpen_OnAConfigurationError_OverHttp(HttpStatusCode status)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var recognizer = BuildHttpRecognizer(handler, failOpen: true);

        var act = async () => await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        (await act.Should().ThrowAsync<RemotePiiException>()).Which.StatusCode.Should().Be(status);
        handler.Calls.Should().Be(1);
    }

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WhenFailOpen_AndATransientStatusOutlastsTheRetries_OverHttp(HttpStatusCode status)
    {
        Exception? observed = null;
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var recognizer = BuildHttpRecognizer(handler, failOpen: true, onError: ex => observed = ex);

        var results = await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        results.Should().BeEmpty();
        handler.Calls.Should().Be(3);
        observed.Should().BeOfType<RemotePiiException>().Which.StatusCode.Should().Be(status);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WhenFailOpenAndClientExceedsTimeout()
    {
        Exception? observed = null;
        var client = new StubPiiDetectionClient(delay: TimeSpan.FromSeconds(30));
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Timeout = TimeSpan.FromMilliseconds(50),
            FailOpen = true,
            OnError = ex => observed = ex,
        });

        var results = await recognizer.AnalyzeAsync("text", ["PERSON"]);

        results.Should().BeEmpty();
        observed.Should().BeOfType<TimeoutException>();
    }

    private static RemotePiiRecognizer BuildHttpRecognizer(ScriptedHandler handler, bool? failOpen = null, Action<Exception>? onError = null)
    {
        // failOpen is only set when a test asks for it, so everything else runs on the shipped default
        var options = new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = "https://detector.example.com/detect",
            FailOpen = failOpen ?? new RemotePiiOptions { SupportedEntities = [] }.FailOpen,
            OnError = onError,
        };

        // retries are exercised for real, but without sleeping between them
        var client = new HttpPiiDetectionClient(new HttpClient(handler), options) { DelayAsync = (_, _) => Task.CompletedTask };
        return new RemotePiiRecognizer(client, options);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldTakeWireOffsetsAsUtf16CodeUnits_AfterASurrogatePair()
    {
        // the emoji is one code point but two UTF-16 code units, so the two ways of counting differ
        // from there on: "John Smith" is at 14..24 in code units and at 13..23 in code points. The
        // offsets are spelled out as the detector would send them, not computed from the text, and
        // go through the real HTTP client, so the test fails if either side converts them.
        const string text = "hi \uD83D\uDE00 this is John Smith";
        var handler = new ScriptedHandler(ScriptedHandler.Json(
            HttpStatusCode.OK, """{ "entities": [ { "type": "PERSON", "start": 14, "end": 24, "score": 0.9 } ] }"""));
        var recognizer = BuildHttpRecognizer(handler);

        var results = await recognizer.AnalyzeAsync(text, ["PERSON"]);

        results.Should().ContainSingle();
        (results[0].Start, results[0].End).Should().Be((14, 24));
        text[results[0].Start..results[0].End].Should().Be("John Smith");
        text[13..23].Should().NotBe("John Smith", "code point offsets would be one short after the emoji");

        // and the detector was sent the text it is indexing into, emoji intact
        using var request = System.Text.Json.JsonDocument.Parse(handler.RequestBodies.Should().ContainSingle().Subject);
        request.RootElement.GetProperty("text").GetString().Should().Be(text);
    }

    [Fact]
    public async Task Analyze_ShouldReturnEmpty_BecauseTheRecognizerIsAsyncOnly()
    {
        var client = new StubPiiDetectionClient([new RemotePiiEntity("PERSON", 0, 4, 0.9)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        recognizer.Analyze("John said hi", ["PERSON"]).Should().BeEmpty();
        recognizer.RequiresAsync.Should().BeTrue();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldMergeThroughAnalyzerEngine_WithOverlapResolutionAgainstLocalRecognizers()
    {
        // the remote spans really overlap what the local e-mail recognizer finds:
        //  - a PERSON on the local part of the address: another entity type, so both survive analysis;
        //  - an EMAIL_ADDRESS on only the tail of the address, with a lower score: the same type and
        //    contained in the local match, so it is dropped as a duplicate;
        //  - a PERSON elsewhere, overlapping nothing, as the control.
        const string text = "email John Smith at john.smith@example.com";
        const string email = "john.smith@example.com";
        var personStart = text.IndexOf("John Smith", StringComparison.Ordinal);
        var emailStart = text.IndexOf(email, StringComparison.Ordinal);
        var client = new StubPiiDetectionClient(
        [
            new RemotePiiEntity("PERSON", personStart, personStart + "John Smith".Length, 0.9),
            new RemotePiiEntity("PERSON", emailStart, emailStart + "john.smith".Length, 0.6),
            new RemotePiiEntity("EMAIL_ADDRESS", emailStart + "john.".Length, emailStart + email.Length, 0.4),
        ]);
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON", "EMAIL_ADDRESS"] };

        var analyzer = new AnalyzerEngine(
            new RecognizerRegistry([new EmailRecognizer(), new RemotePiiRecognizer(client, options)]), defaultScoreThreshold: 0);
        var results = await analyzer.AnalyzeAsync(text);

        results.Where(r => r.EntityType == "EMAIL_ADDRESS").Select(r => (r.Start, r.End))
            .Should().Equal((emailStart, emailStart + email.Length));
        results.Where(r => r.EntityType == "PERSON").Select(r => (r.Start, r.End))
            .Should().BeEquivalentTo([(personStart, personStart + "John Smith".Length), (emailStart, emailStart + "john.smith".Length)]);

        // and when the text is redacted, the overlapping detections become one replacement: nothing
        // of the address is left between or around them
        using var engine = new PiiEngine(extraRecognizers: [new RemotePiiRecognizer(client, options)]);
        (await engine.AnonymizeAsync(text)).Text.Should().Be("email <PERSON> at <EMAIL_ADDRESS>");
    }

    private sealed class StubPiiDetectionClient : IPiiDetectionClient
    {
        private readonly IReadOnlyList<RemotePiiEntity> _entities;
        private readonly Exception? _throwing;
        private readonly TimeSpan? _delay;

        public IReadOnlyList<string>? LastRequestedEntities { get; private set; }

        public int Calls { get; private set; }

        public StubPiiDetectionClient(IReadOnlyList<RemotePiiEntity>? entities = null, Exception? throwing = null, TimeSpan? delay = null)
        {
            _entities = entities ?? [];
            _throwing = throwing;
            _delay = delay;
        }

        public async ValueTask<IReadOnlyList<RemotePiiEntity>> DetectAsync(
            string text, string language, IReadOnlyList<string> entities, CancellationToken ct = default)
        {
            LastRequestedEntities = entities;
            Calls++;

            if (_delay is { } delay)
            {
                await Task.Delay(delay, ct).ConfigureAwait(false);
            }

            if (_throwing is not null)
            {
                throw _throwing;
            }

            return _entities;
        }
    }
}
