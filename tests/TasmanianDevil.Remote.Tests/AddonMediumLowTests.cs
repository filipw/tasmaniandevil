using System.Net;
using System.Reflection;
using System.Text.Json;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Remote;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Remote.Tests;

/// <summary>
/// Regression tests for the medium and low review findings in the remote detector add-on: ownership
/// and disposal (ADDON-7), the category map on the request side (ADDON-8), timeouts (ADDON-11), spans
/// that cut a surrogate pair (ADDON-12), entities without a score (ADDON-13) and option validation
/// (ADDON-14).
/// </summary>
public class AddonMediumLowTests
{
    private const string Endpoint = "https://detector.example.com/detect";
    private const string Sentence = "Please call Maximilian Testperson tomorrow morning.";
    private const string Name = "Maximilian Testperson";

    private static readonly int NameStart = Sentence.IndexOf(Name, StringComparison.Ordinal);

    // ---- ADDON-7: ownership and disposal --------------------------------------------------------

    [Fact]
    public async Task Dispose_ShouldNotDisposeAClientTheRecognizerWasHanded()
    {
        var client = new StubClient([new RemotePiiEntity("PERSON", NameStart, NameStart + Name.Length, 0.9)]);
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON"] };
        var first = new RemotePiiRecognizer(client, options);
        var second = new RemotePiiRecognizer(client, options);

        first.Dispose();

        client.DisposeCalls.Should().Be(0, "the client belongs to whoever created it");
        (await second.AnalyzeAsync(Sentence, ["PERSON"])).Should().ContainSingle();
    }

    [Fact]
    public async Task Dispose_ShouldLeaveASharedHttpClientWorkingForTheOtherRecognizer()
    {
        var handler = new ScriptedHandler(ScriptedHandler.EmptySuccess());
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint };
        using var httpClient = new HttpClient(handler);
        using var client = new HttpPiiDetectionClient(httpClient, options);
        var first = new RemotePiiRecognizer(client, options);
        var second = new RemotePiiRecognizer(client, options);

        first.Dispose();

        (await second.AnalyzeAsync(Sentence, ["PERSON"])).Should().BeEmpty();
        handler.Calls.Should().Be(1);
    }

    [Fact]
    public async Task Dispose_ShouldDisposeTheClientTheRecognizerCreatedItself()
    {
        var recognizer = new RemotePiiRecognizer(new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint });
        var owned = PrivateField<IPiiDetectionClient>(recognizer, "_client");

        recognizer.Dispose();

        owned.Should().BeOfType<HttpPiiDetectionClient>();
        var act = async () => await owned.DetectAsync(Sentence, "en", ["PERSON"]);
        await act.Should().ThrowAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task Dispose_ShouldBeIdempotent_AndUseAfterwardsShouldThrow()
    {
        var client = new StubClient([]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        recognizer.Dispose();
        recognizer.Dispose();

        var analyzeAsync = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);
        var analyze = () => recognizer.Analyze(Sentence, ["PERSON"]);
        await analyzeAsync.Should().ThrowAsync<ObjectDisposedException>();
        analyze.Should().Throw<ObjectDisposedException>();
        client.Calls.Should().Be(0);
    }

    [Fact]
    public async Task UseAfterDispose_ShouldThrow_EvenForBlankTextAndEvenWhenFailOpen()
    {
        var recognizer = new RemotePiiRecognizer(new StubClient([]), new RemotePiiOptions { SupportedEntities = ["PERSON"], FailOpen = true });
        recognizer.Dispose();

        var act = async () => await recognizer.AnalyzeAsync("   ", ["PERSON"]);

        await act.Should().ThrowAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task HttpClient_Dispose_ShouldLeaveAnInjectedHttpClientAlone_AndBeIdempotent()
    {
        var handler = new DisposeTrackingHandler();
        using var httpClient = new HttpClient(handler);
        var client = new HttpPiiDetectionClient(httpClient, new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint });

        client.Dispose();
        client.Dispose();

        handler.Disposed.Should().BeFalse("the HttpClient was passed in and stays the caller's");
        var act = async () => await client.DetectAsync(Sentence, "en", ["PERSON"]);
        await act.Should().ThrowAsync<ObjectDisposedException>();
        handler.Calls.Should().Be(0);
    }

    [Fact]
    public void HttpClient_Dispose_ShouldDisposeTheHttpClientItCreated()
    {
        var client = new HttpPiiDetectionClient(new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint });
        var owned = PrivateField<HttpClient>(client, "_httpClient");

        client.Dispose();
        client.Dispose();

        // a disposed HttpClient refuses every further use
        var act = () => owned.Timeout = TimeSpan.FromSeconds(1);
        act.Should().Throw<ObjectDisposedException>();
    }

    // ---- ADDON-8: the category map applies to the request too -----------------------------------

    private static readonly Dictionary<string, string> DetectorVocabulary = new()
    {
        ["NAME"] = "PERSON",
        ["PER"] = "PERSON",
        ["LOC"] = "ADDRESS",
    };

    [Fact]
    public async Task AnalyzeAsync_ShouldAskTheDetectorForItsOwnNames_AndMapTheAnswerBack()
    {
        const string text = "Please call Maximilian Testperson or Erika Musterfrau at 1 Synthetic Street, or mail info@example.com.";
        var first = text.IndexOf("Maximilian Testperson", StringComparison.Ordinal);
        var second = text.IndexOf("Erika Musterfrau", StringComparison.Ordinal);
        var street = text.IndexOf("1 Synthetic Street", StringComparison.Ordinal);
        var mail = text.IndexOf("info@example.com", StringComparison.Ordinal);
        var client = new StubClient(
        [
            new RemotePiiEntity("NAME", first, first + "Maximilian Testperson".Length, 0.9),
            new RemotePiiEntity("PER", second, second + "Erika Musterfrau".Length, 0.8),
            new RemotePiiEntity("LOC", street, street + "1 Synthetic Street".Length, 0.9),
            new RemotePiiEntity("EMAIL_ADDRESS", mail, mail + "info@example.com".Length, 0.9),
        ]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON", "ADDRESS", "EMAIL_ADDRESS"],
            CategoryMap = DetectorVocabulary,
        });

        var results = await recognizer.AnalyzeAsync(text, ["PERSON", "EMAIL_ADDRESS", "CREDIT_CARD"]);

        // both detector names for PERSON, the unmapped type as itself, nothing for the unrequested
        // ADDRESS and nothing for the unsupported CREDIT_CARD
        client.LastRequestedEntities.Should().Equal("NAME", "PER", "EMAIL_ADDRESS");
        results.Select(r => (r.EntityType, Text: text[r.Start..r.End])).Should().Equal(
            ("PERSON", "Maximilian Testperson"),
            ("PERSON", "Erika Musterfrau"),
            ("EMAIL_ADDRESS", "info@example.com"));
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldAskForEveryDetectorName_WhenNoEntityIsNamed()
    {
        var client = new StubClient([]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON", "ADDRESS", "EMAIL_ADDRESS"],
            CategoryMap = DetectorVocabulary,
        });

        var results = await recognizer.AnalyzeAsync("The meeting was moved to room 12 on the third floor.", []);

        results.Should().BeEmpty();
        client.LastRequestedEntities.Should().Equal("NAME", "PER", "LOC", "EMAIL_ADDRESS");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldStillFilterTheAnswer_ByTheRequestedCanonicalTypes()
    {
        // only ADDRESS is requested: the detector is asked for LOC, and a NAME it returns anyway is dropped
        var client = new StubClient(
        [
            new RemotePiiEntity("NAME", NameStart, NameStart + Name.Length, 0.9),
            new RemotePiiEntity("LOC", 0, 6, 0.9),
        ]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON", "ADDRESS"],
            CategoryMap = DetectorVocabulary,
        });

        var results = await recognizer.AnalyzeAsync(Sentence, ["ADDRESS"]);

        client.LastRequestedEntities.Should().Equal("LOC");
        results.Should().ContainSingle().Which.EntityType.Should().Be("ADDRESS");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldPutTheDetectorNamesOnTheWire()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Json(
            HttpStatusCode.OK, """{ "entities": [ { "type": "NAME", "start": 12, "end": 33, "score": 0.9 } ] }"""));
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint, CategoryMap = DetectorVocabulary };
        using var recognizer = new RemotePiiRecognizer(new HttpPiiDetectionClient(new HttpClient(handler), options), options);

        var results = await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        using var request = JsonDocument.Parse(handler.RequestBodies.Should().ContainSingle().Subject);
        request.RootElement.GetProperty("entities").EnumerateArray().Select(e => e.GetString()).Should().Equal("NAME", "PER");
        results.Should().ContainSingle(r => r.EntityType == "PERSON" && Sentence.Substring(r.Start, r.End - r.Start) == Name);
    }

    [Fact]
    public void Ctor_ShouldRejectASupportedEntityTheCategoryMapMakesUnreachable()
    {
        // the detector's "PERSON" means NAME here, and nothing of the detector's means PERSON
        var act = () => new RemotePiiRecognizer(new StubClient([]), new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            CategoryMap = new Dictionary<string, string> { ["PERSON"] = "NAME" },
        });

        act.Should().Throw<ArgumentException>().WithMessage("*CategoryMap*");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldKeepATypeMappedToItself()
    {
        var client = new StubClient([new RemotePiiEntity("PERSON", NameStart, NameStart + Name.Length, 0.9)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            CategoryMap = new Dictionary<string, string> { ["PERSON"] = "PERSON" },
        });

        var results = await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        client.LastRequestedEntities.Should().Equal("PERSON");
        results.Should().ContainSingle();
    }

    // ---- ADDON-11: a timeout is a TimeoutException, never a cancellation ------------------------

    [Fact]
    public async Task AnalyzeAsync_ShouldThrowTimeoutException_WhenTheHttpClientsOwnTimeoutFires()
    {
        // the transport gives up before the recognizer's timeout does: HttpClient reports that as a
        // TaskCanceledException, which must not reach the caller as a cancellation either
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint, MaxRetries = 0 };
        using var httpClient = new HttpClient(new DisposeTrackingHandler(delay: TimeSpan.FromSeconds(30))) { Timeout = TimeSpan.FromMilliseconds(50) };
        using var client = new HttpPiiDetectionClient(httpClient, options);
        var recognizer = new RemotePiiRecognizer(client, options);

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<TimeoutException>()).Which;
        exception.Should().NotBeAssignableTo<OperationCanceledException>();
        exception.Message.Should().NotContain("Testperson");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldStayACancellation_WhenTheCallerCancels_EvenIfTheTimeoutIsShort()
    {
        var recognizer = new RemotePiiRecognizer(
            new StubClient([], delay: TimeSpan.FromSeconds(30)),
            new RemotePiiOptions { SupportedEntities = ["PERSON"], Timeout = TimeSpan.FromSeconds(20) });
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"], cts.Token);

        var exception = (await act.Should().ThrowAsync<OperationCanceledException>()).Which;
        exception.Should().NotBeAssignableTo<TimeoutException>();
    }

    // ---- ADDON-12: a span must not cut a surrogate pair -----------------------------------------

    // "Hi " + U+1F600 (two code units, at 3 and 4) + " Maximilian"
    private const string EmojiText = "Hi 😀 Maximilian";

    [Theory]
    [InlineData(4, 10)] // starts between the two halves
    [InlineData(0, 4)]  // ends between the two halves
    [InlineData(4, 5)]  // only the low half
    [InlineData(3, 4)]  // only the high half
    public async Task AnalyzeAsync_ShouldThrow_WhenASpanCutsASurrogatePair(int start, int end)
    {
        foreach (var failOpen in new[] { false, true })
        {
            var client = new StubClient(
            [
                new RemotePiiEntity("PERSON", 6, 16, 0.9),
                new RemotePiiEntity("PERSON", start, end, 0.9),
            ]);
            var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"], FailOpen = failOpen });

            var act = async () => await recognizer.AnalyzeAsync(EmojiText, ["PERSON"]);

            (await act.Should().ThrowAsync<RemotePiiException>()).Which.Message.Should().Contain("surrogate").And.NotContain("Maximilian");
        }
    }

    [Theory]
    [InlineData(3, 5)]  // exactly the emoji
    [InlineData(0, 5)]  // up to and including it
    [InlineData(3, 16)] // from it to the end
    [InlineData(6, 16)] // the name after it
    public async Task AnalyzeAsync_ShouldAcceptSpansThatKeepTheSurrogatePairWhole(int start, int end)
    {
        var client = new StubClient([new RemotePiiEntity("PERSON", start, end, 0.9)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        var results = await recognizer.AnalyzeAsync(EmojiText, ["PERSON"]);

        results.Should().ContainSingle().Which.Should().Match<RecognizerResult>(r => r.Start == start && r.End == end);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldAcceptASpanNextToAnUnpairedSurrogate()
    {
        // ill-formed text: a lone low surrogate has no other half to be cut from
        const string text = "ab\uDE00cd";
        var client = new StubClient([new RemotePiiEntity("PERSON", 2, 3, 0.9), new RemotePiiEntity("PERSON", 3, 5, 0.9)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] });

        (await recognizer.AnalyzeAsync(text, ["PERSON"])).Should().HaveCount(2);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldRejectCodePointOffsets_ThatLandInsideAPair_OverHttp()
    {
        // a detector that counts code points reports the emoji itself as 3..4
        var handler = new ScriptedHandler(ScriptedHandler.Json(
            HttpStatusCode.OK, """{ "entities": [ { "type": "PERSON", "start": 3, "end": 4, "score": 0.9 } ] }"""));
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint };
        using var recognizer = new RemotePiiRecognizer(new HttpPiiDetectionClient(new HttpClient(handler), options), options);

        var act = async () => await recognizer.AnalyzeAsync(EmojiText, ["PERSON"]);

        await act.Should().ThrowAsync<RemotePiiException>();
    }

    // ---- ADDON-13: an entity must carry every field, the score included -------------------------

    [Theory]
    [InlineData("""{ "type": "PERSON", "start": 12, "end": 33 }""")]
    [InlineData("""{ "type": "PERSON", "start": 12, "end": 33, "score": null }""")]
    [InlineData("""{ "type": "PERSON", "start": 12, "end": 33, "score": "high" }""")]
    [InlineData("""{ "type": "PERSON", "end": 33, "score": 0.9 }""")]
    [InlineData("""{ "type": "PERSON", "start": 12, "score": 0.9 }""")]
    [InlineData("""{ "type": "PERSON", "start": 12.5, "end": 33, "score": 0.9 }""")]
    public async Task AnalyzeAsync_ShouldThrow_WhenAnEntityLacksAField_WhateverFailOpenSays(string entity)
    {
        foreach (var failOpen in new[] { false, true })
        {
            var body = $$"""{ "entities": [ { "type": "PERSON", "start": 12, "end": 33, "score": 0.9 }, {{entity}} ] }""";
            var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body));
            var options = new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint, FailOpen = failOpen };
            using var recognizer = new RemotePiiRecognizer(new HttpPiiDetectionClient(new HttpClient(handler), options), options);

            var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

            var exception = (await act.Should().ThrowAsync<RemotePiiException>()).Which;
            exception.IsTransient.Should().BeFalse();
            exception.ToString().Should().NotContain("Testperson");
            handler.Calls.Should().Be(1);
        }
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldReturnTheEntity_WhenEveryFieldIsPresent()
    {
        var handler = new ScriptedHandler(ScriptedHandler.Json(
            HttpStatusCode.OK, """{ "entities": [ { "type": "PERSON", "start": 12, "end": 33, "score": 0.9 } ] }"""));
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint };
        using var recognizer = new RemotePiiRecognizer(new HttpPiiDetectionClient(new HttpClient(handler), options), options);

        var results = await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        results.Should().ContainSingle();
        Sentence[results[0].Start..results[0].End].Should().Be(Name);
        results[0].Score.Should().Be(0.9);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrow_WhenACustomClientReturnsANaNScore()
    {
        // Math.Clamp leaves NaN alone, and the engine drops a NaN score without a word
        var client = new StubClient([new RemotePiiEntity("PERSON", NameStart, NameStart + Name.Length, double.NaN)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"], FailOpen = true });

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        await act.Should().ThrowAsync<RemotePiiException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrow_WhenACustomClientReturnsNoList()
    {
        var recognizer = new RemotePiiRecognizer(new StubClient(entities: null), new RemotePiiOptions { SupportedEntities = ["PERSON"], FailOpen = true });

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        await act.Should().ThrowAsync<RemotePiiException>();
    }

    // ---- ADDON-14: arguments and options are validated up front ---------------------------------

    [Fact]
    public void Ctors_ShouldThrowArgumentNullException_ForNullArguments()
    {
        var options = new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint };
        using var httpClient = new HttpClient();

        FluentActions.Invoking(() => new RemotePiiRecognizer(new StubClient([]), null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new RemotePiiRecognizer((RemotePiiOptions)null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new RemotePiiRecognizer(null!, options)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("client");
        FluentActions.Invoking(() => new HttpPiiDetectionClient(null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new HttpPiiDetectionClient(httpClient, null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new HttpPiiDetectionClient(null!, options)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("httpClient");
    }

    public static TheoryData<TimeSpan> InvalidTimeouts => new()
    {
        TimeSpan.FromSeconds(-1),
        TimeSpan.FromMilliseconds(-2),
        TimeSpan.Zero,
        TimeSpan.FromDays(30),
        TimeSpan.MaxValue,
        TimeSpan.MinValue,
    };

    [Theory]
    [MemberData(nameof(InvalidTimeouts))]
    public void Ctor_ShouldThrowArgumentOutOfRangeException_ForATimeoutThatCouldNeverWork(TimeSpan timeout)
    {
        // used to be accepted and then thrown by CancelAfter on the first call, outside any handling
        var act = () => new RemotePiiRecognizer(new StubClient([]), new RemotePiiOptions { SupportedEntities = ["PERSON"], Timeout = timeout });

        act.Should().ThrowExactly<ArgumentOutOfRangeException>().WithMessage("*Timeout*");
    }

    [Fact]
    public async Task Ctor_ShouldAcceptAnInfiniteTimeout()
    {
        var client = new StubClient([new RemotePiiEntity("PERSON", NameStart, NameStart + Name.Length, 0.9)]);
        var recognizer = new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"], Timeout = Timeout.InfiniteTimeSpan });

        (await recognizer.AnalyzeAsync(Sentence, ["PERSON"])).Should().ContainSingle();
    }

    [Fact]
    public void Ctor_ShouldThrowArgumentException_ForOptionsThatCannotWork()
    {
        var client = new StubClient([]);

        FluentActions.Invoking(() => new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = null! }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*SupportedEntities*");
        FluentActions.Invoking(() => new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON", " "] }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*SupportedEntities*");
        FluentActions.Invoking(() => new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"], SupportedLanguage = null! }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*language*");
        FluentActions.Invoking(() => new RemotePiiRecognizer(client, new RemotePiiOptions { SupportedEntities = ["PERSON"] }, supportedLanguage: " "))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*language*");
        FluentActions.Invoking(() => new RemotePiiRecognizer(client, new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            CategoryMap = new Dictionary<string, string> { ["NAME"] = null! },
        })).Should().ThrowExactly<ArgumentException>().WithMessage("*CategoryMap*");

        // the constructor that creates its own HTTP client needs an endpoint
        FluentActions.Invoking(() => new RemotePiiRecognizer(new RemotePiiOptions { SupportedEntities = ["PERSON"] }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*Endpoint*");
    }

    [Theory]
    [InlineData("X-Api-Key", null)]
    [InlineData("X-Api-Key", "")]
    [InlineData(null, "secret")]
    public void HttpClientCtor_ShouldRejectHalfAnAuthHeader(string? name, string? value)
    {
        var act = () => new HttpPiiDetectionClient(new RemotePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = Endpoint,
            AuthHeaderName = name,
            AuthHeaderValue = value,
        });

        act.Should().ThrowExactly<ArgumentException>().Which.Message.Should().Contain("AuthHeader").And.NotContain("secret");
    }

    [Fact]
    public async Task Calls_ShouldThrowArgumentNullException_ForNullArguments()
    {
        var recognizer = new RemotePiiRecognizer(new StubClient([]), new RemotePiiOptions { SupportedEntities = ["PERSON"] });
        using var client = new HttpPiiDetectionClient(
            new HttpClient(new ScriptedHandler(ScriptedHandler.EmptySuccess())),
            new RemotePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint });

        await FluentActions.Awaiting(async () => await recognizer.AnalyzeAsync(Sentence, null!)).Should().ThrowExactlyAsync<ArgumentNullException>();
        await FluentActions.Awaiting(async () => await client.DetectAsync(null!, "en", ["PERSON"])).Should().ThrowExactlyAsync<ArgumentNullException>();
        await FluentActions.Awaiting(async () => await client.DetectAsync(Sentence, null!, ["PERSON"])).Should().ThrowExactlyAsync<ArgumentNullException>();
        await FluentActions.Awaiting(async () => await client.DetectAsync(Sentence, "en", null!)).Should().ThrowExactlyAsync<ArgumentNullException>();
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static T PrivateField<T>(object instance, string name) =>
        (T)instance.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(instance)!;

    // hands back exactly what it was given - null included - after an optional wait
    private sealed class StubClient(IReadOnlyList<RemotePiiEntity>? entities, TimeSpan? delay = null) : IPiiDetectionClient, IDisposable
    {
        public IReadOnlyList<string>? LastRequestedEntities { get; private set; }

        public int Calls { get; private set; }

        public int DisposeCalls { get; private set; }

        public async ValueTask<IReadOnlyList<RemotePiiEntity>> DetectAsync(
            string text, string language, IReadOnlyList<string> requested, CancellationToken ct = default)
        {
            LastRequestedEntities = requested;
            Calls++;
            if (delay is { } wait)
            {
                await Task.Delay(wait, ct).ConfigureAwait(false);
            }

            return entities!;
        }

        public void Dispose() => DisposeCalls++;
    }

    private sealed class DisposeTrackingHandler(TimeSpan? delay = null) : HttpMessageHandler
    {
        public bool Disposed { get; private set; }

        public int Calls { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            if (delay is { } wait)
            {
                await Task.Delay(wait, cancellationToken).ConfigureAwait(false);
            }

            return ScriptedHandler.EmptySuccess()();
        }

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}
