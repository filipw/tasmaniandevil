using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.Json;
using TasmanianDevil.Azure;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Azure.Tests;

/// <summary>
/// Regression tests for the medium and low review findings in the Azure AI Language add-on: ownership
/// and disposal (ADDON-7), error codes, error bodies and warnings (ADDON-9), timeouts (ADDON-11),
/// spans that cut a surrogate pair and the cross-check of the returned text (ADDON-12), entities
/// without a score (ADDON-13), option validation including HTTPS (ADDON-14), the logging default
/// (ADDON-15) and culture independence of the tests themselves (TEST-1).
/// </summary>
public class AddonMediumLowTests
{
    private const string Endpoint = "https://my-resource.cognitiveservices.azure.com";
    private const string SecretKey = "super-secret-subscription-key";
    private const string Sentence = "Please call Maximilian Testperson tomorrow morning.";
    private const string Name = "Maximilian Testperson";

    // "Hi " + U+1F600 (two code units, at 3 and 4) + " Maximilian": the name is at 6 in UTF-16 code
    // units and at 5 in code points
    private const string EmojiText = "Hi 😀 Maximilian";

    // ---- ADDON-7: ownership and disposal --------------------------------------------------------

    [Fact]
    public async Task Dispose_ShouldNotDisposeAClientTheRecognizerWasHanded()
    {
        var handler = new ScriptedHandler(Success(Entity(Name, "Person", 12)));
        var options = Options();
        using var client = new AzurePiiClient(new HttpClient(handler), options);
        var first = new AzurePiiRecognizer(client, options);
        var second = new AzurePiiRecognizer(client, options);

        first.Dispose();

        // the client is the caller's: still usable directly and through the other recognizer
        (await second.AnalyzeAsync(Sentence, ["PERSON"])).Should().ContainSingle();
        (await client.DetectAsync(Sentence, "en")).Entities.Should().ContainSingle();
    }

    [Fact]
    public async Task Dispose_ShouldDisposeTheClientTheRecognizerCreatedItself()
    {
        var recognizer = new AzurePiiRecognizer(Options());
        var owned = PrivateField<AzurePiiClient>(recognizer, "_client");

        recognizer.Dispose();

        var act = async () => await owned.DetectAsync(Sentence, "en");
        await act.Should().ThrowAsync<ObjectDisposedException>();
    }

    [Fact]
    public async Task Dispose_ShouldBeIdempotent_AndUseAfterwardsShouldThrow()
    {
        var handler = new ScriptedHandler(ScriptedHandler.EmptySuccess());
        var options = Options(failOpen: true);
        var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(handler), options), options);

        recognizer.Dispose();
        recognizer.Dispose();

        await FluentActions.Awaiting(async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"])).Should().ThrowAsync<ObjectDisposedException>();
        await FluentActions.Awaiting(async () => await recognizer.AnalyzeAsync("  ", ["PERSON"])).Should().ThrowAsync<ObjectDisposedException>();
        FluentActions.Invoking(() => recognizer.Analyze(Sentence, ["PERSON"])).Should().Throw<ObjectDisposedException>();
        handler.Calls.Should().Be(0);
    }

    [Fact]
    public async Task Client_Dispose_ShouldLeaveAnInjectedHttpClientAlone_AndBeIdempotent()
    {
        var handler = new DisposeTrackingHandler();
        using var httpClient = new HttpClient(handler);
        var client = new AzurePiiClient(httpClient, Options());

        client.Dispose();
        client.Dispose();

        handler.Disposed.Should().BeFalse("the HttpClient was passed in and stays the caller's");
        await FluentActions.Awaiting(async () => await client.DetectAsync(Sentence, "en")).Should().ThrowAsync<ObjectDisposedException>();
        handler.Calls.Should().Be(0);
    }

    [Fact]
    public void Client_Dispose_ShouldDisposeTheHttpClientItCreated()
    {
        var client = new AzurePiiClient(Options());
        var owned = PrivateField<HttpClient>(client, "_httpClient");

        client.Dispose();
        client.Dispose();

        // a disposed HttpClient refuses every further use
        FluentActions.Invoking(() => owned.Timeout = TimeSpan.FromSeconds(1)).Should().Throw<ObjectDisposedException>();
    }

    // ---- ADDON-9: error codes, error bodies, warnings -------------------------------------------

    [Fact]
    public async Task DetectAsync_ShouldCarryTheOuterAndTheInnermostCode_OfANon2xxError()
    {
        // the shape the service uses for a request-level failure
        const string body = """
            {"error":{"code":"InvalidRequest","message":"Invalid document in request.","innererror":{"code":"InvalidDocumentBatch","message":"The number of documents in the request have exceeded the data limitations."}}}
            """;
        var client = BuildClient(new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.BadRequest, body)));

        var act = async () => await client.DetectAsync(Sentence, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.StatusCode.Should().Be(HttpStatusCode.BadRequest);
        exception.Code.Should().Be("InvalidDocumentBatch");
        exception.OuterCode.Should().Be("InvalidRequest");
        exception.IsTransient.Should().BeFalse();
        exception.Message.Should().Be("Azure AI Language request failed with HTTP 400 (InvalidRequest > InvalidDocumentBatch).");
    }

    [Fact]
    public async Task DetectAsync_ShouldReportTheOuterCodeAsBoth_WhenNothingIsNested()
    {
        var client = BuildClient(new ScriptedHandler(ScriptedHandler.Json(
            HttpStatusCode.Forbidden, """{"error":{"code":"AuthorizationFailed","message":"no access"}}""")));

        var act = async () => await client.DetectAsync(Sentence, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().Be("AuthorizationFailed");
        exception.OuterCode.Should().Be("AuthorizationFailed");
        exception.Message.Should().Be("Azure AI Language request failed with HTTP 403 (AuthorizationFailed).");
    }

    // @TEXT@ stands for the analyzed sentence
    public static TheoryData<HttpStatusCode, string> ErrorBodiesThatEchoTheDocument => new()
    {
        // in the message
        { HttpStatusCode.BadRequest, """{"error":{"code":"InvalidArgument","message":"Invalid text: @TEXT@","innererror":{"code":"InvalidDocument","message":"Cannot parse '@TEXT@'"}}}""" },

        // in what claims to be a code: not the shape of a code, so it is not treated as one
        { HttpStatusCode.BadRequest, """{"error":{"code":"@TEXT@","message":"x","innererror":{"code":"Testperson tomorrow"}}}""" },

        // in other members, or not JSON at all
        { HttpStatusCode.UnprocessableEntity, """{"error":{"code":"InvalidArgument","target":"@TEXT@","details":[{"code":"x","message":"@TEXT@"}]}}""" },
        { HttpStatusCode.BadGateway, "<html><body>upstream failed for: @TEXT@</body></html>" },
        { HttpStatusCode.OK, """{"results":{"documents":[],"errors":[{"id":"1","error":{"code":"InvalidArgument","message":"Invalid document: @TEXT@","innererror":{"code":"InvalidDocument","message":"@TEXT@"}}}]}}""" },
        { HttpStatusCode.OK, """{"error":{"code":"InternalServerError","message":"failed on @TEXT@"}}""" },
    };

    [Theory]
    [MemberData(nameof(ErrorBodiesThatEchoTheDocument))]
    public async Task DetectAsync_ShouldNeverPutResponseBodyTextIntoTheException(HttpStatusCode status, string body)
    {
        var client = BuildClient(new ScriptedHandler(ScriptedHandler.Json(status, body.Replace("@TEXT@", Sentence, StringComparison.Ordinal))), maxRetries: 0);

        var act = async () => await client.DetectAsync(Sentence, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.ToString().Should().NotContain("Maximilian").And.NotContain("Testperson").And.NotContain("tomorrow").And.NotContain(SecretKey);
        (exception.Code ?? "").Should().NotContain("Testperson");
        (exception.OuterCode ?? "").Should().NotContain("Testperson");
        exception.InnerException.Should().BeNull();
    }

    [Theory]
    [InlineData("has space")]
    [InlineData("quote\\\"d")]
    [InlineData("")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")]
    public async Task DetectAsync_ShouldIgnoreACodeThatIsNotAnIdentifier(string code)
    {
        var body = "{\"error\":{\"code\":\"" + code + "\",\"message\":\"x\"}}";
        var client = BuildClient(new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.BadRequest, body)));

        var act = async () => await client.DetectAsync(Sentence, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().BeNull();
        exception.OuterCode.Should().BeNull();
        exception.Message.Should().Be("Azure AI Language request failed with HTTP 400.");
    }

    [Fact]
    public async Task DetectAsync_ShouldStopAtABoundedDepth_OfNestedInnerErrors()
    {
        // 40 levels: the walk stops after eight, whatever lies deeper
        var body = new StringBuilder("""{"error":{"code":"Outer" """);
        for (var level = 1; level <= 40; level++)
        {
            body.Append(CultureInfo.InvariantCulture, $$""","innererror":{"code":"Level{{level}}" """);
        }

        body.Append('}', 42);
        var client = BuildClient(new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.BadRequest, body.ToString())));

        var act = async () => await client.DetectAsync(Sentence, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.OuterCode.Should().Be("Outer");
        exception.Code.Should().Be("Level8");
    }

    [Fact]
    public async Task DetectAsync_ShouldSurfaceALongWordsWarning_AndStillReturnTheEntities()
    {
        var handler = new ScriptedHandler(SuccessWithWarnings(
            """[ { "code": "LongWordsInDocument", "message": "The document contains very long words (longer than 64 characters). These words will be truncated and may result in unreliable model predictions." } ]""",
            Entity(Name, "Person", 12)));
        var client = BuildClient(handler);

        var result = await client.DetectAsync(Sentence, "en");

        result.Entities.Should().ContainSingle().Which.Text.Should().Be(Name);
        result.Warnings.Should().Equal(new AzurePiiWarning("LongWordsInDocument", 0, Sentence.Length));
    }

    [Fact]
    public async Task DetectAsync_ShouldReturnNoWarnings_WhenTheServiceSendsNone()
    {
        var withEmptyList = await BuildClient(new ScriptedHandler(SuccessWithWarnings("[]", Entity(Name, "Person", 12)))).DetectAsync(Sentence, "en");
        var withoutTheMember = await BuildClient(new ScriptedHandler(ScriptedHandler.EmptySuccess())).DetectAsync(Sentence, "en");

        withEmptyList.Warnings.Should().BeEmpty();
        withoutTheMember.Warnings.Should().BeEmpty();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldReportAcceptedWarnings_ThroughOnWarning()
    {
        var observed = new List<AzurePiiWarning>();
        var handler = new ScriptedHandler(SuccessWithWarnings("""[ { "code": "LongWordsInDocument", "message": "m" } ]""", Entity(Name, "Person", 12)));
        var options = Options(onWarning: observed.Add);
        using var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(handler), options), options);

        var results = await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        results.Should().ContainSingle(r => r.EntityType == "PERSON" && Sentence.Substring(r.Start, r.End - r.Start) == Name);
        observed.Should().Equal(new AzurePiiWarning("LongWordsInDocument", 0, Sentence.Length));
    }

    [Fact]
    public async Task DetectAsync_ShouldAttachAWarningToTheChunkItWasRaisedFor()
    {
        // 150 characters at 100 per document: two chunks, the warning comes back on the second
        var text = string.Concat(Enumerable.Repeat("lorem ", 25));
        var chunks = AzureTextChunker.Split(text, 100, 0);
        chunks.Should().HaveCount(2);
        var handler = new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, """
            { "results": { "documents": [
                { "id": "1", "entities": [], "warnings": [] },
                { "id": "2", "entities": [], "warnings": [ { "code": "LongWordsInDocument", "message": "m" } ] }
            ], "errors": [] } }
            """));
        var client = BuildClient(handler, maxTextElements: 100, overlap: 0);

        var result = await client.DetectAsync(text, "en");

        result.Warnings.Should().Equal(new AzurePiiWarning("LongWordsInDocument", chunks[1].Start, chunks[1].Length));
    }

    [Theory]
    [InlineData("""{ "code": "DocumentTruncated", "message": "The document is too large and was truncated." }""", "DocumentTruncated")]
    [InlineData("""{ "code": "SomethingThisVersionDoesNotKnow", "message": "m" }""", "SomethingThisVersionDoesNotKnow")]
    [InlineData("""{ "message": "no code" }""", null)]
    [InlineData("""{ "code": "Maximilian Testperson was cut" }""", null)]
    [InlineData("null", null)]
    public async Task AnalyzeAsync_ShouldThrow_OnAWarningThatIsNotKnownToLeaveTheResultComplete_EvenWhenFailOpen(string warning, string? expectedCode)
    {
        var observedWarnings = new List<AzurePiiWarning>();
        Exception? swallowed = null;
        var handler = new ScriptedHandler(SuccessWithWarnings($"[ {warning} ]", Entity(Name, "Person", 12)));
        var options = Options(failOpen: true, onWarning: observedWarnings.Add, onError: ex => swallowed = ex);
        using var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(handler), options), options);

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().Be(expectedCode);
        exception.IsTransient.Should().BeFalse();
        exception.ToString().Should().NotContain("Testperson");
        observedWarnings.Should().BeEmpty();
        swallowed.Should().BeNull();
        handler.Calls.Should().Be(1, "a rejected warning is not retried");
    }

    // ---- ADDON-11: a timeout is a TimeoutException, never a cancellation ------------------------

    [Fact]
    public async Task AnalyzeAsync_ShouldThrowTimeoutException_WhenTheHttpClientsOwnTimeoutFires()
    {
        // the transport gives up before the recognizer's timeout does: HttpClient reports that as a
        // TaskCanceledException, which must not reach the caller as a cancellation either
        var options = Options(maxRetries: 0);
        using var httpClient = new HttpClient(new DisposeTrackingHandler(delay: TimeSpan.FromSeconds(30))) { Timeout = TimeSpan.FromMilliseconds(50) };
        using var client = new AzurePiiClient(httpClient, options);
        var recognizer = new AzurePiiRecognizer(client, options);

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<TimeoutException>()).Which;
        exception.Should().NotBeAssignableTo<OperationCanceledException>();
        exception.Message.Should().NotContain("Testperson");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldStayACancellation_WhenTheCallerCancels()
    {
        var options = Options(timeout: TimeSpan.FromSeconds(20));
        using var client = new AzurePiiClient(new HttpClient(new DisposeTrackingHandler(delay: TimeSpan.FromSeconds(30))), options);
        var recognizer = new AzurePiiRecognizer(client, options);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"], cts.Token);

        (await act.Should().ThrowAsync<OperationCanceledException>()).Which.Should().NotBeAssignableTo<TimeoutException>();
    }

    // ---- ADDON-12: spans that cut a surrogate pair; the returned text is cross-checked -----------

    [Theory]
    [InlineData(4, 12)] // starts between the two halves of the emoji
    [InlineData(0, 4)]  // ends between them
    [InlineData(4, 1)]  // only the low half
    [InlineData(3, 1)]  // only the high half
    public async Task AnalyzeAsync_ShouldThrow_WhenASpanCutsASurrogatePair_EvenWhenFailOpen(int offset, int length)
    {
        var handler = new ScriptedHandler(Success(Entity("Maximilian", "Person", 6), Entity("x", "Person", offset, length)));
        var options = Options(failOpen: true);
        using var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(handler), options), options);

        var act = async () => await recognizer.AnalyzeAsync(EmojiText, ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Message.Should().Contain("surrogate").And.NotContain("Maximilian");
    }

    [Fact]
    public async Task DetectAsync_ShouldThrow_WhenTheResponseCarriesAnUnpairedSurrogateEscape()
    {
        // what a span cutting the emoji would look like on the wire; it must surface as a malformed
        // response, not as whatever the JSON reader throws
        const string body = """{ "results": { "documents": [ { "id": "1", "entities": [ { "text": "\ud83d", "category": "Person", "offset": 3, "length": 1, "confidenceScore": 0.9 } ] } ] } }""";
        var client = BuildClient(new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, body)));

        var act = async () => await client.DetectAsync(EmojiText, "en");

        await act.Should().ThrowAsync<AzurePiiException>();
    }

    [Theory]
    [InlineData(3, 2, "😀")]             // exactly the emoji
    [InlineData(0, 5, "Hi 😀")]          // up to and including it
    [InlineData(3, 13, "😀 Maximilian")] // from it to the end
    [InlineData(6, 10, "Maximilian")]              // the name after it
    public async Task DetectAsync_ShouldAcceptSpansThatKeepTheSurrogatePairWhole(int offset, int length, string matched)
    {
        var client = BuildClient(new ScriptedHandler(Success(Entity(matched, "Person", offset, length))));

        var result = await client.DetectAsync(EmojiText, "en");

        result.Entities.Should().ContainSingle().Which.Should().Be(new AzurePiiEntity(matched, "Person", null, offset, length, 0.9));
    }

    public static TheoryData<string> EntitiesWhoseTextIsNotAtTheirOffset => new()
    {
        // offsets counted in code points: one short after the emoji, so they point at " Maximilia"
        Entity("Maximilian", "Person", 5),

        // right place, different text (case, a neighbouring word, a normalized form)
        Entity("maximilian", "Person", 6),
        Entity("Maximilia", "Person", 6, 10),
        Entity("Maximilian ", "Person", 6, 10),

        // no text at all
        """{ "text": null, "category": "Person", "offset": 6, "length": 10, "confidenceScore": 0.9 }""",
        """{ "category": "Person", "offset": 6, "length": 10, "confidenceScore": 0.9 }""",
    };

    [Theory]
    [MemberData(nameof(EntitiesWhoseTextIsNotAtTheirOffset))]
    public async Task AnalyzeAsync_ShouldThrow_WhenAnEntitysTextIsNotTheTextAtItsOffset_EvenWhenFailOpen(string entity)
    {
        var handler = new ScriptedHandler(Success(entity));
        var options = Options(failOpen: true);
        using var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(handler), options), options);

        var act = async () => await recognizer.AnalyzeAsync(EmojiText, ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.IsTransient.Should().BeFalse();
        exception.ToString().Should().NotContain("aximilia");
        handler.Calls.Should().Be(1);
    }

    [Fact]
    public async Task DetectAsync_ShouldCrossCheckTheText_AgainstTheChunkItBelongsTo()
    {
        // two documents; the entity of the second is right for that document only if its offset is
        // taken relative to the second chunk
        var text = string.Concat(Enumerable.Repeat("lorem ", 20)) + Name + " " + string.Concat(Enumerable.Repeat("ipsum ", 4));
        var chunks = AzureTextChunker.Split(text, 100, 0);
        chunks.Should().HaveCount(2);
        var nameAt = text.IndexOf(Name, StringComparison.Ordinal);
        nameAt.Should().BeGreaterThan(chunks[1].Start);
        string Response(int offsetInSecondDocument) => $$"""
            { "results": { "documents": [
                { "id": "1", "entities": [] },
                { "id": "2", "entities": [ {{Entity(Name, "Person", offsetInSecondDocument)}} ] }
            ], "errors": [] } }
            """;

        var right = await BuildClient(new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, Response(nameAt - chunks[1].Start))), maxTextElements: 100, overlap: 0)
            .DetectAsync(text, "en");
        var wrong = async () => await BuildClient(new ScriptedHandler(ScriptedHandler.Json(HttpStatusCode.OK, Response(0))), maxTextElements: 100, overlap: 0)
            .DetectAsync(text, "en");

        right.Entities.Should().ContainSingle().Which.Should().Be(new AzurePiiEntity(Name, "Person", null, nameAt, Name.Length, 0.9));
        await wrong.Should().ThrowAsync<AzurePiiException>();
    }

    // ---- ADDON-13: an entity must carry every field, the score included -------------------------

    [Theory]
    [InlineData("""{ "text": "Maximilian Testperson", "category": "Person", "offset": 12, "length": 21 }""")]
    [InlineData("""{ "text": "Maximilian Testperson", "category": "Person", "offset": 12, "length": 21, "confidenceScore": null }""")]
    [InlineData("""{ "text": "Maximilian Testperson", "category": "Person", "offset": 12, "length": 21, "confidenceScore": "high" }""")]
    [InlineData("""{ "text": "Maximilian Testperson", "category": "Person", "length": 21, "confidenceScore": 0.9 }""")]
    [InlineData("""{ "text": "Maximilian Testperson", "category": "Person", "offset": 12, "confidenceScore": 0.9 }""")]
    public async Task AnalyzeAsync_ShouldThrow_WhenAnEntityLacksAField_EvenWhenFailOpen(string entity)
    {
        var handler = new ScriptedHandler(Success(Entity(Name, "Person", 12), entity));
        var options = Options(failOpen: true);
        using var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(handler), options), options);

        var act = async () => await recognizer.AnalyzeAsync(Sentence, ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.IsTransient.Should().BeFalse();
        exception.ToString().Should().NotContain("Testperson");
        handler.Calls.Should().Be(1);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldReturnTheEntity_WhenEveryFieldIsPresent_AndNothingForOrdinaryProse()
    {
        var options = Options();
        using var found = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(new ScriptedHandler(Success(Entity(Name, "Person", 12)))), options), options);
        using var clean = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(new ScriptedHandler(ScriptedHandler.EmptySuccess())), options), options);

        var results = await found.AnalyzeAsync(Sentence, ["PERSON"]);
        var none = await clean.AnalyzeAsync("The meeting was moved to room 12 on the third floor.", ["PERSON"]);

        results.Should().ContainSingle();
        Sentence[results[0].Start..results[0].End].Should().Be(Name);
        results[0].Score.Should().Be(0.9);
        none.Should().BeEmpty();
    }

    // ---- ADDON-14: arguments and options are validated up front ---------------------------------

    [Fact]
    public void Ctors_ShouldThrowArgumentNullException_ForNullArguments()
    {
        var options = Options();
        using var httpClient = new HttpClient();
        using var client = new AzurePiiClient(httpClient, options);

        FluentActions.Invoking(() => new AzurePiiRecognizer(client, null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new AzurePiiRecognizer((AzurePiiOptions)null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new AzurePiiRecognizer(null!, options)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("client");
        FluentActions.Invoking(() => new AzurePiiClient(null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new AzurePiiClient(httpClient, null!)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("options");
        FluentActions.Invoking(() => new AzurePiiClient(null!, options)).Should().ThrowExactly<ArgumentNullException>().WithParameterName("httpClient");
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
    public void RecognizerCtor_ShouldThrowArgumentOutOfRangeException_ForATimeoutThatCouldNeverWork(TimeSpan timeout)
    {
        // used to be accepted and then thrown by CancelAfter on the first call, outside any handling
        var options = Options(timeout: timeout);
        using var client = new AzurePiiClient(new HttpClient(), options);

        FluentActions.Invoking(() => new AzurePiiRecognizer(client, options)).Should().ThrowExactly<ArgumentOutOfRangeException>().WithMessage("*Timeout*");
        FluentActions.Invoking(() => new AzurePiiRecognizer(options)).Should().ThrowExactly<ArgumentOutOfRangeException>().WithMessage("*Timeout*");
    }

    [Fact]
    public async Task RecognizerCtor_ShouldAcceptAnInfiniteTimeout()
    {
        var options = Options(timeout: Timeout.InfiniteTimeSpan);
        using var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(new ScriptedHandler(Success(Entity(Name, "Person", 12)))), options), options);

        (await recognizer.AnalyzeAsync(Sentence, ["PERSON"])).Should().ContainSingle();
    }

    [Theory]
    [InlineData(double.NaN)]
    [InlineData(-0.1)]
    [InlineData(1.1)]
    [InlineData(double.PositiveInfinity)]
    public void RecognizerCtor_ShouldThrowArgumentOutOfRangeException_ForAConfidenceThresholdOutsideZeroToOne(double threshold)
    {
        // NaN compares false with every score, so it used to switch the threshold off without a word
        var options = Options(confidenceThreshold: threshold);
        using var client = new AzurePiiClient(new HttpClient(), options);

        FluentActions.Invoking(() => new AzurePiiRecognizer(client, options)).Should().ThrowExactly<ArgumentOutOfRangeException>().WithMessage("*ConfidenceThreshold*");
    }

    [Fact]
    public void RecognizerCtor_ShouldThrowArgumentException_ForOptionsThatCannotWork()
    {
        using var client = new AzurePiiClient(new HttpClient(), Options());

        FluentActions.Invoking(() => new AzurePiiRecognizer(client, new AzurePiiOptions { Endpoint = Endpoint, SubscriptionKey = "key", SupportedEntities = null! }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*SupportedEntities*");
        FluentActions.Invoking(() => new AzurePiiRecognizer(client, new AzurePiiOptions { Endpoint = Endpoint, SubscriptionKey = "key", SupportedEntities = ["PERSON", ""] }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*SupportedEntities*");
        FluentActions.Invoking(() => new AzurePiiRecognizer(client, new AzurePiiOptions { Endpoint = Endpoint, SubscriptionKey = "key", SupportedEntities = ["PERSON"], SupportedLanguage = null! }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*language*");
        FluentActions.Invoking(() => new AzurePiiRecognizer(client, Options(), supportedLanguage: " "))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*language*");
        FluentActions.Invoking(() => new AzurePiiRecognizer(client, new AzurePiiOptions
        {
            Endpoint = Endpoint,
            SubscriptionKey = "key",
            SupportedEntities = ["PERSON"],
            CategoryMap = new Dictionary<string, string> { ["Person"] = null! },
        })).Should().ThrowExactly<ArgumentException>().WithMessage("*CategoryMap*");
    }

    [Theory]
    [InlineData("http://my-resource.cognitiveservices.azure.com")]
    [InlineData("http://10.0.0.5:8080")]
    [InlineData("http://localhost.example.com")]
    [InlineData("ftp://my-resource.cognitiveservices.azure.com")]
    [InlineData("my-resource.cognitiveservices.azure.com")]
    [InlineData("/language")]
    [InlineData("//my-resource.cognitiveservices.azure.com")]
    public void ClientCtor_ShouldRejectAnEndpointThatWouldSendTheCredentialUnencrypted(string endpoint)
    {
        using var httpClient = new HttpClient();
        var withKey = new AzurePiiOptions { SupportedEntities = ["PERSON"], Endpoint = endpoint, SubscriptionKey = SecretKey };
        var withToken = new AzurePiiOptions { SupportedEntities = ["PERSON"], Endpoint = endpoint, TokenProvider = _ => new ValueTask<string>("token") };

        FluentActions.Invoking(() => new AzurePiiClient(httpClient, withKey)).Should().ThrowExactly<ArgumentException>()
            .Which.Message.Should().Contain("https").And.NotContain(SecretKey);
        FluentActions.Invoking(() => new AzurePiiClient(withToken)).Should().ThrowExactly<ArgumentException>();
        FluentActions.Invoking(() => new AzurePiiRecognizer(withKey)).Should().ThrowExactly<ArgumentException>();
    }

    [Theory]
    [InlineData("https://my-resource.cognitiveservices.azure.com")]
    [InlineData("HTTPS://my-resource.cognitiveservices.azure.com/")]
    [InlineData("https://10.0.0.5:8443")]
    [InlineData("http://localhost:5000")]
    [InlineData("http://127.0.0.1:5000/")]
    [InlineData("http://[::1]:5000")]
    public async Task ClientCtor_ShouldAcceptHttps_AndPlainHttpOnLoopbackOnly(string endpoint)
    {
        var handler = new DisposeTrackingHandler();
        using var client = new AzurePiiClient(new HttpClient(handler), new AzurePiiOptions { SupportedEntities = ["PERSON"], Endpoint = endpoint, SubscriptionKey = SecretKey });

        await client.DetectAsync(Sentence, "en");

        handler.LastRequestUri!.Authority.Should().Be(new Uri(endpoint).Authority);
        handler.LastRequestUri.PathAndQuery.Should().Be("/language/:analyze-text?api-version=2024-11-01");
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void ClientCtor_ShouldRejectAnEmptyKeyOrApiVersion(string value)
    {
        using var httpClient = new HttpClient();

        FluentActions.Invoking(() => new AzurePiiClient(httpClient, new AzurePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint, SubscriptionKey = value }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*SubscriptionKey*");
        FluentActions.Invoking(() => new AzurePiiClient(httpClient, new AzurePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint, SubscriptionKey = "key", ApiVersion = value }))
            .Should().ThrowExactly<ArgumentException>().WithMessage("*ApiVersion*");
    }

    [Fact]
    public async Task Calls_ShouldThrowArgumentExceptions_ForNullOrEmptyArguments()
    {
        var handler = new ScriptedHandler(ScriptedHandler.EmptySuccess());
        var options = Options();
        using var client = new AzurePiiClient(new HttpClient(handler), options);
        var recognizer = new AzurePiiRecognizer(client, options);

        await FluentActions.Awaiting(async () => await recognizer.AnalyzeAsync(Sentence, null!)).Should().ThrowExactlyAsync<ArgumentNullException>();
        await FluentActions.Awaiting(async () => await client.DetectAsync(null!, "en")).Should().ThrowExactlyAsync<ArgumentNullException>();
        await FluentActions.Awaiting(async () => await client.DetectAsync(Sentence, null!)).Should().ThrowExactlyAsync<ArgumentNullException>();
        await FluentActions.Awaiting(async () => await client.DetectAsync(Sentence, " ")).Should().ThrowExactlyAsync<ArgumentException>();
        handler.Calls.Should().Be(0);
    }

    // ---- ADDON-15: what is sent for logging does not depend on a service default ----------------

    [Fact]
    public async Task DetectAsync_ShouldAlwaysSendLoggingOptOut_TrueUnlessTurnedOff()
    {
        var byDefault = new ScriptedHandler(ScriptedHandler.EmptySuccess());
        var turnedOff = new ScriptedHandler(ScriptedHandler.EmptySuccess());

        await new AzurePiiClient(new HttpClient(byDefault), Options()).DetectAsync(Sentence, "en");
        await new AzurePiiClient(
            new HttpClient(turnedOff),
            new AzurePiiOptions { SupportedEntities = ["PERSON"], Endpoint = Endpoint, SubscriptionKey = "key", LoggingOptOut = false }).DetectAsync(Sentence, "en");

        LoggingOptOut(byDefault).Should().BeTrue();
        LoggingOptOut(turnedOff).Should().BeFalse();

        static bool LoggingOptOut(ScriptedHandler handler) =>
            JsonDocument.Parse(handler.RequestBodies.Single()).RootElement.GetProperty("parameters").GetProperty("loggingOptOut").GetBoolean();
    }

    // ---- TEST-1: the tests do not depend on the culture they run under --------------------------

    // de-DE writes 0,9 and tr-TR has the dotted/dotless i; sv-SE writes a negative number with U+2212
    [Theory]
    [InlineData("de-DE")]
    [InlineData("tr-TR")]
    [InlineData("sv-SE")]
    public async Task RepresentativeTests_ShouldPassUnderACultureThatFormatsNumbersAndCasesLettersDifferently(string cultureName)
    {
        var previous = (CultureInfo.CurrentCulture, CultureInfo.CurrentUICulture);
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(cultureName);

            // fractional scores, the mapping of every category (IPAddress, InternationalBanking... under
            // Turkish casing), negative offsets, status codes and waits
            var recognizer = new AzurePiiRecognizerTests();
            await recognizer.AnalyzeAsync_ShouldDropEntities_BelowTheConfidenceThreshold();
            await recognizer.AnalyzeAsync_ShouldClampScore_ToTheValidRange();
            await recognizer.AnalyzeAsync_ShouldDropEntityType_NotAmongTheRequestedEntities();
            await recognizer.AnalyzeAsync_ShouldMergeThroughAnalyzerEngine_AlongsideLocalRecognizers();
            await recognizer.AnalyzeAsync_ShouldMapEveryDefaultAzureCategory_ToItsCanonicalEntityType("IPAddress", "IP_ADDRESS");
            await recognizer.AnalyzeAsync_ShouldMapEveryDefaultAzureCategory_ToItsCanonicalEntityType("InternationalBankingAccountNumber", "IBAN_CODE");
            await recognizer.AnalyzeAsync_ShouldThrow_WhenASpanDoesNotFitTheText(-1, 2);
            await recognizer.AnalyzeAsync_ShouldThrowByDefault_OnAnErrorStatus(HttpStatusCode.TooManyRequests, 3);
            await recognizer.AnalyzeAsync_ShouldThrowTimeoutException_NotCancellation_WhenTheInternalTimeoutFires();

            var client = new AzurePiiClientTests();
            await client.DetectAsync_ShouldParseTheDocumentedSampleResponse();
            await client.DetectAsync_ShouldPostToTheAnalyzeTextEndpoint_WithApiVersion();

            var resilience = new AzurePiiResilienceTests();
            await resilience.DetectAsync_ShouldRetryA429_AndSucceed_WaitingForRetryAfterSeconds();
            await resilience.DetectAsync_ShouldHonourAnHttpDateRetryAfter();
            await resilience.DetectAsync_ShouldBackOffExponentially_WhenThereIsNoRetryAfter();
            await resilience.DetectAsync_ShouldSurfaceTheInnermostAndTheOuterErrorCode_OfADocumentError();
            await resilience.DetectAsync_ShouldStillThrow_WhenTheErrorBodyIsNotJson();

            var chunking = new AzurePiiChunkingTests();
            await chunking.DetectAsync_ShouldFindEntitiesAnywhereInATextOverTheLimit_WithOffsetsIntoTheOriginalString();
            await chunking.DetectAsync_ShouldBatchChunks_UpToTheServiceLimitOfFiveDocumentsPerRequest();
            await chunking.DetectAsync_ShouldFailTheWholeCall_WhenTheResponseOmitsAChunk();

            // and the tests of this class that build their own responses
            await DetectAsync_ShouldCarryTheOuterAndTheInnermostCode_OfANon2xxError();
            await DetectAsync_ShouldStopAtABoundedDepth_OfNestedInnerErrors();
            await DetectAsync_ShouldAcceptSpansThatKeepTheSurrogatePairWhole(6, 10, "Maximilian");
            await DetectAsync_ShouldCrossCheckTheText_AgainstTheChunkItBelongsTo();
        }
        finally
        {
            (CultureInfo.CurrentCulture, CultureInfo.CurrentUICulture) = previous;
        }
    }

    [Theory]
    [InlineData("de-DE")]
    [InlineData("tr-TR")]
    [InlineData("sv-SE")]
    public async Task ASpanThatDoesNotFit_ShouldBeRejectedForThatReason_NotBecauseTheTestResponseIsInvalidJson(string cultureName)
    {
        // a response fixture built with the current culture would write 0,9 or a U+2212 minus sign and
        // be rejected as invalid JSON: the test would pass, but for the wrong reason
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(cultureName);
            var handler = new ScriptedHandler(Success(Entity(Name, "Person", 12), Entity("x", "Person", -1, 2)));

            var act = async () => await BuildClient(handler).DetectAsync(Sentence, "en");

            (await act.Should().ThrowAsync<AzurePiiException>()).Which.Message.Should().Contain("offset and length").And.NotContain("JSON");
            (await Success(Entity(Name, "Person", 12, score: 0.25))().Content.ReadAsStringAsync()).Should().Contain("\"confidenceScore\": 0.25");
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static AzurePiiOptions Options(
        bool failOpen = false,
        TimeSpan? timeout = null,
        double? confidenceThreshold = null,
        int? maxRetries = null,
        int maxTextElements = 5120,
        int overlap = 512,
        Action<AzurePiiWarning>? onWarning = null,
        Action<Exception>? onError = null) => new()
        {
            SupportedEntities = ["PERSON"],
            Endpoint = Endpoint,
            SubscriptionKey = SecretKey,
            FailOpen = failOpen,
            Timeout = timeout ?? TimeSpan.FromSeconds(10),
            ConfidenceThreshold = confidenceThreshold,
            MaxRetries = maxRetries ?? 2,
            MaxDocumentTextElements = maxTextElements,
            ChunkOverlapTextElements = overlap,
            OnWarning = onWarning,
            OnError = onError,
        };

    private static AzurePiiClient BuildClient(HttpMessageHandler handler, int? maxRetries = null, int maxTextElements = 5120, int overlap = 512) =>
        new(new HttpClient(handler), Options(maxRetries: maxRetries, maxTextElements: maxTextElements, overlap: overlap)) { DelayAsync = (_, _) => Task.CompletedTask };

    // one entity as the service writes it; the length defaults to that of the matched text, and
    // every number is written invariantly
    private static string Entity(string text, string category, int offset, int? length = null, double score = 0.9) =>
        string.Create(
            CultureInfo.InvariantCulture,
            $$"""{ "text": {{JsonSerializer.Serialize(text)}}, "category": "{{category}}", "offset": {{offset}}, "length": {{length ?? text.Length}}, "confidenceScore": {{score}} }""");

    private static Func<HttpResponseMessage> Success(params string[] entities) => SuccessWithWarnings("[]", entities);

    // a single-document success response in the documented shape
    private static Func<HttpResponseMessage> SuccessWithWarnings(string warnings, params string[] entities) => ScriptedHandler.Json(
        HttpStatusCode.OK,
        $$"""{ "kind": "PiiEntityRecognitionResults", "results": { "documents": [ { "id": "1", "redactedText": "", "entities": [ {{string.Join(", ", entities)}} ], "warnings": {{warnings}} } ], "errors": [], "modelVersion": "2025-01-01" } }""");

    private static T PrivateField<T>(object instance, string name) =>
        (T)instance.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(instance)!;

    private sealed class DisposeTrackingHandler(TimeSpan? delay = null) : HttpMessageHandler
    {
        public bool Disposed { get; private set; }

        public int Calls { get; private set; }

        public Uri? LastRequestUri { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            LastRequestUri = request.RequestUri;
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
