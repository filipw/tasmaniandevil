using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Azure;
using TasmanianDevil.Recognizers.Generic;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Azure.Tests;

public class AzurePiiRecognizerTests
{
    [Fact]
    public void SupportedLanguage_ShouldOverride_OptionsSupportedLanguage_WhenProvided()
    {
        var options = new AzurePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            SupportedLanguage = "en",
        };
        var client = new AzurePiiClient(new HttpClient(new FakeAzureHandler("""{ "results": { "documents": [] } }""")), options);

        var recognizer = new AzurePiiRecognizer(client, options, supportedLanguage: "de");

        recognizer.SupportedLanguage.Should().Be("de");
    }

    [Theory]
    [InlineData("Person", "PERSON")]
    [InlineData("Address", "ADDRESS")]
    [InlineData("PhoneNumber", "PHONE_NUMBER")]
    [InlineData("Email", "EMAIL_ADDRESS")]
    [InlineData("Organization", "ORGANIZATION")]
    [InlineData("DateTime", "DATE_TIME")]
    [InlineData("CreditCardNumber", "CREDIT_CARD")]
    [InlineData("USSocialSecurityNumber", "US_SSN")]
    [InlineData("IPAddress", "IP_ADDRESS")]
    [InlineData("InternationalBankingAccountNumber", "IBAN_CODE")]
    [InlineData("URL", "URL")]
    public async Task AnalyzeAsync_ShouldMapEveryDefaultAzureCategory_ToItsCanonicalEntityType(string azureCategory, string canonical)
    {
        var recognizer = BuildRecognizer([canonical], BuildResponse("text", (azureCategory, 0, 4, 0.9)));

        var results = await recognizer.AnalyzeAsync("text", [canonical]);

        results.Should().ContainSingle(r => r.EntityType == canonical);
    }

    [Fact]
    public void DefaultCategoryMap_ShouldUseTheWireNameOfTheIbanCategory()
    {
        // Azure's category is "InternationalBankingAccountNumber"; it never returns "IBAN"
        AzurePiiCategoryMap.Default.Should().Contain("InternationalBankingAccountNumber", PiiEntities.IbanCode);
        AzurePiiCategoryMap.Default.Should().NotContainKey("IBAN");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldRemapEntityType_ViaCategoryMapOverride()
    {
        var recognizer = BuildRecognizer(
            ["PERSON"],
            BuildResponse("text", ("CustomPerson", 0, 4, 0.9)),
            categoryMap: new Dictionary<string, string> { ["CustomPerson"] = "PERSON" });

        var results = await recognizer.AnalyzeAsync("text", ["PERSON"]);

        results.Should().ContainSingle(r => r.EntityType == "PERSON");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldDropEntities_BelowTheConfidenceThreshold()
    {
        var recognizer = BuildRecognizer(
            ["PERSON"],
            BuildResponse("0123456789abcdef", ("Person", 0, 4, 0.3), ("Person", 10, 4, 0.9)),
            confidenceThreshold: 0.5);

        var results = await recognizer.AnalyzeAsync("0123456789abcdef", ["PERSON"]);

        results.Should().ContainSingle();
        results[0].Start.Should().Be(10);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldDropEntityType_NotAmongTheRequestedEntities()
    {
        // Azure returns both Person and Address, but this call only requested PERSON
        var recognizer = BuildRecognizer(
            ["PERSON", "ADDRESS"],
            BuildResponse("John 221B Baker St", ("Person", 0, 4, 0.9), ("Address", 5, 13, 0.9)));

        var results = await recognizer.AnalyzeAsync("John 221B Baker St", ["PERSON"]);

        results.Should().ContainSingle();
        results[0].EntityType.Should().Be("PERSON");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldClampScore_ToTheValidRange()
    {
        var recognizer = BuildRecognizer(["PERSON"], BuildResponse("text", ("Person", 0, 4, 1.5)));

        var results = await recognizer.AnalyzeAsync("text", ["PERSON"]);

        results[0].Score.Should().Be(EntityRecognizer.MaxScore);
    }

    [Fact]
    public void BuildResponse_ShouldProduceValidJson_UnderACommaDecimalCulture()
    {
        var previous = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("de-DE");

            BuildResponse("text", ("Person", 0, 4, 0.9)).Should().Contain("\"confidenceScore\": 0.9");
        }
        finally
        {
            CultureInfo.CurrentCulture = previous;
        }
    }

    // ---- fail-closed by default -----------------------------------------------------------------

    [Fact]
    public void FailOpen_ShouldDefaultToFalse()
    {
        new AzurePiiOptions { SupportedEntities = [], Endpoint = "https://x" }.FailOpen.Should().BeFalse();
    }

    [Theory]
    [InlineData(HttpStatusCode.Unauthorized, 1)]
    [InlineData(HttpStatusCode.TooManyRequests, 3)]
    [InlineData(HttpStatusCode.InternalServerError, 3)]
    public async Task AnalyzeAsync_ShouldThrowByDefault_OnAnErrorStatus(HttpStatusCode status, int expectedRequests)
    {
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var recognizer = BuildRecognizer(handler, ["PERSON"]);

        var act = async () => await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        (await act.Should().ThrowAsync<AzurePiiException>()).Which.StatusCode.Should().Be(status);
        handler.Calls.Should().Be(expectedRequests);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("""{ "results": { "documents": [], "errors": [] } }""")]
    [InlineData("""{ "error": { "code": "InternalServerError", "message": "model not loaded" } }""")]
    public async Task AnalyzeAsync_ShouldThrowByDefault_WhenA200IsNotTheExpectedShape(string body)
    {
        var recognizer = BuildRecognizer(["PERSON"], body);

        var act = async () => await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        await act.Should().ThrowAsync<AzurePiiException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldPropagateException_WhenFailClosedAndClientThrows()
    {
        var recognizer = BuildRecognizer(["PERSON"], throwing: new InvalidOperationException("azure is down"));

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrowTimeoutException_NotCancellation_WhenTheInternalTimeoutFires()
    {
        var recognizer = BuildRecognizer(["PERSON"], delay: TimeSpan.FromSeconds(30), timeout: TimeSpan.FromMilliseconds(50));

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        var exception = (await act.Should().ThrowAsync<TimeoutException>()).Which;
        exception.Message.Should().Contain("timeout");
        exception.InnerException.Should().BeAssignableTo<OperationCanceledException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldPropagateCancellation_WhenCallerTokenIsCanceled()
    {
        var recognizer = BuildRecognizer(["PERSON"], delay: TimeSpan.FromSeconds(30));
        using var cts = new CancellationTokenSource();

        var task = recognizer.AnalyzeAsync("text", ["PERSON"], cts.Token).AsTask();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldPropagateCancellation_EvenWhenFailOpen()
    {
        Exception? observed = null;
        var recognizer = BuildRecognizer(["PERSON"], delay: TimeSpan.FromSeconds(30), failOpen: true, onError: ex => observed = ex);
        using var cts = new CancellationTokenSource();

        var task = recognizer.AnalyzeAsync("text", ["PERSON"], cts.Token).AsTask();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        observed.Should().BeNull();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrowAzurePiiException_WhenAzureReportsDocumentError()
    {
        var recognizer = BuildRecognizer(["PERSON"], responseJson: DocumentErrorResponse("InvalidDocument", "bad doc"));

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        (await act.Should().ThrowAsync<AzurePiiException>()).Which.Code.Should().Be("InvalidDocument");
    }

    // ---- blank input ----------------------------------------------------------------------------

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(" \t\r\n ")]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WithoutAnyHttpCall_ForBlankText(string? text)
    {
        // answering 500 proves the point: had a request been made, fail-closed would have thrown
        var handler = new ScriptedHandler(ScriptedHandler.Status(HttpStatusCode.InternalServerError));
        var recognizer = BuildRecognizer(handler, ["PERSON"]);

        var results = await recognizer.AnalyzeAsync(text!, ["PERSON"]);

        results.Should().BeEmpty();
        handler.Calls.Should().Be(0);
    }

    // ---- fail-open: an explicit opt-in, for transient conditions only ---------------------------

    [Theory]
    [InlineData(HttpStatusCode.TooManyRequests)]
    [InlineData(HttpStatusCode.InternalServerError)]
    [InlineData(HttpStatusCode.ServiceUnavailable)]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WhenFailOpen_AndATransientStatusOutlastsTheRetries(HttpStatusCode status)
    {
        Exception? observed = null;
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var recognizer = BuildRecognizer(handler, ["PERSON"], failOpen: true, onError: ex => observed = ex);

        var results = await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        results.Should().BeEmpty();
        handler.Calls.Should().Be(3);
        observed.Should().BeOfType<AzurePiiException>().Which.StatusCode.Should().Be(status);
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WhenFailOpenAndTheNetworkFails()
    {
        Exception? observed = null;
        var recognizer = BuildRecognizer(
            ["PERSON"],
            throwing: new HttpRequestException("azure is unreachable"),
            failOpen: true,
            onError: ex => observed = ex);

        var results = await recognizer.AnalyzeAsync("text", ["PERSON"]);

        results.Should().BeEmpty();
        observed.Should().BeOfType<HttpRequestException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldReturnEmpty_WhenFailOpenAndClientExceedsTimeout()
    {
        Exception? observed = null;
        var recognizer = BuildRecognizer(
            ["PERSON"], delay: TimeSpan.FromSeconds(30), timeout: TimeSpan.FromMilliseconds(50), failOpen: true, onError: ex => observed = ex);

        var results = await recognizer.AnalyzeAsync("text", ["PERSON"]);

        results.Should().BeEmpty();
        observed.Should().BeOfType<TimeoutException>();
    }

    [Theory]
    [InlineData(HttpStatusCode.BadRequest)]
    [InlineData(HttpStatusCode.Unauthorized)]
    [InlineData(HttpStatusCode.Forbidden)]
    [InlineData(HttpStatusCode.NotFound)]
    public async Task AnalyzeAsync_ShouldThrow_EvenWhenFailOpen_OnAConfigurationError(HttpStatusCode status)
    {
        Exception? observed = null;
        var handler = new ScriptedHandler(ScriptedHandler.Status(status));
        var recognizer = BuildRecognizer(handler, ["PERSON"], failOpen: true, onError: ex => observed = ex);

        var act = async () => await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        (await act.Should().ThrowAsync<AzurePiiException>()).Which.StatusCode.Should().Be(status);
        handler.Calls.Should().Be(1);
        observed.Should().BeNull("OnError is only for failures that were swallowed");
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{ "results": { "documents": [], "errors": [] } }""")]
    public async Task AnalyzeAsync_ShouldThrow_EvenWhenFailOpen_WhenA200IsNotTheExpectedShape(string body)
    {
        var recognizer = BuildRecognizer(["PERSON"], body, failOpen: true);

        var act = async () => await recognizer.AnalyzeAsync("Maximilian Testperson", ["PERSON"]);

        await act.Should().ThrowAsync<AzurePiiException>();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrow_EvenWhenFailOpen_WhenAzureReportsDocumentError()
    {
        // an unsupported language or an invalid document will fail every time - not a transient condition
        var recognizer = BuildRecognizer(
            ["PERSON"],
            responseJson: DocumentErrorResponse("UnsupportedLanguageCode", "language not supported"),
            failOpen: true);

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        (await act.Should().ThrowAsync<AzurePiiException>()).Which.Code.Should().Be("UnsupportedLanguageCode");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldThrow_EvenWhenFailOpen_OnAnUnexpectedException()
    {
        var recognizer = BuildRecognizer(["PERSON"], throwing: new InvalidOperationException("bug"), failOpen: true);

        var act = async () => await recognizer.AnalyzeAsync("text", ["PERSON"]);

        await act.Should().ThrowAsync<InvalidOperationException>();
    }

    // ---- the rest of the contract ---------------------------------------------------------------

    [Fact]
    public void Analyze_ShouldReturnEmpty_BecauseTheRecognizerIsAsyncOnly()
    {
        var recognizer = BuildRecognizer(["PERSON"], BuildResponse("John said hi", ("Person", 0, 4, 0.9)));

        recognizer.Analyze("John said hi", ["PERSON"]).Should().BeEmpty();
        recognizer.RequiresAsync.Should().BeTrue();
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldMergeThroughAnalyzerEngine_AlongsideLocalRecognizers()
    {
        const string text = "email John Smith at john@example.com";
        var personStart = text.IndexOf("John Smith", StringComparison.Ordinal);
        var azureRecognizer = BuildRecognizer(["PERSON"], BuildResponse(text, ("Person", personStart, "John Smith".Length, 0.9)));

        var engine = new AnalyzerEngine(new RecognizerRegistry([new EmailRecognizer(), azureRecognizer]), defaultScoreThreshold: 0);

        var results = await engine.AnalyzeAsync(text);

        results.Should().Contain(r => r.EntityType == "PERSON" && r.Start == personStart);
        results.Should().Contain(r => r.EntityType == "EMAIL_ADDRESS");
    }

    // a span that does not fit the analyzed text would throw when sliced downstream, and silently
    // dropping it would hide a detection: the whole analysis fails instead
    [Theory]
    [InlineData(2, 10)]
    [InlineData(2, int.MaxValue)] // offset + length wraps around to a negative number
    [InlineData(int.MaxValue, int.MaxValue)]
    [InlineData(int.MaxValue, 1)]
    [InlineData(-1, 2)]
    [InlineData(0, 0)]
    [InlineData(0, -4)]
    public async Task AnalyzeAsync_ShouldThrow_WhenASpanDoesNotFitTheText(int offset, int length)
    {
        var recognizer = BuildRecognizer(["PERSON"], BuildResponse("John", ("Person", offset, length, 0.9), ("Person", 0, 4, 0.9)));

        var act = async () => await recognizer.AnalyzeAsync("John", ["PERSON"]);

        await act.Should().ThrowAsync<AzurePiiException>();
    }

    [Theory]
    [InlineData(0, 4, 4, true)]
    [InlineData(3, 1, 4, true)]
    [InlineData(4, 1, 4, false)]
    [InlineData(2, 3, 4, false)]
    [InlineData(2, int.MaxValue, 4, false)]
    [InlineData(int.MaxValue, int.MaxValue, 4, false)]
    [InlineData(int.MaxValue, 1, int.MaxValue, false)]
    [InlineData(-1, 2, 4, false)]
    [InlineData(0, 0, 4, false)]
    [InlineData(0, -1, 4, false)]
    public void IsValidSpan_ShouldBeOverflowSafe(int offset, int length, int textLength, bool expected)
    {
        AzureTextChunker.IsValidSpan(offset, length, textLength).Should().Be(expected);
    }

    private static AzurePiiRecognizer BuildRecognizer(
        IReadOnlyList<string> supportedEntities,
        string? responseJson = null,
        Exception? throwing = null,
        TimeSpan? delay = null,
        TimeSpan? timeout = null,
        bool? failOpen = null,
        double? confidenceThreshold = null,
        IReadOnlyDictionary<string, string>? categoryMap = null,
        Action<Exception>? onError = null) =>
        BuildRecognizer(new FakeAzureHandler(responseJson, throwing, delay), supportedEntities, timeout, failOpen, confidenceThreshold, categoryMap, onError);

    private static AzurePiiRecognizer BuildRecognizer(
        HttpMessageHandler handler,
        IReadOnlyList<string> supportedEntities,
        TimeSpan? timeout = null,
        bool? failOpen = null,
        double? confidenceThreshold = null,
        IReadOnlyDictionary<string, string>? categoryMap = null,
        Action<Exception>? onError = null)
    {
        // failOpen is only set when a test asks for it, so everything else runs on the shipped default
        var options = new AzurePiiOptions
        {
            SupportedEntities = supportedEntities,
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            Timeout = timeout ?? TimeSpan.FromSeconds(10),
            FailOpen = failOpen ?? new AzurePiiOptions { SupportedEntities = [], Endpoint = "https://x" }.FailOpen,
            ConfidenceThreshold = confidenceThreshold,
            CategoryMap = categoryMap,
            OnError = onError,
        };

        // retries are exercised for real, but without sleeping between them
        var client = new AzurePiiClient(new HttpClient(handler), options) { DelayAsync = (_, _) => Task.CompletedTask };
        return new AzurePiiRecognizer(client, options);
    }

    // builds the service's answer for the given analyzed text: like the real service, each entity
    // carries the text at its offset (the client rejects an answer where the two disagree)
    private static string BuildResponse(string text, params (string Category, int Offset, int Length, double Score)[] entities)
    {
        // the numbers must be formatted invariantly: under a comma-decimal culture (de-DE, pl-PL, ...)
        // a plain interpolation would emit 0,9 and the response would no longer be valid JSON
        var entityJson = string.Join(",", entities.Select(e =>
        {
            var matched = AzureTextChunker.IsValidSpan(e.Offset, e.Length, text.Length) ? text.Substring(e.Offset, e.Length) : "x";
            return $$"""{ "text": {{JsonSerializer.Serialize(matched)}}, "category": "{{e.Category}}", "offset": {{e.Offset.ToString(CultureInfo.InvariantCulture)}}, "length": {{e.Length.ToString(CultureInfo.InvariantCulture)}}, "confidenceScore": {{e.Score.ToString(CultureInfo.InvariantCulture)}} }""";
        }));
        return $$"""{ "results": { "documents": [ { "id": "1", "entities": [ {{entityJson}} ] } ] } }""";
    }

    private static string DocumentErrorResponse(string code, string message) =>
        $$"""{ "results": { "documents": [], "errors": [ { "id": "1", "error": { "code": "{{code}}", "message": "{{message}}" } } ] } }""";

    private sealed class FakeAzureHandler(string? responseJson, Exception? throwing = null, TimeSpan? delay = null) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (delay is { } d)
            {
                await Task.Delay(d, cancellationToken).ConfigureAwait(false);
            }

            if (throwing is not null)
            {
                throw throwing;
            }

            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    responseJson ?? """{ "results": { "documents": [ { "id": "1", "entities": [] } ] } }""",
                    Encoding.UTF8,
                    "application/json"),
            };
        }
    }
}
