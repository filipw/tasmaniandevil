using System.Globalization;
using System.Net;
using System.Text;
using TasmanianDevil.Azure;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Azure.Tests;

/// <summary>
/// End-to-end checks of the assumptions the chunking and error handling make about the real service
/// (document limit, per-request document limit, error shape, category names). Gated behind
/// <c>AZURE_LANGUAGE_ENDPOINT</c> / <c>AZURE_LANGUAGE_KEY</c> like the other e2e tests; skipped otherwise.
/// All text is synthetic. Each test makes one or two requests.
/// </summary>
public class AzureLanguagePiiChunkingE2ETests
{
    private const string Filler = "The quick brown fox jumps over the lazy dog. ";

    private static readonly string Endpoint = Environment.GetEnvironmentVariable("AZURE_LANGUAGE_ENDPOINT") ?? "";
    private static readonly string Key = Environment.GetEnvironmentVariable("AZURE_LANGUAGE_KEY") ?? "";

    [AzureLanguageFact]
    public async Task DetectAsync_ShouldReturnOffsetsIntoTheOriginalText_ForATextOverTheDocumentLimit_AgainstTheLiveService()
    {
        // emoji (surrogate pairs) and combining marks first, so text elements and UTF-16 code units
        // disagree for everything that follows; the PII sits at the very end, in the last chunk
        var builder = new StringBuilder();
        for (var i = 0; i < 100; i++)
        {
            builder.Append("\U0001F600 ").Append("café ");
        }

        builder.Insert(builder.Length, Filler, 260);
        var tailStart = builder.Length;
        builder.Append("My name is John Smith and my phone number is 425-882-8080.");
        var text = builder.ToString();
        new StringInfo(text).LengthInTextElements.Should().BeGreaterThan(2 * 5120);

        using var client = new AzurePiiClient(Options());

        var result = await client.DetectAsync(text, "en");

        result.Entities.Should().Contain(e => e.Category == "Person" && e.Offset >= tailStart);
        result.Entities.Should().Contain(e => e.Category == "PhoneNumber" && e.Offset >= tailStart);
        foreach (var entity in result.Entities)
        {
            text.Substring(entity.Offset, entity.Length).Should().Be(entity.Text);
        }
    }

    // The service counts an emoji ZWJ sequence, a flag and each Hangul jamo per code point, where
    // StringInfo counts one text element. This text is one document by StringInfo's count and too
    // large by the service's; a splitter sized with StringInfo had its chunk rejected.
    [AzureLanguageFact]
    public async Task DetectAsync_ShouldSplitTheWayTheServiceCounts_ForMultiCodePointGraphemeClusters_AgainstTheLiveService()
    {
        var builder = new StringBuilder();
        for (var i = 0; i < 700; i++)
        {
            builder.Append("\U0001F469\u200D\U0001F4BB \U0001F1E9\U0001F1EA \u1100\u1161\u11A8 ");
        }

        var tailStart = builder.Length;
        builder.Append("My name is John Smith and my phone number is 425-882-8080.");
        var text = builder.ToString();
        new StringInfo(text).LengthInTextElements.Should().BeLessThan(5120);
        text.EnumerateRunes().Count().Should().BeGreaterThan(5120);

        using var client = new AzurePiiClient(Options());

        var result = await client.DetectAsync(text, "en");

        result.Entities.Should().Contain(e => e.Category == "Person" && e.Offset >= tailStart);
        foreach (var entity in result.Entities)
        {
            text.Substring(entity.Offset, entity.Length).Should().Be(entity.Text);
        }
    }

    [AzureLanguageFact]
    public async Task DetectAsync_ShouldSurfaceTheInnerErrorCode_ForAnOverLimitDocumentSentUnchunked_AgainstTheLiveService()
    {
        var text = string.Concat(Enumerable.Repeat(Filler, 140));
        new StringInfo(text).LengthInTextElements.Should().BeGreaterThan(5120);

        // a limit far above the service's turns chunking off, so the document goes out whole
        using var client = new AzurePiiClient(Options(maxTextElements: 100_000));

        var act = async () => await client.DetectAsync(text, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().Be("InvalidDocument");
        exception.StatusCode.Should().BeNull("a per-document error arrives on an HTTP 200");
    }

    [AzureLanguageFact]
    public async Task DetectAsync_ShouldBeRejected_WhenARequestCarriesMoreThanFiveDocuments_AgainstTheLiveService()
    {
        // six short documents in one request: over the documented limit of five for PII
        var text = string.Concat(Enumerable.Repeat(Filler, 12));
        using var client = new AzurePiiClient(Options(maxTextElements: 100, overlap: 0, maxDocuments: 6));

        var act = async () => await client.DetectAsync(text, "en");

        (await act.Should().ThrowAsync<AzurePiiException>()).Which.StatusCode.Should().Be(HttpStatusCode.BadRequest);
    }

    [AzureLanguageFact]
    public async Task DetectAsync_ShouldReturnCategoriesTheDefaultMapKnows_ForAnIbanAndADate_AgainstTheLiveService()
    {
        using var client = new AzurePiiClient(Options());

        var result = await client.DetectAsync("My IBAN is DE89 3704 0044 0532 0130 00 and I was born on 3 March 1985.", "en");

        result.Entities.Should().Contain(e => e.Category == "InternationalBankingAccountNumber");
        result.Entities.Should().Contain(e => e.Text.Contains("1985", StringComparison.Ordinal) && e.Category == "DateTime");
    }

    private static AzurePiiOptions Options(int maxTextElements = 5120, int overlap = 512, int maxDocuments = 5) => new()
    {
        SupportedEntities = ["PERSON"],
        Endpoint = Endpoint,
        SubscriptionKey = Key,
        MaxDocumentTextElements = maxTextElements,
        ChunkOverlapTextElements = overlap,
        MaxDocumentsPerRequest = maxDocuments,
        MaxRetries = 0,
    };
}
