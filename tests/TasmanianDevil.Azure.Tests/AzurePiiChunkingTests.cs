using System.Globalization;
using System.Text;
using TasmanianDevil.Azure;
using FluentAssertions;
using Xunit;

namespace TasmanianDevil.Azure.Tests;

public class AzurePiiChunkingTests
{
    private const string Email = "jane.testperson@example.com";
    private const string Person = "Maximilian Testperson";

    // ---- the splitter ---------------------------------------------------------------------------

    [Fact]
    public void Split_ShouldReturnOneChunkCoveringTheText_WhenWithinTheLimit()
    {
        AzureTextChunker.Split("hello world", 5120, 512).Should().Equal(new AzureTextChunk(0, 11));
        AzureTextChunker.Split("", 5120, 512).Should().Equal(new AzureTextChunk(0, 0));
    }

    [Fact]
    public void Split_ShouldCountScalarValues_NotUtf16CodeUnits()
    {
        // 5,120 emoji are 10,240 UTF-16 code units but exactly 5,120 scalar values: still one document
        var atLimit = string.Concat(Enumerable.Repeat("\U0001F600", 5120));
        atLimit.Length.Should().Be(10240);

        AzureTextChunker.Split(atLimit, 5120, 512).Should().Equal(new AzureTextChunk(0, 10240));
        AzureTextChunker.Split(atLimit + "\U0001F600", 5120, 512).Should().HaveCount(2);
    }

    [Theory]
    [InlineData("\U0001F600")] // surrogate pair
    [InlineData("é")] // base letter + combining acute accent
    [InlineData("\U0001F468‍\U0001F469‍\U0001F467")] // family emoji: three emoji joined by ZWJ
    [InlineData("\r\n")]
    public void Split_ShouldNeverCutInsideATextElement(string element)
    {
        var text = string.Concat(Enumerable.Repeat(element, 350));

        var chunks = AzureTextChunker.Split(text, maxTextElements: 100, overlapTextElements: 10);

        chunks.Should().HaveCountGreaterThan(1);
        foreach (var chunk in chunks)
        {
            // every boundary is a multiple of the element's length, i.e. between two whole elements
            (chunk.Start % element.Length).Should().Be(0);
            (chunk.End % element.Length).Should().Be(0);
            new StringInfo(text.Substring(chunk.Start, chunk.Length)).LengthInTextElements.Should().BeLessThanOrEqualTo(100);
        }
    }

    // Found against the live service: it counts a ZWJ sequence, a flag and each Hangul jamo per code
    // point, where StringInfo counts one text element. A chunk sized with StringInfo was rejected.
    [Theory]
    [InlineData("\U0001F469\u200D\U0001F4BB")] // woman technologist: 3 code points, 1 grapheme cluster
    [InlineData("\U0001F1E9\U0001F1EA")] // flag: 2 regional indicators
    [InlineData("\u1100\u1161\u11A8")] // Hangul syllable written as 3 jamo
    [InlineData("\u0E01\u0E33")] // Thai consonant + SARA AM
    public void Split_ShouldSizeChunksTheWayTheServiceCounts_ForGraphemeClustersOfSeveralCodePoints(string cluster)
    {
        var text = string.Concat(Enumerable.Repeat(cluster, 6000 / cluster.EnumerateRunes().Count()));
        new StringInfo(text).LengthInTextElements.Should().BeLessThan(5120, "sized the .NET way this text is a single document");

        var chunks = AzureTextChunker.Split(text, 5120, 512);

        chunks.Should().HaveCountGreaterThan(1);
        foreach (var chunk in chunks)
        {
            (chunk.Start % cluster.Length).Should().Be(0);
            (chunk.End % cluster.Length).Should().Be(0);
            FakeLanguageService.CountTextElements(text.Substring(chunk.Start, chunk.Length)).Should().BeLessThanOrEqualTo(5120);
        }
    }

    [Fact]
    public void Split_ShouldCutBetweenScalarValues_WhenOneGraphemeClusterExceedsTheBudget()
    {
        // one base letter carrying 300 combining marks, twice
        var text = string.Concat(Enumerable.Repeat("e" + new string('\u0301', 300), 2));

        var chunks = AzureTextChunker.Split(text, maxTextElements: 100, overlapTextElements: 10);

        chunks[0].Start.Should().Be(0);
        chunks[^1].End.Should().Be(text.Length);
        for (var i = 0; i < chunks.Count; i++)
        {
            chunks[i].Length.Should().BeLessThanOrEqualTo(100);
            if (i > 0)
            {
                chunks[i].Start.Should().BeGreaterThan(chunks[i - 1].Start).And.BeLessThanOrEqualTo(chunks[i - 1].End);
            }
        }
    }

    [Fact]
    public void Split_ShouldHoldItsInvariants_OnRandomUnicodeText()
    {
        string[] units = ["a", "b", " ", "\n", "\r\n", "é", "e\u0301", "\U0001F600", "\U0001F469\u200D\U0001F4BB", "\U0001F1E9\U0001F1EA", "\u1100\u1161\u11A8", "\u0E01\u0E33", "\U0001F44D\U0001F3FD", "1\uFE0F\u20E3", "\uD83D"];
        var random = new Random(20261211);

        for (var round = 0; round < 3000; round++)
        {
            var max = random.Next(64, 400);
            var overlap = random.Next(0, max / 2 + 1);
            var builder = new StringBuilder();
            var length = random.Next(0, 4 * max);
            while (builder.Length < length)
            {
                builder.Append(units[random.Next(units.Length)]);
            }

            var text = builder.ToString();
            var chunks = AzureTextChunker.Split(text, max, overlap);

            chunks[0].Start.Should().Be(0);
            chunks[^1].End.Should().Be(text.Length);
            for (var i = 0; i < chunks.Count; i++)
            {
                var chunk = text.Substring(chunks[i].Start, chunks[i].Length);
                chunk.EnumerateRunes().Count().Should().BeLessThanOrEqualTo(max);
                FakeLanguageService.CountTextElements(chunk).Should().BeLessThanOrEqualTo(max);

                if (i > 0)
                {
                    chunks[i].Start.Should().BeGreaterThan(chunks[i - 1].Start, "every chunk must make progress");
                    chunks[i].End.Should().BeGreaterThan(chunks[i - 1].End);
                    var shared = text[chunks[i].Start..chunks[i - 1].End];
                    shared.EnumerateRunes().Count().Should().BeGreaterThanOrEqualTo(overlap, "consecutive chunks share at least the overlap");
                }

                if (chunks[i].Start > 0)
                {
                    (char.IsLowSurrogate(text[chunks[i].Start]) && char.IsHighSurrogate(text[chunks[i].Start - 1]))
                        .Should().BeFalse("a cut must not fall inside a surrogate pair");
                }
            }
        }
    }

    [Fact]
    public void Split_ShouldCoverTheWholeText_WithTheConfiguredOverlapBetweenConsecutiveChunks()
    {
        var text = string.Concat(Enumerable.Repeat("x", 1000));

        var chunks = AzureTextChunker.Split(text, maxTextElements: 100, overlapTextElements: 20);

        chunks[0].Start.Should().Be(0);
        chunks[^1].End.Should().Be(text.Length);
        for (var i = 1; i < chunks.Count; i++)
        {
            (chunks[i - 1].End - chunks[i].Start).Should().Be(20, "consecutive chunks share exactly the overlap");
            chunks[i].End.Should().BeGreaterThan(chunks[i - 1].End, "every chunk must make progress");
        }
    }

    [Fact]
    public void Split_ShouldPreferToCutAtWhitespaceNearTheLimit()
    {
        var text = string.Concat(Enumerable.Repeat("lorem ipsum ", 100));

        var chunks = AzureTextChunker.Split(text, maxTextElements: 100, overlapTextElements: 10);

        foreach (var chunk in chunks.SkipLast(1))
        {
            text[chunk.End - 1].Should().Be(' ', "a cut should fall right after whitespace, not inside a word");
            chunk.Length.Should().BeGreaterThan(100 - 25, "the cut may only back up a little from the limit");
        }
    }

    [Fact]
    public void Split_ShouldCutAtTheLimit_WhenThereIsNoWhitespaceNearby()
    {
        var chunks = AzureTextChunker.Split(new string('x', 250), maxTextElements: 100, overlapTextElements: 0);

        chunks.Should().Equal(new AzureTextChunk(0, 100), new AzureTextChunk(100, 100), new AzureTextChunk(200, 50));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(100, -1)]
    [InlineData(100, 51)]
    public void Split_ShouldRejectInvalidLimits(int maxTextElements, int overlap)
    {
        var act = () => AzureTextChunker.Split("text", maxTextElements, overlap);

        act.Should().Throw<ArgumentOutOfRangeException>();
    }

    [Theory]
    [InlineData(0, 512, 5)]
    [InlineData(5120, -1, 5)]
    [InlineData(5120, 2561, 5)]
    [InlineData(5120, 512, 0)]
    public void Ctor_ShouldRejectInvalidChunkingOptions(int maxTextElements, int overlap, int maxDocuments)
    {
        using var httpClient = new HttpClient();

        var act = () => new AzurePiiClient(httpClient, new AzurePiiOptions
        {
            SupportedEntities = ["PERSON"],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            MaxDocumentTextElements = maxTextElements,
            ChunkOverlapTextElements = overlap,
            MaxDocumentsPerRequest = maxDocuments,
        });

        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Options_ShouldDefaultToTheDocumentedServiceLimits()
    {
        var options = new AzurePiiOptions { SupportedEntities = ["PERSON"], Endpoint = "https://x", SubscriptionKey = "key" };

        options.MaxDocumentTextElements.Should().Be(5120);
        options.MaxDocumentsPerRequest.Should().Be(5);
        options.ChunkOverlapTextElements.Should().BeInRange(200, 1000);
    }

    // ---- merging --------------------------------------------------------------------------------

    private static readonly AzureTextChunk[] TwoChunks = [new(0, 100), new(60, 100)];

    // 160 characters of filler with the two names of the tests below at offsets 45 and 90
    private static readonly string MergeText =
        (new string('.', 45) + "Maximilian Testperson" + new string('.', 24) + "Jane Testperson").PadRight(160, '.');

    [Fact]
    public void Merge_ShouldKeepOne_WhenTheSameSpanAndCategoryComeFromTwoChunks()
    {
        var merged = AzureTextChunker.Merge(MergeText, TwoChunks,
        [
            [new AzurePiiEntity("Jane", "Person", null, 70, 4, 0.8)],
            [new AzurePiiEntity("Jane", "Person", null, 70, 4, 0.9)],
        ]);

        merged.Should().ContainSingle().Which.ConfidenceScore.Should().Be(0.9, "the more confident duplicate wins");
    }

    [Fact]
    public void Merge_ShouldCombineOverlappingSameCategorySpans_FromAdjacentChunks()
    {
        // the first chunk [0,100) ends inside one name; the second [60,160) starts inside another
        var merged = AzureTextChunker.Merge(MergeText, TwoChunks,
        [
            [new AzurePiiEntity("Maximilian Testperson", "Person", null, 45, 21, 0.9), new AzurePiiEntity("Jane Testp", "Person", null, 90, 10, 0.6)],
            [new AzurePiiEntity("person", "Person", null, 60, 6, 0.6), new AzurePiiEntity("Jane Testperson", "Person", null, 90, 15, 0.9)],
        ]);

        merged.Select(e => e.Text).Should().Equal("Maximilian Testperson", "Jane Testperson");
    }

    // an entity longer than the overlap is seen only in part by each chunk; neither part may be lost
    [Fact]
    public void Merge_ShouldTakeTheUnion_WhenEachChunkSawOnlyPartOfAnEntity()
    {
        var merged = AzureTextChunker.Merge(MergeText, TwoChunks,
        [
            [new AzurePiiEntity(MergeText[45..100], "Address", null, 45, 55, 0.7)],
            [new AzurePiiEntity(MergeText[60..140], "Address", null, 60, 80, 0.9)],
        ]);

        var entity = merged.Should().ContainSingle().Which;
        (entity.Offset, entity.Length, entity.ConfidenceScore).Should().Be((45, 95, 0.9));
        entity.Text.Should().Be(MergeText[45..140]);
    }

    [Fact]
    public void Merge_ShouldKeepBoth_WhenOverlappingSpansHaveDifferentCategories()
    {
        var merged = AzureTextChunker.Merge(MergeText, TwoChunks,
        [
            [new AzurePiiEntity("example.com", "URL", null, 80, 11, 0.8)],
            [new AzurePiiEntity("jane@example.com", "Email", null, 75, 16, 0.9)],
        ]);

        merged.Should().HaveCount(2);
    }

    [Fact]
    public void Merge_ShouldNotTouchOverlappingSpans_FromTheSameChunk()
    {
        var merged = AzureTextChunker.Merge(MergeText, TwoChunks,
        [
            [new AzurePiiEntity("Jane Testperson", "Person", null, 10, 15, 0.9), new AzurePiiEntity("Testperson", "Person", null, 15, 10, 0.5)],
            [],
        ]);

        merged.Should().HaveCount(2);
    }

    // ---- the client, end to end against a service that enforces the documented limits -----------

    [Fact]
    public async Task DetectAsync_ShouldSendASingleRequestWithOneDocument_ForAShortText()
    {
        const string text = "Please call Maximilian Testperson tomorrow.";
        var service = new FakeLanguageService { Needles = { [Person] = "Person" } };
        var client = BuildClient(service);

        var result = await client.DetectAsync(text, "en");

        service.Requests.Should().ContainSingle().Which.Should().Equal(("1", text));
        result.Entities.Should().ContainSingle().Which.Should().Be(new AzurePiiEntity(Person, "Person", null, 12, Person.Length, 0.9));
    }

    [Fact]
    public async Task DetectAsync_ShouldFindEntitiesAnywhereInATextOverTheLimit_WithOffsetsIntoTheOriginalString()
    {
        var text = BuildLongText(out var firstCut);
        var emailAt = text.IndexOf(Email, StringComparison.Ordinal);
        var personAt = text.IndexOf(Person, StringComparison.Ordinal);

        // preconditions that make this test mean something: the text is over the limit, text elements
        // and UTF-16 code units disagree, the first cut falls inside the e-mail address, and the name
        // lies beyond the first two chunks
        new StringInfo(text).LengthInTextElements.Should().BeGreaterThan(2 * 5120).And.BeLessThan(text.Length);
        firstCut.Should().BeInRange(emailAt + 1, emailAt + Email.Length - 1);
        var chunks = AzureTextChunker.Split(text, 5120, 512);
        chunks.Should().HaveCount(3);
        personAt.Should().BeGreaterThan(chunks[1].End);

        var service = new FakeLanguageService { Needles = { [Email] = "Email", [Person] = "Person" } };
        var client = BuildClient(service);

        var result = await client.DetectAsync(text, "en");

        // one request carrying all three chunks, none of which the service found too large
        service.Requests.Should().ContainSingle().Which.Select(d => d.Id).Should().Equal("1", "2", "3");

        // the straddling address is reported once and whole (not the fragment the first chunk saw),
        // and the name in the last chunk is found - both at their positions in the original text
        result.Entities.Should().HaveCount(2);
        result.Entities[0].Should().Be(new AzurePiiEntity(Email, "Email", null, emailAt, Email.Length, 0.9));
        result.Entities[1].Should().Be(new AzurePiiEntity(Person, "Person", null, personAt, Person.Length, 0.9));
        foreach (var entity in result.Entities)
        {
            text.Substring(entity.Offset, entity.Length).Should().Be(entity.Text);
        }
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldReturnAbsoluteSpans_ForATextOverTheLimit_ThroughTheRecognizer()
    {
        // the reported defect: 6,000 characters with a name at the end used to yield nothing at all
        var text = new string('x', 6000).Insert(3000, " ") + " " + Person;
        var service = new FakeLanguageService { Needles = { [Person] = "Person" } };
        var options = Options();
        var recognizer = new AzurePiiRecognizer(new AzurePiiClient(new HttpClient(service), options), options);

        var results = await recognizer.AnalyzeAsync(text, ["PERSON"]);

        results.Should().ContainSingle();
        text[results[0].Start..results[0].End].Should().Be(Person);
    }

    [Fact]
    public async Task DetectAsync_ShouldNotSplitSurrogatePairs_WhenChunkingEmojiText()
    {
        var text = string.Concat(Enumerable.Repeat("\U0001F600", 6000)) + " " + Person;
        var service = new FakeLanguageService { Needles = { [Person] = "Person" } };
        var client = BuildClient(service);

        var result = await client.DetectAsync(text, "en");

        service.AllDocuments.Should().HaveCount(2);
        foreach (var (_, document) in service.AllDocuments)
        {
            char.IsLowSurrogate(document[0]).Should().BeFalse();
            char.IsHighSurrogate(document[^1]).Should().BeFalse();
        }

        result.Entities.Should().ContainSingle().Which.Offset.Should().Be(12001);
    }

    [Fact]
    public async Task DetectAsync_ShouldReturnAnEntityFoundByTwoChunks_OnlyOnce()
    {
        // chunks are [0,100) and [60,160) and [120,178): the needle at 70 is whole in the first two
        const string needle = "NEEDLE01";
        var text = new string('a', 70) + needle + new string('b', 100);
        var service = new FakeLanguageService { MaxTextElementsPerDocument = 100, Needles = { [needle] = "Person" } };
        var client = BuildClient(service, maxTextElements: 100, overlap: 40);

        var result = await client.DetectAsync(text, "en");

        service.AllDocuments.Count(d => d.Text.Contains(needle, StringComparison.Ordinal)).Should().Be(2);
        result.Entities.Should().ContainSingle().Which.Should().Be(new AzurePiiEntity(needle, "Person", null, 70, needle.Length, 0.9));
    }

    [Fact]
    public async Task DetectAsync_ShouldBatchChunks_UpToTheServiceLimitOfFiveDocumentsPerRequest()
    {
        var text = string.Concat(Enumerable.Repeat("lorem ", 5000)) + Person;
        var expectedChunks = AzureTextChunker.Split(text, 5120, 512).Count;
        expectedChunks.Should().BeInRange(6, 10);

        // the fake answers HTTP 400 to more than five documents, as the service does
        var service = new FakeLanguageService { Needles = { [Person] = "Person" } };
        var client = BuildClient(service);

        var result = await client.DetectAsync(text, "en");

        service.Requests.Select(r => r.Count).Should().Equal(5, expectedChunks - 5);
        service.AllDocuments.Select(d => d.Id).Should().OnlyHaveUniqueItems();
        result.Entities.Should().ContainSingle().Which.Offset.Should().Be(text.Length - Person.Length);
    }

    [Fact]
    public async Task DetectAsync_ShouldHonourACustomDocumentsPerRequestLimit()
    {
        var text = string.Concat(Enumerable.Repeat("lorem ", 150));
        var service = new FakeLanguageService { MaxTextElementsPerDocument = 100, MaxDocumentsPerRequest = 2 };
        var client = BuildClient(service, maxTextElements: 100, overlap: 10, maxDocuments: 2);

        await client.DetectAsync(text, "en");

        service.Requests.Should().HaveCountGreaterThan(2);
        service.Requests.Should().OnlyContain(r => r.Count <= 2);
    }

    [Fact]
    public async Task DetectAsync_ShouldFailTheWholeCall_WhenAnyChunkGetsADocumentError()
    {
        // the name in the first chunk is detected fine; a later chunk is rejected by the service
        var text = Person + " " + string.Concat(Enumerable.Repeat("lorem ", 2000)) + "REJECTME";
        var service = new FakeLanguageService
        {
            Needles = { [Person] = "Person" },
            RejectDocument = document => document.Contains("REJECTME", StringComparison.Ordinal),
        };
        var client = BuildClient(service);

        var act = async () => await client.DetectAsync(text, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().Be("InvalidDocument");
        exception.IsTransient.Should().BeFalse();
        exception.OuterCode.Should().Be("InvalidArgument");

        // codes only: neither the service's message nor anything of the text
        exception.Message.Should().Contain("InvalidArgument > InvalidDocument")
            .And.NotContain("simulated rejection").And.NotContain("lorem").And.NotContain(Person);
    }

    [Fact]
    public async Task DetectAsync_ShouldFailTheWholeCall_WhenTheResponseOmitsAChunk()
    {
        var text = Person + " " + string.Concat(Enumerable.Repeat("lorem ", 2000)) + "OMITME";
        var service = new FakeLanguageService
        {
            Needles = { [Person] = "Person" },
            OmitDocument = document => document.Contains("OMITME", StringComparison.Ordinal),
        };
        var client = BuildClient(service);

        var act = async () => await client.DetectAsync(text, "en");

        (await act.Should().ThrowAsync<AzurePiiException>()).Which.Message.Should().Contain("no result for 1 of the 3");
    }

    [Fact]
    public async Task DetectAsync_ShouldSurfaceTheDocumentTooLargeError_WhenChunkingIsConfiguredAboveTheServiceLimit()
    {
        // what happened to every long text before chunking existed, now at least loud and specific
        var text = string.Concat(Enumerable.Repeat("lorem ", 1000)) + Person;
        var service = new FakeLanguageService { Needles = { [Person] = "Person" } };
        var client = BuildClient(service, maxTextElements: 100_000, overlap: 512);

        var act = async () => await client.DetectAsync(text, "en");

        var exception = (await act.Should().ThrowAsync<AzurePiiException>()).Which;
        exception.Code.Should().Be("InvalidDocument");
        exception.Message.Should().Contain("InvalidDocument").And.NotContain("too large");
    }

    [Fact]
    public async Task DetectAsync_ShouldNotSendWhitespaceOnlyChunks()
    {
        // the service rejects a blank document; a long run of whitespace must not fail the text
        var text = Email + new string(' ', 12000) + Person;
        var service = new FakeLanguageService { Needles = { [Email] = "Email", [Person] = "Person" } };
        var client = BuildClient(service);

        var result = await client.DetectAsync(text, "en");

        service.AllDocuments.Should().HaveCount(2).And.OnlyContain(d => !string.IsNullOrWhiteSpace(d.Text));
        result.Entities.Select(e => (e.Text, e.Offset)).Should().Equal((Email, 0), (Person, text.Length - Person.Length));
    }

    [Theory]
    [InlineData("")]
    [InlineData("  \r\n\t ")]
    public async Task DetectAsync_ShouldAnswerBlankTextWithoutCallingTheService(string text)
    {
        var service = new FakeLanguageService();
        var client = BuildClient(service);

        var result = await client.DetectAsync(text, "en");

        service.Requests.Should().BeEmpty();
        result.Entities.Should().BeEmpty();
    }

    [Fact]
    public async Task DetectAsync_ShouldPassThroughTheServiceRedactedText_ForASingleDocument()
    {
        var service = new FakeLanguageService { Needles = { [Person] = "Person" } };
        var client = BuildClient(service, passthroughRedactedText: true);

        var result = await client.DetectAsync("Call " + Person, "en");

        result.RedactedText.Should().Be("<service redacted text>");
    }

    [Fact]
    public async Task DetectAsync_ShouldMaskTheMergedEntities_AsRedactedText_ForAChunkedText()
    {
        var text = BuildLongText(out _);
        var service = new FakeLanguageService { Needles = { [Email] = "Email", [Person] = "Person" } };
        var client = BuildClient(service, passthroughRedactedText: true);

        var result = await client.DetectAsync(text, "en");

        result.RedactedText.Should().Be(text
            .Replace(Email, new string('*', Email.Length), StringComparison.Ordinal)
            .Replace(Person, new string('*', Person.Length), StringComparison.Ordinal));
    }

    // Layout, in scalar values: 100 emoji and 100 letters with a combining mark (300 scalar values,
    // 400 UTF-16 code units), words up to 4801, an unbroken run up to 5110, then an e-mail address across the hard
    // limit at 5120 (no whitespace within reach, so the cut cannot dodge it), more than 9,000 further
    // elements of words, and a name at the very end - in the third chunk.
    private static string BuildLongText(out int firstCut)
    {
        var builder = new StringBuilder();
        for (var i = 0; i < 100; i++)
        {
            builder.Append("\U0001F600").Append("é");
        }

        builder.Append(' ');
        builder.Insert(builder.Length, "lorem ", 750);
        builder.Append('x', 5110 - 4801);

        builder.ToString().EnumerateRunes().Count().Should().Be(5110);
        firstCut = builder.Length + 10;

        builder.Append(Email).Append(' ');
        builder.Insert(builder.Length, "ipsum ", 1500);
        builder.Append(Person).Append('.');
        return builder.ToString();
    }

    private static AzurePiiOptions Options(
        int maxTextElements = 5120, int overlap = 512, int maxDocuments = 5, bool passthroughRedactedText = false) => new()
        {
            SupportedEntities = ["PERSON", "EMAIL_ADDRESS"],
            Endpoint = "https://my-resource.cognitiveservices.azure.com",
            SubscriptionKey = "key",
            MaxDocumentTextElements = maxTextElements,
            ChunkOverlapTextElements = overlap,
            MaxDocumentsPerRequest = maxDocuments,
            PassthroughRedactedText = passthroughRedactedText,
        };

    private static AzurePiiClient BuildClient(
        FakeLanguageService service, int maxTextElements = 5120, int overlap = 512, int maxDocuments = 5, bool passthroughRedactedText = false) =>
        new(new HttpClient(service), Options(maxTextElements, overlap, maxDocuments, passthroughRedactedText));
}
