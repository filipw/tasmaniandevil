using System.Diagnostics;
using FluentAssertions;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;
using TasmanianDevil.Recognizers.Generic;
using TasmanianDevil.Structured;
using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Regression tests for the high-severity findings of the 2026-12-11 code review (IDs in the test
/// comments refer to CODE_REVIEW_2026-12-11.md).
/// </summary>
[Collection(TimingSensitive.Name)]
public class HighSeverityRegressionTests
{
    private const string Key = "0123456789abcdef0123456789abcdef";

    private static readonly string[] All = [];

    // generous: these inputs took tens of seconds (or timed out and were skipped) before the fixes,
    // and take well under a second now. The bound only has to tell those apart on a busy CI machine.
    private static readonly TimeSpan PerfBound = TimeSpan.FromSeconds(30);

    // ---- CORE-1: a pattern that runs out of time must not yield a clean-looking result ----

    [Fact]
    public void Anonymize_ShouldFailClosed_WhenARecognizerTimesOut()
    {
        using var engine = new PiiEngine(extraRecognizers: [new CatastrophicRecognizer()]);
        var hostile = new string('a', 60) + "." + string.Concat(Enumerable.Repeat("a.", 600)) + "!";

        var act = () => engine.Anonymize(hostile + " contact real@example.com");

        act.Should().Throw<RecognizerTimeoutException>();
    }

    // Doubling the input must roughly double the time. A quadratic pattern (or quadratic code around
    // it) quadruples it - a fixed time limit cannot tell the two apart at these sizes.
    [Theory]
    [InlineData("", "a.b-c_d+", "!")]
    [InlineData("", "a.", "!")]
    [InlineData("", "user.name+tag", "!")]
    [InlineData("", "http://a.b/", "!")]
    [InlineData("", "x@", "!")]
    [InlineData("", "@a.", "!")]
    [InlineData("", "aa.bb/", "!")]
    [InlineData("see https://x.com/a", ")", "")]
    [InlineData("see https://x.com/a", "]", "")]
    [InlineData("see x.com/", "})", "")]
    [InlineData("mail ", "'.", "jane@example.com")]
    [InlineData("", "1234 ", "")]
    [InlineData("", "DE89 ", "")]
    public void BuiltInRecognizers_ShouldScaleLinearly(string prefix, string unit, string suffix)
    {
        using var engine = new PiiEngine();
        string Build(int length) => prefix + string.Concat(Enumerable.Repeat(unit, length / unit.Length)) + suffix;

        AssertScalesLinearly(length => engine.Analyze(Build(length)), 100_000);
    }

    // best of three runs at n and at 2n; linear work gives a ratio near 2, quadratic near 4
    private static void AssertScalesLinearly(Action<int> run, int size)
    {
        static TimeSpan Best(Action<int> run, int size)
        {
            var best = TimeSpan.MaxValue;
            for (var i = 0; i < 3; i++)
            {
                var stopwatch = Stopwatch.StartNew();
                run(size);
                if (stopwatch.Elapsed < best)
                {
                    best = stopwatch.Elapsed;
                }
            }

            return best;
        }

        run(size / 10); // warm up: JIT and regex construction

        // a quadratic scan gives a ratio near 4 every time; a linear one measured on a busy machine
        // can exceed the bound once, so only a ratio that stays high over several attempts fails
        var (small, large) = (TimeSpan.Zero, TimeSpan.Zero);
        for (var attempt = 0; attempt < 4; attempt++)
        {
            small = Best(run, size);
            large = Best(run, size * 2);

            // too fast to measure a ratio reliably
            if (large <= TimeSpan.FromMilliseconds(40) || large / small < 3.2)
            {
                break;
            }
        }

        large.Should().BeLessThan(PerfBound);
        if (large > TimeSpan.FromMilliseconds(40))
        {
            (large / small).Should().BeLessThan(3.2, $"{size} characters took {small.TotalMilliseconds:0} ms and {size * 2} took {large.TotalMilliseconds:0} ms");
        }
    }

    [Fact]
    public void BuiltInPatterns_ShouldNotTimeOut_OnALargeBase64Blob()
    {
        using var engine = new PiiEngine();
        var blob = Convert.ToBase64String(Enumerable.Range(0, 300_000).Select(i => (byte)(i * 31)).ToArray());

        var result = engine.Anonymize(blob + " then mail jane@example.com");

        result.Text.Should().EndWith("then mail <EMAIL_ADDRESS>");
    }

    // ---- CORE-2: digits outside ASCII ----

    [Fact]
    public void Analyze_ShouldDetectIdentifiersWrittenWithNonAsciiDigits()
    {
        using var engine = new PiiEngine();
        const string text = "my ssn is ٨٥٦-٤٥-٦٧٨٩ ok";

        var ssn = engine.Analyze(text).Should().ContainSingle(r => r.EntityType == PiiEntities.UsSsn).Which;

        text[ssn.Start..ssn.End].Should().Be("٨٥٦-٤٥-٦٧٨٩");
        engine.Anonymize(text).Text.Should().Be("my ssn is <US_SSN> ok");
    }

    [Theory]
    [InlineData("card ４１１１ １１１１ １１１１ １１１１")]
    [InlineData("SV-Nummer ١٥٠٧٠٦٤٩C١٠٣")]
    [InlineData("Vehicle MH12AB१२३४")]
    [InlineData("phone ०१२३४५६७८९ iban DE८९३७०४००४४०५३२०१३०००")]
    public void Analyze_ShouldNotThrow_OnNonAsciiDigits(string text)
    {
        using var engine = new PiiEngine(new PiiOptions { Countries = ["de", "in", "uk"] });

        var act = () => engine.Analyze(text);

        act.Should().NotThrow();
    }

    [Fact]
    public void Analyze_ShouldValidateAFullWidthCardNumber()
    {
        using var engine = new PiiEngine();

        engine.Anonymize("card ４１１１ １１１１ １１１１ １１１１ end").Text.Should().Be("card <CREDIT_CARD> end");
    }

    // ---- CORE-3: async-only recognizers are never silently skipped ----

    [Fact]
    public void SynchronousApis_ShouldRefuseToRunWithoutAnAsyncOnlyRecognizer()
    {
        using var engine = new PiiEngine(extraRecognizers: [new CodenameRecognizer()]);
        IReadOnlyList<string>[] rows = [["codename bluebird"]];

        var calls = new Action[]
        {
            () => engine.Analyze("codename bluebird"),
            () => engine.Anonymize("codename bluebird"),
            () => engine.Deidentify("codename bluebird"),
            () => engine.AnonymizeJson("""{"note":"codename bluebird"}"""),
            () => engine.AnonymizeCsv(["note"], rows),
            () => engine.AnonymizeBatch(["codename bluebird"]),
            () => engine.AnonymizeBatch(new Dictionary<string, string> { ["note"] = "codename bluebird" }),
        };

        foreach (var call in calls)
        {
            call.Should().Throw<InvalidOperationException>().WithMessage("*Async*");
        }
    }

    [Fact]
    public async Task AsyncStructuredAndBatchApis_ShouldRunAsyncOnlyRecognizers()
    {
        using var engine = new PiiEngine(extraRecognizers: [new CodenameRecognizer()]);
        IReadOnlyList<string>[] rows = [["codename bluebird", "x"]];

        var json = await engine.AnonymizeJsonAsync("""{"note":"codename bluebird","n":[1,"bluebird"]}""");
        var csv = await engine.AnonymizeCsvAsync(["note", "other"], rows);
        var list = await engine.AnonymizeBatchAsync(["codename bluebird", "nothing"]);
        var keyed = await engine.AnonymizeBatchAsync(new Dictionary<string, string> { ["note"] = "codename bluebird" });

        json.Should().Be("""{"note":"codename <CODENAME>","n":[1,"<CODENAME>"]}""");
        csv.Rows[0].Should().Equal("codename <CODENAME>", "x");
        list.Select(r => r.Text).Should().Equal("codename <CODENAME>", "nothing");
        keyed["note"].Text.Should().Be("codename <CODENAME>");
    }

    [Fact]
    public async Task AnalyzeAsync_ShouldObserveCancellation()
    {
        using var engine = new PiiEngine();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        var act = async () => await engine.AnalyzeAsync("mail jane@example.com", cts.Token);

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    // ---- CORE-4: thousands of detections ----

    [Fact]
    public void AnalyzeAndAnonymize_ShouldScaleLinearly_WithTheNumberOfDetections()
    {
        using var engine = new PiiEngine();
        static string Build(int count) =>
            string.Concat(Enumerable.Range(0, count).Select(i => $"ssn 856-45-{1000 + (i % 9000)} mail u{i}@example.com "));

        AssertScalesLinearly(count => engine.Anonymize(Build(count)), 10_000);

        var result = engine.Anonymize(Build(20_000));
        result.Items.Should().HaveCount(40_000);
        result.Text.Should().StartWith("ssn <US_SSN> mail <EMAIL_ADDRESS> ssn <US_SSN>");
    }

    [Fact]
    public void RemoveDuplicates_ShouldKeepItsSemantics()
    {
        RecognizerResult[] results =
        [
            new("A", 0, 10, 0.5),
            new("A", 2, 6, 0.9),   // higher score: kept even though the weaker one contains it
            new("A", 3, 5, 0.4),   // contained in both: dropped
            new("A", 8, 14, 0.5),  // overlaps but is not contained: kept
            new("B", 3, 5, 0.4),   // other entity type: kept
            new("A", 20, 25, 0),   // zero score: dropped
            new("A", 0, 10, 0.5),  // exact duplicate: dropped
        ];

        var kept = EntityRecognizer.RemoveDuplicates(results);

        kept.Select(r => (r.EntityType, r.Start, r.End)).Should().BeEquivalentTo(
            [("A", 2, 6), ("A", 0, 10), ("A", 8, 14), ("B", 3, 5)]);
    }

    // ---- ANON-1: overlapping detections ----

    [Fact]
    public void EncryptThenDecrypt_ShouldRestoreTheOriginal_WhenDetectionsPartiallyOverlap()
    {
        const string text = "call John Smith 555 now";
        RecognizerResult[] detections =
        [
            new("PERSON", 5, 15, 0.8),
            new("PHONE_NUMBER", 11, 19, 0.6),
            new("OTHER", 0, 6, 0.5),
        ];
        var encrypt = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("encrypt", new Dictionary<string, object> { [OperatorParams.Key] = Key }) };
        var decrypt = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("decrypt", new Dictionary<string, object> { [OperatorParams.Key] = Key }) };

        var anonymized = new AnonymizerEngine().Anonymize(text, detections, encrypt);
        var restored = new DeanonymizerEngine().Deanonymize(anonymized.Text, anonymized.Items, decrypt);

        restored.Text.Should().Be(text);
    }

    [Fact]
    public void Anonymize_ShouldGiveTheOverlapToTheHigherScore_AndStillCoverEveryDetectedCharacter()
    {
        const string text = "call John Smith 555 now";
        RecognizerResult[] detections =
        [
            new("PHONE_NUMBER", 11, 19, 0.6),
            new("PERSON", 5, 15, 0.8),
            new("OTHER", 0, 6, 0.5),
        ];

        var result = new AnonymizerEngine().Anonymize(text, detections);

        result.Text.Should().Be("<OTHER><PERSON><PHONE_NUMBER> now");
        AssertItemsMatchText(result);
    }

    [Fact]
    public void Anonymize_ShouldNeverLeaveADetectedCharacterInTheClear_ForRandomOverlaps()
    {
        var random = new Random(20261211);
        var engine = new AnonymizerEngine();
        var mask = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("replace", new Dictionary<string, object> { [OperatorParams.NewValue] = "#" }) };
        const string text = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";

        for (var round = 0; round < 5_000; round++)
        {
            var detections = new List<RecognizerResult>();
            var covered = new bool[text.Length];
            for (var d = random.Next(1, 7); d > 0; d--)
            {
                var start = random.Next(text.Length - 1);
                var end = random.Next(start + 1, Math.Min(text.Length, start + 12) + 1);
                detections.Add(new RecognizerResult("T" + random.Next(3), start, end, random.Next(1, 4) / 4.0));
                covered.AsSpan(start, end - start).Fill(true);
            }

            var result = engine.Anonymize(text, detections, mask, mergeEntitiesWithSpaces: false);

            // exactly the uncovered characters survive, in order
            var expectedRemainder = new string(text.Where((_, i) => !covered[i]).ToArray());
            result.Text.Replace("#", string.Empty).Should().Be(expectedRemainder);
            AssertItemsMatchText(result);
        }
    }

    [Fact]
    public void Anonymize_ShouldStayLinear_OnALongChainOfPartialOverlaps()
    {
        // A[0,3) B[2,5) A[4,7) ... : nothing merges and nothing is contained
        static (string Text, List<RecognizerResult> Detections) Build(int count) =>
            (new string('x', count * 2 + 1),
             Enumerable.Range(0, count)
                .Select(i => new RecognizerResult(i % 2 == 0 ? "A" : "B", i * 2, i * 2 + 3, (i * 7 % 10 + 1) / 10.0))
                .ToList());

        var redact = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("redact") };
        var engine = new AnonymizerEngine();
        var inputs = new[] { 20_000, 200_000, 400_000 }.ToDictionary(n => n, Build);

        AssertScalesLinearly(count => engine.Anonymize(inputs[count].Text, inputs[count].Detections, redact), 200_000);

        engine.Anonymize(inputs[200_000].Text, inputs[200_000].Detections, redact).Text
            .Should().BeEmpty("every character is covered by a detection");
    }

    [Fact]
    public void Anonymize_ShouldRejectOutOfRangeResults()
    {
        var act = () => new AnonymizerEngine().Anonymize("short", [new RecognizerResult("X", 2, 50, 1)]);

        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Anonymize_ShouldNotMergeEntitiesAcrossALineBreak()
    {
        RecognizerResult[] detections = [new("P", 0, 1, 1), new("P", 2, 3, 1), new("P", 4, 5, 1)];

        new AnonymizerEngine().Anonymize("a b\nc", detections).Text.Should().Be("<P>\n<P>");
    }

    [Fact]
    public void Deanonymize_ShouldRejectOverlappingItems()
    {
        var reverse = new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("custom", new Dictionary<string, object> { [CustomOperator.Lambda] = (Func<string, string>)(s => s) }) };
        OperatorResult[] items = [new(0, 6, "A", "x", "custom"), new(4, 8, "B", "y", "custom")];

        var act = () => new DeanonymizerEngine().Deanonymize("0123456789", items, reverse);

        act.Should().Throw<ArgumentException>();
    }

    // ---- STRUCT-1: the field name is the context ----

    [Fact]
    public void Json_ShouldUseTheKeyAsContext()
    {
        using var engine = new PiiEngine();

        var redacted = engine.AnonymizeJson(
            """{"ssn":"856456789","driverLicense":"A1234567","accounts":{"bank_account":["12345678901"]},"passport":{"number":"123456789"},"total":"856456789"}""");

        redacted.Should().Be(
            """{"ssn":"<US_SSN>","driverLicense":"<US_DRIVER_LICENSE>","accounts":{"bank_account":["<US_BANK_NUMBER>"]},"passport":{"number":"<US_PASSPORT>"},"total":"856456789"}""");
    }

    [Fact]
    public void Json_ShouldRejectDuplicatePropertyNames_WithoutEchoingContent()
    {
        using var engine = new PiiEngine();

        var act = () => engine.AnonymizeJson("""{"jane@example.com":"a","jane@example.com":"b"}""");

        act.Should().Throw<System.Text.Json.JsonException>().Which.Message.Should().NotContain("jane");
    }

    [Fact]
    public void Csv_ShouldUseTheHeaderAsContext()
    {
        using var engine = new PiiEngine();
        IReadOnlyList<string>[] rows = [["856456789", "856456789"]];

        var result = engine.AnonymizeCsv(["Customer SSN", "quantity"], rows);

        result.Rows[0].Should().Equal("<US_SSN>", "856456789");
    }

    [Fact]
    public void Batch_ShouldUseTheWordsOfTheKeyAsContext()
    {
        using var engine = new PiiEngine();

        var result = engine.AnonymizeBatch(new Dictionary<string, string>
        {
            ["customer_ssn"] = "856456789",
            ["customerSsn"] = "856456789",
            ["quantity"] = "856456789",
        });

        result["customer_ssn"].Text.Should().Be("<US_SSN>");
        result["customerSsn"].Text.Should().Be("<US_SSN>");
        result["quantity"].Text.Should().Be("856456789");
    }

    // ---- STRUCT-2: no sampling, no per-column inference ----

    [Fact]
    public void Csv_ShouldRedactASinglePiiCell_InAnOtherwiseBenignColumn()
    {
        using var engine = new PiiEngine();
        var rows = Enumerable.Range(0, 200)
            .Select(i => (IReadOnlyList<string>)[$"row{i}", i == 150 ? "call me, or mail bob@example.com" : "nothing to see"])
            .ToList();

        var result = engine.AnonymizeCsv(["id", "notes"], rows);

        result.Rows[150][1].Should().Be("call me, or mail <EMAIL_ADDRESS>");
        result.Rows[149][1].Should().Be("nothing to see");
        result.ColumnEntities.Should().Equal(new Dictionary<string, string> { ["notes"] = "EMAIL_ADDRESS" });
    }

    [Fact]
    public void Csv_ShouldRedactOnlyTheDetectedSpan_NotBlankTheWholeCell()
    {
        using var engine = new PiiEngine();
        IReadOnlyList<string>[] rows = [["jane@example.com"], ["no pii in this one"], ["write to joe@example.com today"]];

        var result = engine.AnonymizeCsv(["contact"], rows);

        result.Rows.Select(r => r[0]).Should().Equal("<EMAIL_ADDRESS>", "no pii in this one", "write to <EMAIL_ADDRESS> today");
    }

    [Fact]
    public void Csv_IncludeAndExcludeColumns_ShouldSelectExactlyTheNamedColumns()
    {
        using var engine = new PiiEngine();
        IReadOnlyList<string>[] rows = [["a@example.com", "b@example.com", "c@example.com"]];
        string[] header = ["one", "two", "three"];

        var included = engine.AnonymizeCsv(header, rows, new StructuredCsvOptions { IncludeColumns = ["one", "two"], ExcludeColumns = ["two"] });
        var excluded = engine.AnonymizeCsv(header, rows, new StructuredCsvOptions { ExcludeColumns = ["three"] });

        included.Rows[0].Should().Equal("<EMAIL_ADDRESS>", "b@example.com", "c@example.com");
        excluded.Rows[0].Should().Equal("<EMAIL_ADDRESS>", "<EMAIL_ADDRESS>", "c@example.com");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Csv_ShouldRejectAColumnNameThatIsNotInTheHeader(bool include)
    {
        using var engine = new PiiEngine();
        IReadOnlyList<string>[] rows = [["a@example.com"]];
        var options = include
            ? new StructuredCsvOptions { IncludeColumns = ["Email"] }
            : new StructuredCsvOptions { ExcludeColumns = ["Email"] };

        var act = () => engine.AnonymizeCsv(["email"], rows, options);

        act.Should().Throw<ArgumentException>().WithMessage("*'Email'*");
    }

    [Fact]
    public void Csv_ShouldRejectANullHeaderEntry_AndCountColumnsThatShareAName()
    {
        using var engine = new PiiEngine();
        IReadOnlyList<string>[] rows = [["a@example.com", "856-45-6789"], ["b@example.com", "c@example.com"]];

        var withNull = () => engine.AnonymizeCsv([null!, "x"], rows);
        var shared = engine.AnonymizeCsv(["contact", "contact"], rows);

        withNull.Should().Throw<ArgumentException>();
        shared.ColumnEntities.Should().Equal(new Dictionary<string, string> { ["contact"] = "EMAIL_ADDRESS" });
    }

    // ---- STRUCT-3: cells without a header ----

    [Fact]
    public void Csv_ShouldAnalyzeCellsBeyondTheHeaderWidth()
    {
        using var engine = new PiiEngine();
        IReadOnlyList<string>[] rows = [["1", "ok", "overflow jane@example.com"], ["2"], []];

        var result = engine.AnonymizeCsv(["id", "notes"], rows, new StructuredCsvOptions { IncludeColumns = ["id"] });

        result.Rows[0].Should().Equal("1", "ok", "overflow <EMAIL_ADDRESS>");
        result.Rows[1].Should().Equal("2");
        result.Rows[2].Should().BeEmpty();
    }

    // ---- GEN-1: IBAN followed by text ----

    [Theory]
    [InlineData("IBAN ES91 2100 0418 4502 0005 1332 and more text", "ES91 2100 0418 4502 0005 1332")]
    [InlineData("pay DE89 3704 0044 0532 0130 00 asap", "DE89 3704 0044 0532 0130 00")]
    [InlineData("GB82 WEST 1234 5698 7654 32 is the account", "GB82 WEST 1234 5698 7654 32")]
    [InlineData("to NO93 8601 1117 947 by Friday", "NO93 8601 1117 947")]
    [InlineData("NL91ABNA0417164300 thanks", "NL91ABNA0417164300")]
    [InlineData("FR14 2004 1010 0505 0001 3M02 606 svp", "FR14 2004 1010 0505 0001 3M02 606")]
    public void Iban_ShouldBeDetected_WhenFollowedByAWord(string text, string iban)
    {
        var result = new IbanRecognizer().Analyze(text, All).Should().ContainSingle().Which;

        text[result.Start..result.End].Should().Be(iban);
        result.Score.Should().Be(1.0);
    }

    [Theory]
    [InlineData("ES91 2100 0418 4502 0005 1332 DE89 3704 0044 0532 0130 00", "ES91 2100 0418 4502 0005 1332|DE89 3704 0044 0532 0130 00")]
    [InlineData("from NL91ABNA0417164300 to GB82 WEST 1234 5698 7654 32 today", "NL91ABNA0417164300|GB82 WEST 1234 5698 7654 32")]
    [InlineData("ref AB12 ES91 2100 0418 4502 0005 1332 paid", "ES91 2100 0418 4502 0005 1332")]
    [InlineData("4111 1111 1111 1111 5500 0000 0000 0004", "4111 1111 1111 1111|5500 0000 0000 0004")]
    [InlineData("invoice 3052 4111 1111 1111 1111 paid", "4111 1111 1111 1111")]
    [InlineData("4111111111111111,5500000000000004;378282246310005", "4111111111111111|5500000000000004|378282246310005")]
    public void IbanAndCard_ShouldBeFound_WhenAdjacentToAnotherCandidate(string text, string expected)
    {
        using var engine = new PiiEngine(new PiiOptions { Entities = [PiiEntities.IbanCode, PiiEntities.CreditCard] });

        var found = engine.Analyze(text).OrderBy(r => r.Start).Select(r => text[r.Start..r.End]);

        found.Should().Equal(expected.Split('|'));
    }

    [Fact]
    public void DenyList_ShouldMatchEntriesWrittenWithNonAsciiDigits()
    {
        var recognizer = new PatternRecognizer("CODE", denyList: ["agent ٠٠٧"]);

        recognizer.Analyze("call agent ٠٠٧ now", All).Should().ContainSingle();
    }

    [Theory]
    [InlineData("ES9121000418450200051332XYZ")]      // extra characters glued on: not an IBAN
    [InlineData("ES91 2100 0418 4502 0005 1333")]    // wrong checksum
    [InlineData("ZZ91 2100 0418 4502 0005 1332")]    // not an IBAN country
    public void Iban_ShouldRejectInvalidCandidates(string text)
    {
        new IbanRecognizer().Analyze(text, All).Should().BeEmpty();
    }

    // ---- GEN-2: card ranges, lengths and separators ----

    [Theory]
    [InlineData("2221000000000009")]         // Mastercard 2-series
    [InlineData("2720999999999996")]
    [InlineData("5612345678901234561")]      // Maestro, 19 digits
    [InlineData("6221260000000000001")]      // UnionPay, 19 digits
    [InlineData("5018000000007")]            // Maestro, 13 digits
    [InlineData("4111 1111 1111 1111")]
    [InlineData("4111-1111-1111-1111")]
    [InlineData("4111.1111.1111.1111")]
    [InlineData("4111 1111 1111 1111")]
    [InlineData("3782 822463 10005")]        // Amex 4-6-5
    [InlineData("3056 930902 5904")]         // Diners 4-6-4
    public void CreditCard_ShouldDetectEveryIssuerRangeAndGrouping(string card)
    {
        var text = $"card {card} ok";

        var result = new CreditCardRecognizer().Analyze(text, All).Should().ContainSingle().Which;

        text[result.Start..result.End].Should().Be(card);
        result.Score.Should().Be(1.0);
    }

    [Theory]
    [InlineData("visa 4111 1111 1111 1111 123", "4111 1111 1111 1111")]      // CVV
    [InlineData("amex 3782 822463 10005 2027", "3782 822463 10005")]         // expiry year
    public void CreditCard_ShouldNotBeLost_WhenFollowedByMoreDigits(string text, string card)
    {
        var result = new CreditCardRecognizer().Analyze(text, All).Should().ContainSingle().Which;

        text[result.Start..result.End].Should().Be(card);
    }

    [Theory]
    [InlineData("order 4111 1111 1111 1112")]    // fails Luhn
    [InlineData("ts 1650000000000")]             // epoch milliseconds
    [InlineData("id 41111111111111111111111")]   // longer than any card
    public void CreditCard_ShouldRejectInvalidCandidates(string text)
    {
        new CreditCardRecognizer().Analyze(text, All).Should().BeEmpty();
    }

    // ---- GEN-3: the whole URL is the entity ----

    [Theory]
    [InlineData("see https://example.com:8443/path?token=abc123&x=1#frag now", "https://example.com:8443/path?token=abc123&x=1#frag")]
    [InlineData("login https://admin:hunter2@intranet.corp/x.", "https://admin:hunter2@intranet.corp/x")]
    [InlineData("open http://localhost:8080/admin please", "http://localhost:8080/admin")]
    [InlineData("go to https://example.com?session=SECRET, then", "https://example.com?session=SECRET")]
    [InlineData("(see https://en.wikipedia.org/wiki/Foo_(bar)) ok", "https://en.wikipedia.org/wiki/Foo_(bar)")]
    [InlineData("go to www.example.org/page?id=7, thanks", "www.example.org/page?id=7")]
    [InlineData("shop at mystore.store today", "mystore.store")]
    [InlineData("see example.co.uk.", "example.co.uk")]
    [InlineData("visit example.com.Then leave", "example.com")]
    [InlineData("host example.com:8443/status is up", "example.com:8443/status")]
    [InlineData("see _https://example.com/reset?token=abc_ for details", "https://example.com/reset?token=abc_")]
    [InlineData("1https://example.com/a", "https://example.com/a")]
    [InlineData("Websitehttps://example.com/reset?token=abc", "Websitehttps://example.com/reset?token=abc")]
    [InlineData("get https://example.com/a?ids=1|2|3&email=x now", "https://example.com/a?ids=1|2|3&email=x")]
    [InlineData("get https://example.com/search?q={token}&key=SECRET now", "https://example.com/search?q={token}&key=SECRET")]
    [InlineData(@"get https://example.com/path\file?token=abc now", @"https://example.com/path\file?token=abc")]
    [InlineData("use `https://example.com/a?b=1` here", "https://example.com/a?b=1")]
    [InlineData("link 'https://example.com/a?b=1', ok", "https://example.com/a?b=1")]
    [InlineData("{url:https://example.com/a?b=1}", "https://example.com/a?b=1")]
    [InlineData("open wss://chat.example.com/socket?token=abc now", "wss://chat.example.com/socket?token=abc")]
    [InlineData("jdbc:mysql://db.example.com:3306/app?user=root&password=secret", "mysql://db.example.com:3306/app?user=root&password=secret")]
    [InlineData("clone ssh://git@github.com/org/repo first", "ssh://git@github.com/org/repo")]
    [InlineData("src=//cdn.example.com/lib.js", "cdn.example.com/lib.js")]
    [InlineData("Host:mail.example.com", "mail.example.com")]
    [InlineData("see john_doe.github.io", "john_doe.github.io")]
    [InlineData("our example.com-based service", "example.com")]
    [InlineData("VISIT EXAMPLE.COM TODAY", "EXAMPLE.COM")]
    [InlineData("Visit Example.com today", "Example.com")]
    public void Url_ShouldCoverTheWholeUrl(string text, string url)
    {
        var result = new UrlRecognizer().Analyze(text, All).Should().ContainSingle().Which;

        text[result.Start..result.End].Should().Be(url);
    }

    [Fact]
    public void Anonymize_ShouldNotLeaveAQueryStringBehind()
    {
        using var engine = new PiiEngine();

        engine.Anonymize("reset at https://example.com:8443/reset?token=abc123&user=42 now").Text
            .Should().Be("reset at <URL> now");
    }

    [Theory]
    [InlineData("the files report.docx and data.json are attached")]
    [InlineData("That is the end of the sentence.No space follows")]
    [InlineData("version 1.2.3 of the tool, e.g. this one")]
    [InlineData("mail jane@example.com please")]
    [InlineData("That is the end.Call me tomorrow")]
    [InlineData("var n = recognizer.Name; using System.Net; HttpMethod.Post")]
    [InlineData(@"C:\Users\jane\notes and std::vector, ratio 3:2, time 12:30:45")]
    public void Url_ShouldNotMatchOrdinaryText(string text)
    {
        new UrlRecognizer().Analyze(text, All).Should().BeEmpty();
    }

    // ---- email ----

    [Theory]
    [InlineData("contact jane.doe+tag@sub.example.co.uk, thanks", "jane.doe+tag@sub.example.co.uk")]
    [InlineData("https://example.com/unsubscribe?email=jane@example.com&x=1", "jane@example.com")]
    [InlineData("see jane@example.com-backup", "jane@example.com")]
    [InlineData("schreib an müller@bücher.de bitte", "müller@bücher.de")]
    [InlineData("bob@xn--bcher-kva.xn--p1ai", "bob@xn--bcher-kva.xn--p1ai")]
    [InlineData("<o'brien@example.ie>", "o'brien@example.ie")]
    [InlineData("'jane@example.com'", "jane@example.com")]
    [InlineData("to reply+AAAGVZBHQ7QFJ5K4B5X5QJWBCMVXTEVBNHHCZ2D3GMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@reply.github.com.", "reply+AAAGVZBHQ7QFJ5K4B5X5QJWBCMVXTEVBNHHCZ2D3GMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@reply.github.com")]
    [InlineData("bounce+0102018f3a4b5c6d-7e8f9a0b-1c2d-3e4f-5a6b-7c8d9e0f1a2b-000000-abcdefgh@amazonses.com", "bounce+0102018f3a4b5c6d-7e8f9a0b-1c2d-3e4f-5a6b-7c8d9e0f1a2b-000000-abcdefgh@amazonses.com")]
    [InlineData("first.middle.last.with.a.very.long.local.part.that.goes.on.and.on.and.on.forever@example.com", "first.middle.last.with.a.very.long.local.part.that.goes.on.and.on.and.on.forever@example.com")]
    [InlineData("svc@db_server.internal.example.com", "svc@db_server.internal.example.com")]
    [InlineData("jane@example.com2024-01-01", "jane@example.com")]
    public void Email_ShouldBeDetectedWithExactBounds(string text, string email)
    {
        var result = new EmailRecognizer().Analyze(text, All).Should().ContainSingle().Which;

        text[result.Start..result.End].Should().Be(email);
    }

    // ---- BUILD-1: the documented mask configuration ----

    [Fact]
    public void Mask_ShouldOnlyRequireCharsToMask()
    {
        using var engine = new PiiEngine(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig>
            {
                [PiiEntities.EmailAddress] = new("mask", new Dictionary<string, object> { [OperatorParams.CharsToMask] = 4 }),
            },
        });

        engine.Anonymize("mail jane@example.com").Text.Should().Be("mail ****@example.com");
    }

    private static void AssertItemsMatchText(EngineResult result)
    {
        var previousEnd = 0;
        foreach (var item in result.Items)
        {
            item.Start.Should().BeGreaterThanOrEqualTo(previousEnd, "items are ordered and never overlap");
            result.Text[item.Start..item.End].Should().Be(item.Text);
            previousEnd = item.End;
        }
    }

    private sealed class CatastrophicRecognizer : PatternRecognizer
    {
        public CatastrophicRecognizer()
            : base(
                "TEST_ENTITY",
                patterns: [new Pattern("catastrophic", @"([a-z0-9.\-]{1,253}[.])+[a-z]{2,}(/[^\s]*)?", 0.5)],
                timeout: TimeSpan.FromMilliseconds(50))
        {
        }
    }

    /// <summary>An async-only recognizer standing in for a remote detector.</summary>
    private sealed class CodenameRecognizer() : EntityRecognizer(["CODENAME"])
    {
        public override bool RequiresAsync => true;

        public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities) => [];

        public override async ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
            string text, IReadOnlyList<string> entities, CancellationToken ct = default)
        {
            await Task.Yield();

            const string needle = "bluebird";
            var index = text.IndexOf(needle, StringComparison.Ordinal);
            return index < 0 ? [] : [new RecognizerResult("CODENAME", index, index + needle.Length, EntityRecognizer.MaxScore)];
        }
    }
}
