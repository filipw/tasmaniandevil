using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FluentAssertions;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;
using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Regression tests for the medium and low severity anonymizer findings of the 2026-12-11 code review
/// (the ANON-n IDs in the comments refer to CODE_REVIEW_2026-12-11.md).
/// </summary>
public class AnonymizerMediumLowTests
{
    private static readonly byte[] Key = Convert.FromHexString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    private static readonly byte[] OtherKey = Convert.FromHexString("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");

    private readonly AnonymizerEngine _anonymizer = new();
    private readonly DeanonymizerEngine _deanonymizer = new();

    private static OperatorConfig Encrypt(byte[]? key = null) =>
        new("encrypt", new Dictionary<string, object> { [OperatorParams.Key] = key ?? Key });

    private static OperatorConfig Decrypt(byte[]? key = null) =>
        new("decrypt", new Dictionary<string, object> { [OperatorParams.Key] = key ?? Key });

    private static OperatorConfig Custom(Func<string, string> lambda) =>
        new("custom", new Dictionary<string, object> { [CustomOperator.Lambda] = lambda });

    private static Dictionary<string, OperatorConfig> Map(params (string Key, OperatorConfig Config)[] entries) =>
        entries.ToDictionary(e => e.Key, e => e.Config);

    // ---- ANON-2 (fixed by the rewrite of span resolution): three mutually overlapping detections ----

    [Fact]
    public void ThreeMutuallyOverlappingDetections_ShouldCoverEveryDetectedCharacter_WithoutPhantomItems()
    {
        const string text = "0123456789abcdefXYZ";
        RecognizerResult[] detections =
        [
            new("A", 0, 8, 0.5),
            new("B", 4, 12, 0.9),
            new("C", 6, 16, 0.7),
        ];

        var result = _anonymizer.Anonymize(text, detections, Map(("DEFAULT", Custom(s => $"[{s}]"))));

        // B keeps its span, A and C keep what lies outside it; nothing is lost and nothing is empty
        result.Text.Should().Be("[0123][456789ab][cdef]XYZ");
        result.Items.Select(i => i.EntityType).Should().Equal("A", "B", "C");
        result.Items.Should().OnlyContain(i => i.End > i.Start);
        AssertItemsMatchText(result);
    }

    // ---- ANON-3: a detection that is kept must not un-redact one that is not ----

    [Fact]
    public void Keep_ShouldNotExposeACardNumberInsideAKeptUrl()
    {
        const string text = "see https://pay.example/c/4111111111111111 now";
        RecognizerResult[] detections = [new("URL", 4, 42, 0.6), new("CREDIT_CARD", 26, 42, 1.0)];

        var result = _anonymizer.Anonymize(text, detections, Map(("URL", new OperatorConfig("keep"))));

        result.Text.Should().Be("see https://pay.example/c/<CREDIT_CARD> now");
        result.Items.Select(i => (i.EntityType, i.Operator)).Should().Equal(("URL", "keep"), ("CREDIT_CARD", "replace"));
        AssertItemsMatchText(result);
    }

    [Theory]
    [InlineData("see https://pay.example/c/4111111111111111 now", "4111111111111111", "see https://pay.example/c/<CREDIT_CARD> now")]
    [InlineData("mail https://x.example/u?e=jane@contoso.com now", "jane@contoso.com", "mail https://x.example/u?e=<EMAIL_ADDRESS> now")]
    public void Keep_ShouldNotExposePiiInsideAKeptUrl_ThroughTheEngine(string text, string secret, string expected)
    {
        using var engine = new PiiEngine(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig> { ["URL"] = new("keep") },
        });

        var result = engine.Anonymize(text);

        result.Text.Should().NotContain(secret);
        result.Text.Should().Be(expected);
    }

    [Fact]
    public void Keep_ShouldLeaveAUrlWithoutOtherPiiAlone()
    {
        using var engine = new PiiEngine(new PiiOptions
        {
            Operators = new Dictionary<string, OperatorConfig> { ["URL"] = new("keep") },
        });

        const string text = "The docs are at https://pay.example/docs and were updated in 2024.";

        engine.Anonymize(text).Text.Should().Be(text);
    }

    [Theory]
    // kept span contains the redacted one, with the higher score
    [InlineData(0, 10, 1.0, 3, 6, 0.1, "012###6789")]
    // identical offsets
    [InlineData(2, 8, 1.0, 2, 8, 0.1, "01######89")]
    // partial overlap, kept span first and stronger
    [InlineData(0, 6, 1.0, 4, 9, 0.1, "0123#####9")]
    // partial overlap, kept span second and stronger
    [InlineData(4, 10, 1.0, 1, 6, 0.1, "0#####6789")]
    // kept span inside the redacted one
    [InlineData(3, 5, 1.0, 1, 8, 0.1, "0#######89")]
    public void Keep_ShouldYieldToARedactingDetection_WhateverTheScoreOrShape(
        int keepStart, int keepEnd, double keepScore, int secretStart, int secretEnd, double secretScore, string expected)
    {
        RecognizerResult[] detections =
        [
            new("KEPT", keepStart, keepEnd, keepScore),
            new("SECRET", secretStart, secretEnd, secretScore),
        ];
        var operators = Map(("KEPT", new OperatorConfig("keep")), ("SECRET", Custom(s => new string('#', s.Length))));

        var result = _anonymizer.Anonymize("0123456789", detections, operators);

        result.Text.Should().Be(expected);
        AssertItemsMatchText(result);
    }

    [Fact]
    public void Keep_ShouldSurviveInPieces_AroundTheRedactedParts()
    {
        RecognizerResult[] detections = [new("KEPT", 0, 10, 0.9), new("SECRET", 2, 4, 0.5), new("SECRET", 6, 8, 0.5)];

        var result = _anonymizer.Anonymize("0123456789", detections, Map(("KEPT", new OperatorConfig("keep"))));

        result.Text.Should().Be("01<SECRET>45<SECRET>89");
        result.Items.Select(i => i.Operator).Should().Equal("keep", "replace", "keep", "replace", "keep");
        AssertItemsMatchText(result);
    }

    [Fact]
    public void Mask_ShouldNotExposeACardNumberInsideAMaskedUrl()
    {
        const string text = "see https://pay.example/c/4111111111111111 now";
        RecognizerResult[] detections = [new("URL", 4, 42, 0.6), new("CREDIT_CARD", 26, 42, 1.0)];
        var operators = Map(("URL", new OperatorConfig("mask", new Dictionary<string, object> { [OperatorParams.CharsToMask] = 4 })));

        var result = _anonymizer.Anonymize(text, detections, operators);

        result.Text.Should().Be("see ****s://pay.example/c/<CREDIT_CARD> now");
    }

    [Fact]
    public void Mask_ShouldWinOverKeep()
    {
        RecognizerResult[] detections = [new("KEPT", 0, 10, 1.0), new("MASKED", 2, 6, 0.1)];
        var operators = Map(
            ("KEPT", new OperatorConfig("keep")),
            ("MASKED", new OperatorConfig("mask", new Dictionary<string, object> { [OperatorParams.CharsToMask] = 3 })));

        _anonymizer.Anonymize("0123456789", detections, operators).Text.Should().Be("01***56789");
    }

    [Fact]
    public void KeptUrlAroundAnEncryptedCard_ShouldStillRoundTrip()
    {
        const string text = "see https://pay.example/c/4111111111111111 now";
        RecognizerResult[] detections = [new("URL", 4, 42, 0.6), new("CREDIT_CARD", 26, 42, 1.0)];

        var anonymized = _anonymizer.Anonymize(text, detections, Map(("URL", new OperatorConfig("keep")), ("DEFAULT", Encrypt())));
        anonymized.Text.Should().StartWith("see https://pay.example/c/").And.NotContain("4111111111111111");
        PiiDeidentificationResult.FromEngineResult(anonymized).IsReversible.Should().BeTrue();

        var restored = _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("DEFAULT", Decrypt())));

        restored.Text.Should().Be(text);
        restored.Unrestored.Should().BeEmpty();
    }

    // the documented rule for two detections of different types on the very same offsets
    [Theory]
    [InlineData("AAA", 0.9, "ZZZ", 0.4, "<AAA>")]
    [InlineData("AAA", 0.4, "ZZZ", 0.9, "<ZZZ>")]
    [InlineData("AAA", 0.7, "ZZZ", 0.7, "<ZZZ>")]
    [InlineData("ZZZ", 0.7, "AAA", 0.7, "<ZZZ>")]
    public void IdenticalOffsets_ShouldGoToTheHigherScore_ThenToTheTypeThatSortsLast(
        string firstType, double firstScore, string secondType, double secondScore, string expected)
    {
        RecognizerResult[] detections = [new(firstType, 0, 3, firstScore), new(secondType, 0, 3, secondScore)];

        _anonymizer.Anonymize("abc", detections).Text.Should().Be(expected);
    }

    // ---- ANON-4: what is persisted must come back ----

    [Fact]
    public void OperatorResult_ShouldRoundTripThroughJson()
    {
        var item = new OperatorResult(3, 9, "PERSON", "abcdef", "encrypt");

        var back = JsonSerializer.Deserialize<OperatorResult>(JsonSerializer.Serialize(item))!;

        back.Should().BeEquivalentTo(item);
        back.Operator.Should().Be("encrypt");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Deidentify_Persist_Deserialize_Reidentify_ShouldRestoreTheOriginal(bool camelCase)
    {
        const string text = "Email jane@contoso.com or call +1 425 555 0100 about card 4111 1111 1111 1111.";
        var options = camelCase ? JsonSerializerOptions.Web : JsonSerializerOptions.Default;

        string stored;
        using (var writer = new PiiEngine(new PiiOptions { Operators = Map(("DEFAULT", Encrypt())) }))
        {
            var deidentified = writer.Deidentify(text);
            deidentified.Items.Should().HaveCountGreaterThanOrEqualTo(3);
            deidentified.AnonymizedText.Should().NotContain("jane@contoso.com").And.NotContain("4111");
            stored = JsonSerializer.Serialize(deidentified, options);
        }

        // another engine, as in another process, with nothing but the stored JSON and the key
        using var reader = new PiiEngine();
        var loaded = JsonSerializer.Deserialize<PiiDeidentificationResult>(stored, options)!;

        loaded.IsReversible.Should().BeTrue();
        var restored = reader.Reidentify(loaded, Map(("DEFAULT", Decrypt())));

        restored.Text.Should().Be(text);
        restored.Unrestored.Should().BeEmpty();
    }

    [Fact]
    public void EngineResult_ShouldRoundTripThroughJson_IncludingUnrestoredSpans()
    {
        RecognizerResult[] detections = [new("PERSON", 0, 3, 0.9), new("EMAIL_ADDRESS", 11, 19, 1.0)];
        var anonymized = _anonymizer.Anonymize("Ann mailed ann@x.io", detections, Map(("EMAIL_ADDRESS", Encrypt())));
        var partly = _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("DEFAULT", Decrypt())));

        var back = JsonSerializer.Deserialize<EngineResult>(JsonSerializer.Serialize(partly))!;

        back.Should().BeEquivalentTo(partly);
        back.Text.Should().Be("<PERSON> mailed ann@x.io");
        back.Items.Should().ContainSingle();
        back.Unrestored.Should().ContainSingle();
    }

    [Fact]
    public void OperatorResult_ShouldRejectStoredJsonThatLacksAField()
    {
        var act = () => JsonSerializer.Deserialize<OperatorResult>("""{"Start":0,"End":1,"EntityType":"X","Text":"a"}""");

        act.Should().Throw<ArgumentNullException>();
    }

    // ---- ANON-5 (fixed in passing): only chars_to_mask is required ----

    [Fact]
    public void Mask_ShouldDefaultTheMaskingCharAndTheDirection()
    {
        var operators = Map(("DEFAULT", new OperatorConfig("mask", new Dictionary<string, object> { [OperatorParams.CharsToMask] = 12 })));

        _anonymizer.Anonymize("4012888888881881", [new RecognizerResult("CREDIT_CARD", 0, 16, 1.0)], operators)
            .Text.Should().Be("************1881");
    }

    // ---- ANON-6: reverse what can be reversed, report the rest ----

    [Fact]
    public void Deanonymize_ShouldRestoreTheEncryptedSpans_AndLeaveTheOthersAsTheyAre()
    {
        const string text = "Ann (ann@x.io, 555-0100) wrote on https://x.example/a about id 12345.";
        RecognizerResult[] detections =
        [
            new("PERSON", 0, 3, 0.9),
            new("EMAIL_ADDRESS", 5, 13, 1.0),
            new("PHONE_NUMBER", 15, 23, 0.7),
            new("URL", 34, 53, 0.6),
            new("ID", 63, 68, 0.6),
        ];
        var operators = Map(
            ("EMAIL_ADDRESS", Encrypt()),
            ("PHONE_NUMBER", new OperatorConfig("hash")),
            ("URL", new OperatorConfig("keep")),
            ("ID", new OperatorConfig("mask", new Dictionary<string, object> { [OperatorParams.CharsToMask] = 3 })));

        var anonymized = _anonymizer.Anonymize(text, detections, operators);
        var deidentified = PiiDeidentificationResult.FromEngineResult(anonymized);
        deidentified.IsReversible.Should().BeFalse("replace, hash and mask destroyed their values");

        var restored = _deanonymizer.Deanonymize(deidentified.AnonymizedText, deidentified.Items, Map(("DEFAULT", Decrypt())));

        var digest = anonymized.Items.Single(i => i.EntityType == "PHONE_NUMBER").Text;
        restored.Text.Should().Be($"<PERSON> (ann@x.io, {digest}) wrote on https://x.example/a about id ***45.");

        // the caller can tell which spans hold original text again and which do not
        restored.Items.Select(i => (i.EntityType, i.Operator, i.Text)).Should().Equal(
            ("EMAIL_ADDRESS", "decrypt", "ann@x.io"),
            ("URL", "keep", "https://x.example/a"));
        restored.Unrestored.Select(i => (i.EntityType, i.Operator, i.Text)).Should().Equal(
            ("PERSON", "replace", "<PERSON>"),
            ("PHONE_NUMBER", "hash", digest),
            ("ID", "mask", "***45"));
        AssertItemsMatchText(restored.Text, restored.Items);
        AssertItemsMatchText(restored.Text, restored.Unrestored);
    }

    [Fact]
    public void Deanonymize_ShouldAllowASecondPass_OverTheSpansTheFirstLeft()
    {
        const string text = "Ann mailed ann@x.io twice";
        RecognizerResult[] detections = [new("PERSON", 0, 3, 0.9), new("EMAIL_ADDRESS", 11, 19, 1.0)];
        var anonymized = _anonymizer.Anonymize(text, detections, Map(("PERSON", Encrypt(OtherKey)), ("EMAIL_ADDRESS", Encrypt())));

        // only the e-mail key is at hand
        var first = _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("EMAIL_ADDRESS", Decrypt())));
        first.Text.Should().EndWith(" mailed ann@x.io twice").And.NotStartWith("Ann");
        first.Unrestored.Should().ContainSingle().Which.Operator.Should().Be("encrypt");

        var second = _deanonymizer.Deanonymize(first.Text, first.Unrestored, Map(("PERSON", Decrypt(OtherKey))));

        second.Text.Should().Be(text);
        second.Unrestored.Should().BeEmpty();
    }

    [Fact]
    public void Deanonymize_ShouldLeaveASpanAlone_WhenItsReverseOperatorIsKeep()
    {
        const string text = "Ann mailed ann@x.io twice";
        RecognizerResult[] detections = [new("PERSON", 0, 3, 0.9), new("EMAIL_ADDRESS", 11, 19, 1.0)];
        var anonymized = _anonymizer.Anonymize(text, detections, Map(("DEFAULT", Encrypt())));

        var restored = _deanonymizer.Deanonymize(
            anonymized.Text, anonymized.Items, Map(("DEFAULT", Decrypt()), ("PERSON", new OperatorConfig("keep"))));

        restored.Text.Should().Be(anonymized.Items[0].Text + " mailed ann@x.io twice");
        restored.Unrestored.Should().ContainSingle().Which.EntityType.Should().Be("PERSON");
    }

    [Fact]
    public void Deanonymize_ShouldStillThrow_WhenAnEncryptedSpanCannotBeDecrypted()
    {
        var anonymized = _anonymizer.Anonymize("Ann", [new RecognizerResult("PERSON", 0, 3, 0.9)], Map(("DEFAULT", Encrypt())));

        var act = () => _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("DEFAULT", Decrypt(OtherKey))));

        act.Should().ThrowExactly<InvalidOperationException>("a wrong key is an error, not a span to skip");
    }

    [Theory]
    [InlineData("encrypt", true)]
    [InlineData("keep", true)]
    [InlineData("custom", false)]
    [InlineData("replace", false)]
    [InlineData("redact", false)]
    [InlineData("mask", false)]
    [InlineData("hash", false)]
    [InlineData("something-registered", false)]
    public void IsReversible_ShouldBeTruthful(string operatorName, bool expected)
    {
        DeanonymizerEngine.IsReversible(operatorName).Should().Be(expected);

        var result = new PiiDeidentificationResult("x", [new OperatorResult(0, 1, "T", "x", operatorName)]);
        result.IsReversible.Should().Be(expected);
    }

    [Fact]
    public void GetDeanonymizers_ShouldOfferKeep()
    {
        _deanonymizer.GetDeanonymizers().Should().BeEquivalentTo("decrypt", "custom", "keep");
    }

    // ---- ANON-7: the hash is keyed ----

    [Theory]
    [InlineData("sha256")]
    [InlineData("sha512")]
    public void Hash_ShouldBeAnHmacUnderTheSuppliedKey_NotAPlainDigest(string hashType)
    {
        const string ssn = "856-45-6789";
        var operators = Map(("DEFAULT", new OperatorConfig("hash", new Dictionary<string, object>
        {
            [OperatorParams.Key] = Key,
            [OperatorParams.HashType] = hashType,
        })));

        var digest = _anonymizer.Anonymize(ssn, [new RecognizerResult("US_SSN", 0, ssn.Length, 1.0)], operators).Text;

        var value = Encoding.UTF8.GetBytes(ssn);
        var expected = hashType == "sha512" ? HMACSHA512.HashData(Key, value) : HMACSHA256.HashData(Key, value);
        digest.Should().Be(Convert.ToHexStringLower(expected));

        // the old construction: anyone who knows the "salt" can test every candidate value
        byte[] salted = [.. value, .. Key];
        var plain = hashType == "sha512" ? SHA512.HashData(salted) : SHA256.HashData(salted);
        digest.Should().NotBe(Convert.ToHexStringLower(plain));
    }

    [Fact]
    public void Hash_ShouldAcceptAStringKey_AsItsUtf8Bytes()
    {
        var operators = Map(("DEFAULT", new OperatorConfig("hash", new Dictionary<string, object> { [OperatorParams.Key] = "0123456789abcdef" })));

        _anonymizer.Anonymize("abc", [new RecognizerResult("X", 0, 3, 1.0)], operators).Text
            .Should().Be(Convert.ToHexStringLower(HMACSHA256.HashData("0123456789abcdef"u8, "abc"u8)));
    }

    [Fact]
    public void Hash_ShouldRejectAKeyTooShortToBeOne_WithoutEchoingIt()
    {
        var operators = Map(("DEFAULT", new OperatorConfig("hash", new Dictionary<string, object> { [OperatorParams.Key] = "hunter2-hunter2" })));

        var act = () => _anonymizer.Anonymize("abc", [], operators);

        act.Should().ThrowExactly<ArgumentException>()
            .Where(e => e.Message.Contains("at least 16 bytes") && !e.Message.Contains("hunter2"));
    }

    [Fact]
    public void Hash_ShouldRejectTheOldSaltParameter()
    {
        var operators = Map(("DEFAULT", new OperatorConfig("hash", new Dictionary<string, object> { ["salt"] = "0123456789abcdef" })));

        var act = () => _anonymizer.Anonymize("abc", [], operators);

        act.Should().ThrowExactly<ArgumentException>().WithMessage("*'salt' is no longer supported*'key'*");
    }

    [Fact]
    public void Hash_WithoutAKey_ShouldBeConsistentWithinAnEngine_AndUnguessableAcrossEngines()
    {
        const string text = "a@b.io or a@b.io or c@d.io";
        RecognizerResult[] detections = [new("EMAIL", 0, 6, 1.0), new("EMAIL", 10, 16, 1.0), new("EMAIL", 20, 26, 1.0)];
        var operators = Map(("DEFAULT", new OperatorConfig("hash")));

        var items = _anonymizer.Anonymize(text, detections, operators).Items;
        var again = _anonymizer.Anonymize(text, detections, operators).Items;
        var elsewhere = new AnonymizerEngine().Anonymize(text, detections, operators).Items;

        items[0].Text.Should().Be(items[1].Text).And.NotBe(items[2].Text);
        again[0].Text.Should().Be(items[0].Text);
        elsewhere[0].Text.Should().NotBe(items[0].Text);
        items[0].Text.Should().NotBe(Convert.ToHexStringLower(SHA256.HashData("a@b.io"u8)));
    }

    // ---- ANON-8 / ANON-13: one rule and one exception type for spans ----

    [Theory]
    [InlineData(-1, 2)] // negative
    [InlineData(-3, -1)]
    [InlineData(3, 1)] // inverted
    [InlineData(2, 99)] // out of range
    [InlineData(99, 100)]
    [InlineData(2, 2)] // empty
    [InlineData(0, 8)] // ends between the halves of the surrogate pair at 7..9
    [InlineData(8, 10)] // starts between them
    public void Anonymize_ShouldRejectAnUnusableSpan_WithOneExceptionType(int start, int end)
    {
        const string text = "private\U0001F600text";

        var act = () => _anonymizer.Anonymize(text, [new RecognizerResult("X", start, end, 1.0)]);

        act.Should().ThrowExactly<ArgumentException>()
            .Where(e => e.ParamName == "analyzerResults" && !e.Message.Contains("private"));
    }

    [Fact]
    public void Anonymize_ShouldAcceptASpanThatCoversAWholeSurrogatePair()
    {
        var result = _anonymizer.Anonymize("a\U0001F600b", [new RecognizerResult("X", 1, 3, 1.0)]);

        result.Text.Should().Be("a<X>b");
    }

    [Theory]
    [InlineData(double.NaN, "X")]
    [InlineData(0.5, "")]
    [InlineData(0.5, null)]
    public void Anonymize_ShouldRejectAResultWithoutAUsableScoreOrType(double score, string? entityType)
    {
        // a NaN score compares false both ways, which made two overlapping spans each give up the overlap
        RecognizerResult[] detections = [new(entityType!, 0, 5, score), new("Y", 3, 8, 0.5)];

        var act = () => _anonymizer.Anonymize("0123456789", detections);

        act.Should().ThrowExactly<ArgumentException>();
    }

    [Theory]
    [InlineData(-1, 3)] // negative
    [InlineData(5, 3)] // inverted
    [InlineData(9, 20)] // out of range
    [InlineData(0, 8)] // ends between the halves of the surrogate pair at 7..9
    [InlineData(8, 10)] // starts between them
    public void Deanonymize_ShouldRejectAnItemThatDoesNotFitTheText_WithOneExceptionType(int start, int end)
    {
        const string text = "private\U0001F600text";
        OperatorResult[] items = [new(start, end, "X", "?", "custom")];

        var act = () => _deanonymizer.Deanonymize(text, items, Map(("DEFAULT", Custom(s => s))));

        act.Should().ThrowExactly<ArgumentException>()
            .Where(e => e.ParamName == "items" && !e.Message.Contains("private"));
    }

    [Fact]
    public void Deanonymize_ShouldRejectOverlappingItems_BeforeAnyOperatorRuns()
    {
        var calls = 0;
        OperatorResult[] items = [new(6, 9, "C", "678", "custom"), new(0, 4, "A", "0123", "custom"), new(3, 7, "B", "3456", "custom")];

        var act = () => _deanonymizer.Deanonymize("0123456789", items, Map(("DEFAULT", Custom(s => { calls++; return s; }))));

        act.Should().ThrowExactly<ArgumentException>().Where(e => e.ParamName == "items");
        calls.Should().Be(0);
    }

    [Fact]
    public void Deanonymize_ShouldAcceptTheEmptyItemsThatRedactLeaves()
    {
        const string text = "call 555-0100 or mail ann@x.io";
        RecognizerResult[] detections = [new("PHONE_NUMBER", 5, 13, 0.8), new("EMAIL_ADDRESS", 22, 30, 1.0)];
        var anonymized = _anonymizer.Anonymize(text, detections, Map(("PHONE_NUMBER", new OperatorConfig("redact")), ("DEFAULT", Encrypt())));
        anonymized.Items[0].Should().BeEquivalentTo(new OperatorResult(5, 5, "PHONE_NUMBER", "", "redact"));

        var restored = _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("DEFAULT", Decrypt())));

        restored.Text.Should().Be("call  or mail ann@x.io");
        restored.Unrestored.Should().ContainSingle().Which.Should().BeEquivalentTo(new OperatorResult(5, 5, "PHONE_NUMBER", "", "redact"));
    }

    [Fact]
    public void Encrypt_ShouldRefuseAValueWithAnUnpairedSurrogate_InsteadOfLosingItSilently()
    {
        const string broken = "ab\uD83Dcd";

        var direct = () => AesCipher.Encrypt(Key, broken);
        var viaEngine = () => _anonymizer.Anonymize(broken, [new RecognizerResult("X", 0, 5, 1.0)], Map(("DEFAULT", Encrypt())));

        direct.Should().ThrowExactly<ArgumentException>().Where(e => e.InnerException == null);
        viaEngine.Should().ThrowExactly<ArgumentException>();
    }

    [Fact]
    public void Encrypt_ShouldRoundTripAstralCharactersExactly()
    {
        const string text = "name \U0001F600\U0001F9D1\u200D\U0001F680 end";
        var anonymized = _anonymizer.Anonymize(text, [new RecognizerResult("PERSON", 5, 12, 1.0)], Map(("DEFAULT", Encrypt())));

        var restored = _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("DEFAULT", Decrypt())));

        restored.Text.Should().Be(text);
    }

    // ---- ANON-9: operator configuration is checked up front and read strictly ----

    public static TheoryData<string, OperatorConfig> BadConfigurations() => new()
    {
        { "unknown operator", new OperatorConfig("nonsense") },
        { "reverse operator", new OperatorConfig("decrypt", new Dictionary<string, object> { ["key"] = Key }) },
        { "mask without count", new OperatorConfig("mask") },
        { "mask count zero", new OperatorConfig("mask", new Dictionary<string, object> { ["chars_to_mask"] = 0L }) },
        { "mask count as text", new OperatorConfig("mask", new Dictionary<string, object> { ["chars_to_mask"] = "4" }) },
        { "mask count fractional", new OperatorConfig("mask", Json("""{"chars_to_mask":4.5}""")) },
        { "mask char too long", new OperatorConfig("mask", new Dictionary<string, object> { ["chars_to_mask"] = 4, ["masking_char"] = "**" }) },
        { "mask char surrogate", new OperatorConfig("mask", new Dictionary<string, object> { ["chars_to_mask"] = 4, ["masking_char"] = '\uD83D' }) },
        { "mask direction as text", new OperatorConfig("mask", new Dictionary<string, object> { ["chars_to_mask"] = 4, ["from_end"] = "true" }) },
        { "mask misspelt key", new OperatorConfig("mask", new Dictionary<string, object> { ["chars_to_mask"] = 4, ["maskingChar"] = "*" }) },
        { "hash unknown number", new OperatorConfig("hash", new Dictionary<string, object> { ["hash_type"] = 384 }) },
        { "hash unknown name", new OperatorConfig("hash", new Dictionary<string, object> { ["hash_type"] = "md5" }) },
        { "hash key wrong case", new OperatorConfig("hash", new Dictionary<string, object> { ["Key"] = Key }) },
        { "hash key wrong type", new OperatorConfig("hash", new Dictionary<string, object> { ["key"] = 12345678901234567L }) },
        { "encrypt without key", new OperatorConfig("encrypt") },
        { "encrypt key wrong size", new OperatorConfig("encrypt", new Dictionary<string, object> { ["key"] = new byte[20] }) },
        { "encrypt extra key", new OperatorConfig("encrypt", new Dictionary<string, object> { ["key"] = Key, ["mode"] = "gcm" }) },
        { "replace value not text", new OperatorConfig("replace", new Dictionary<string, object> { ["new_value"] = 5 }) },
        { "replace misspelt key", new OperatorConfig("replace", new Dictionary<string, object> { ["newValue"] = "x" }) },
        { "redact with parameters", new OperatorConfig("redact", new Dictionary<string, object> { ["new_value"] = "x" }) },
        { "keep with parameters", new OperatorConfig("keep", new Dictionary<string, object> { ["chars_to_mask"] = 4 }) },
        { "custom without lambda", new OperatorConfig("custom") },
        { "custom lambda wrong type", new OperatorConfig("custom", new Dictionary<string, object> { ["lambda"] = "s => s" }) },
        { "reserved entity type", new OperatorConfig("replace", new Dictionary<string, object> { ["entity_type"] = "PERSON" }) },
    };

    [Theory]
    [MemberData(nameof(BadConfigurations))]
    public void Anonymize_ShouldRejectABadOperator_EvenWhenItsEntityNeverOccurs(string because, OperatorConfig config)
    {
        // no detections at all, and one detection of an unrelated type
        var withoutDetections = () => _anonymizer.Anonymize("nothing here", [], Map(("NEVER_SEEN", config)));
        var withAnother = () => _anonymizer.Anonymize("abc", [new RecognizerResult("OTHER", 0, 3, 1.0)], Map(("NEVER_SEEN", config)));
        var asDefault = () => _anonymizer.Anonymize("nothing here", [], Map(("DEFAULT", config)));

        withoutDetections.Should().ThrowExactly<ArgumentException>(because).Where(e => e.ParamName == "operators" && e.Message.Contains("NEVER_SEEN"));
        withAnother.Should().ThrowExactly<ArgumentException>(because);
        asDefault.Should().ThrowExactly<ArgumentException>(because);
    }

    [Fact]
    public void Anonymize_ShouldRejectAMapWithANullConfiguration()
    {
        var act = () => _anonymizer.Anonymize("abc", [], new Dictionary<string, OperatorConfig> { ["PERSON"] = null! });

        act.Should().ThrowExactly<ArgumentException>();
    }

    [Fact]
    public void Deanonymize_ShouldRejectABadReverseOperator_EvenWithoutItems()
    {
        var withoutKey = () => _deanonymizer.Deanonymize("abc", [], Map(("NEVER_SEEN", new OperatorConfig("decrypt"))));
        var forward = () => _deanonymizer.Deanonymize("abc", [], Map(("DEFAULT", Encrypt())));

        withoutKey.Should().ThrowExactly<ArgumentException>().WithMessage("*NEVER_SEEN*'key'*");
        forward.Should().ThrowExactly<ArgumentException>();
    }

    [Fact]
    public void OperatorErrors_ShouldNotEchoTheKey()
    {
        var operators = Map(("DEFAULT", new OperatorConfig("encrypt", new Dictionary<string, object> { ["key"] = "correct-horse" })));

        var act = () => _anonymizer.Anonymize("abc", [], operators);

        act.Should().ThrowExactly<ArgumentException>().Where(e => !e.ToString().Contains("correct-horse"));
    }

    public static TheoryData<string, Dictionary<string, object>, string> EquivalentMaskSettings() => new()
    {
        { "int and string", new() { ["chars_to_mask"] = 4, ["masking_char"] = "#" }, "####5678" },
        { "long and char", new() { ["chars_to_mask"] = 4L, ["masking_char"] = '#' }, "####5678" },
        { "short", new() { ["chars_to_mask"] = (short)4, ["masking_char"] = '#' }, "####5678" },
        { "more than there is", new() { ["chars_to_mask"] = long.MaxValue }, "********" },
        { "json", Json("""{"chars_to_mask":4,"masking_char":"#","from_end":true}"""), "1234####" },
        { "json, defaults", Json("""{"chars_to_mask":2}"""), "**345678" },
    };

    [Theory]
    [MemberData(nameof(EquivalentMaskSettings))]
    public void Mask_ShouldAcceptEveryTypeThatMeansTheSameThing(string because, Dictionary<string, object> parameters, string expected)
    {
        var operators = Map(("DEFAULT", new OperatorConfig("mask", parameters)));

        _anonymizer.Anonymize("12345678", [new RecognizerResult("X", 0, 8, 1.0)], operators).Text.Should().Be(expected, because);
    }

    public static TheoryData<object, int> HashTypes() => new()
    {
        { "sha256", 64 },
        { "sha512", 128 },
        { 256, 64 },
        { 512, 128 },
        { 512L, 128 },
        { Json("""{"hash_type":512}""")["hash_type"], 128 },
        { Json("""{"hash_type":"sha512"}""")["hash_type"], 128 },
    };

    [Theory]
    [MemberData(nameof(HashTypes))]
    public void Hash_ShouldHonourTheHashTypeHoweverItIsWritten(object hashType, int expectedHexLength)
    {
        // 512 as a number used to give SHA-256 without a word
        var operators = Map(("DEFAULT", new OperatorConfig("hash", new Dictionary<string, object> { [OperatorParams.HashType] = hashType })));

        _anonymizer.Anonymize("abc", [new RecognizerResult("X", 0, 3, 1.0)], operators).Text.Should().HaveLength(expectedHexLength);
    }

    [Fact]
    public void Replace_ShouldRemoveTheText_WhenNewValueIsExplicitlyEmpty()
    {
        RecognizerResult[] detections = [new("PHONE_NUMBER", 5, 13, 1.0)];

        string With(Dictionary<string, object>? parameters) =>
            _anonymizer.Anonymize("call 555-0100 now", detections, Map(("DEFAULT", new OperatorConfig("replace", parameters)))).Text;

        With(new() { [OperatorParams.NewValue] = "" }).Should().Be("call  now");
        With(Json("""{"new_value":""}""")).Should().Be("call  now");
        With(new() { [OperatorParams.NewValue] = "[gone]" }).Should().Be("call [gone] now");
        With(null).Should().Be("call <PHONE_NUMBER> now");
    }

    [Fact]
    public void OperatorParamsGet_ShouldThrowOnAWrongType_AndFallBackOnlyWhenTheKeyIsAbsent()
    {
        var parameters = new Dictionary<string, object> { ["flag"] = "yes" };

        OperatorParams.Get(parameters, "missing", "fallback").Should().Be("fallback");
        OperatorParams.Get<string>(parameters, "flag").Should().Be("yes");

        var act = () => OperatorParams.Get<bool>(parameters, "flag");
        act.Should().ThrowExactly<ArgumentException>();
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public void OperatorConfig_ShouldRequireAnOperatorName(string? name)
    {
        var act = () => new OperatorConfig(name!);

        act.Should().Throw<ArgumentException>();
    }

    // ---- ANON-10: a custom function that returns null ----

    [Fact]
    public void Custom_ShouldFailClearly_WhenTheLambdaReturnsNull()
    {
        var config = Custom(_ => null!);

        var direct = () => new CustomOperator().Operate("abc", config.Parameters);
        var viaEngine = () => _anonymizer.Anonymize("abc", [new RecognizerResult("X", 0, 3, 1.0)], Map(("DEFAULT", config)));
        var reverse = () => _deanonymizer.Deanonymize("abc", [new OperatorResult(0, 3, "X", "abc", "custom")], Map(("DEFAULT", config)));

        direct.Should().ThrowExactly<InvalidOperationException>().WithMessage("*returned null*");
        viaEngine.Should().ThrowExactly<InvalidOperationException>().WithMessage("*returned null*");
        reverse.Should().ThrowExactly<InvalidOperationException>().WithMessage("*returned null*");
    }

    [Fact]
    public void Custom_ShouldRemoveTheValue_WhenTheLambdaReturnsAnEmptyString()
    {
        _anonymizer.Anonymize("a-b", [new RecognizerResult("X", 1, 2, 1.0)], Map(("DEFAULT", Custom(_ => string.Empty))))
            .Text.Should().Be("ab");
    }

    // ---- ANON-11: registering operators ----

    [Fact]
    public void AddOperator_ShouldRejectAnOperatorOfTheWrongDirection()
    {
        var reverseOnAnonymizer = () => _anonymizer.AddOperator(new DecryptOperator());
        var forwardOnDeanonymizer = () => _deanonymizer.AddOperator(new ReplaceOperator());
        var undefined = () => new OperatorsFactory().AddOperator(new NamedOperator("odd", (OperatorType)7));
        var nameless = () => _anonymizer.AddOperator(new NamedOperator(" ", OperatorType.Anonymize));

        reverseOnAnonymizer.Should().ThrowExactly<ArgumentException>().Where(e => e.ParamName == "op");
        forwardOnDeanonymizer.Should().ThrowExactly<ArgumentException>().Where(e => e.ParamName == "op");
        undefined.Should().ThrowExactly<ArgumentException>();
        nameless.Should().ThrowExactly<ArgumentException>();
        _anonymizer.GetAnonymizers().Should().NotContain("decrypt");
    }

    [Fact]
    public void AddOperator_ShouldRegisterAnOperatorOfTheRightDirection()
    {
        _anonymizer.AddOperator(new NamedOperator("shout", OperatorType.Anonymize));
        _deanonymizer.AddOperator(new NamedOperator("whisper", OperatorType.Deanonymize));

        var anonymized = _anonymizer.Anonymize("hi ann", [new RecognizerResult("PERSON", 3, 6, 1.0)], Map(("DEFAULT", new OperatorConfig("shout"))));
        var restored = _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("DEFAULT", new OperatorConfig("whisper"))));

        anonymized.Text.Should().Be("hi shout(ann)");
        restored.Text.Should().Be("hi whisper(shout(ann))");
        restored.Unrestored.Should().BeEmpty();
    }

    [Fact]
    public void AddOperator_ShouldBeSafe_WhileOtherThreadsRegisterAndAnonymize()
    {
        const int Count = 20_000;
        var engine = new AnonymizerEngine();
        var builtIn = engine.GetAnonymizers().Count;
        RecognizerResult[] detections = [new("X", 0, 3, 1.0)];

        Parallel.For(0, Count, i =>
        {
            engine.AddOperator(new NamedOperator("op" + i, OperatorType.Anonymize));
            engine.Anonymize("abc", detections, Map(("DEFAULT", new OperatorConfig("op" + i)))).Text.Should().Be($"op{i}(abc)");
        });

        engine.GetAnonymizers().Should().HaveCount(builtIn + Count);
    }

    // ---- ANON-12 (fixed in passing): a line break keeps two values apart ----

    [Fact]
    public void AdjacentEntities_ShouldNotMergeAcrossASpaceAndALineBreak()
    {
        const string text = "a@b.com \nc@d.com";
        RecognizerResult[] detections = [new("EMAIL_ADDRESS", 0, 7, 1.0), new("EMAIL_ADDRESS", 9, 16, 1.0)];

        var result = _anonymizer.Anonymize(text, detections);

        result.Text.Should().Be("<EMAIL_ADDRESS> \n<EMAIL_ADDRESS>");
        result.Items.Should().HaveCount(2);

        using var engine = new PiiEngine();
        engine.Anonymize("Send it to a@b.com \nc@d.com today").Text.Should().Be("Send it to <EMAIL_ADDRESS> \n<EMAIL_ADDRESS> today");
    }

    // ---- ANON-14: how an entity type finds its operator ----

    [Fact]
    public void OperatorLookup_ShouldHonourTheCallersComparer()
    {
        RecognizerResult[] detections = [new("EMAIL_ADDRESS", 0, 8, 1.0), new("PERSON", 9, 12, 1.0)];
        var ignoreCase = new Dictionary<string, OperatorConfig>(StringComparer.OrdinalIgnoreCase)
        {
            ["email_address"] = new("redact"),
            ["default"] = Custom(_ => "?"),
        };

        _anonymizer.Anonymize("ann@x.io Ann", detections, ignoreCase).Text.Should().Be(" ?");
    }

    [Fact]
    public void OperatorLookup_ShouldBeCaseSensitive_InAPlainDictionary()
    {
        RecognizerResult[] detections = [new("EMAIL_ADDRESS", 0, 8, 1.0)];
        var operators = Map(("email_address", new OperatorConfig("keep")), ("DEFAULT", new OperatorConfig("redact")));

        _anonymizer.Anonymize("ann@x.io", detections, operators).Text.Should().BeEmpty();
    }

    [Theory]
    [InlineData("default")]
    [InlineData("Default")]
    public void OperatorLookup_ShouldRejectAMisspeltDefaultKey_InACaseSensitiveMap(string key)
    {
        // it used to be an entity type that never occurs, so the fallback silently stayed 'replace'
        var forward = () => _anonymizer.Anonymize("abc", [], Map((key, new OperatorConfig("redact"))));
        var reverse = () => _deanonymizer.Deanonymize("abc", [], Map((key, Decrypt())));

        forward.Should().ThrowExactly<ArgumentException>().WithMessage("*reserved fallback key 'DEFAULT'*");
        reverse.Should().ThrowExactly<ArgumentException>().WithMessage("*reserved fallback key 'DEFAULT'*");
    }

    [Fact]
    public void ReverseOperatorLookup_ShouldHonourTheCallersComparer()
    {
        var anonymized = _anonymizer.Anonymize("Ann", [new RecognizerResult("PERSON", 0, 3, 1.0)], Map((OperatorConfig.DefaultKey, Encrypt())));
        var reverse = new Dictionary<string, OperatorConfig>(StringComparer.OrdinalIgnoreCase) { ["person"] = Decrypt() };

        _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, reverse).Text.Should().Be("Ann");
    }

    // ---- ANON-15: crypto hardening ----

    [Fact]
    public void EncryptedToken_ShouldBeBoundToItsEntityType()
    {
        const string text = "Ann mailed ann@x.io";
        RecognizerResult[] detections = [new("PERSON", 0, 3, 0.9), new("EMAIL_ADDRESS", 11, 19, 1.0)];
        var anonymized = _anonymizer.Anonymize(text, detections, Map(("DEFAULT", Encrypt())));
        var (person, email) = (anonymized.Items[0].Text, anonymized.Items[1].Text);

        // someone with write access to the stored text swaps the two tokens
        var swappedText = email + " mailed " + person;
        OperatorResult[] swappedItems =
        [
            new(0, email.Length, "PERSON", email, "encrypt"),
            new(swappedText.Length - person.Length, swappedText.Length, "EMAIL_ADDRESS", person, "encrypt"),
        ];
        // ... or relabels a token
        OperatorResult[] relabelled = [new(0, person.Length, "EMAIL_ADDRESS", person, "encrypt")];

        var swapped = () => _deanonymizer.Deanonymize(swappedText, swappedItems, Map(("DEFAULT", Decrypt())));
        var relabel = () => _deanonymizer.Deanonymize(person, relabelled, Map(("DEFAULT", Decrypt())));

        swapped.Should().ThrowExactly<InvalidOperationException>().WithMessage("*another entity type*");
        relabel.Should().ThrowExactly<InvalidOperationException>();
        _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, Map(("DEFAULT", Decrypt()))).Text.Should().Be(text);
    }

    [Fact]
    public void AesCipher_ShouldBindTheContext_ThroughTheAssociatedData()
    {
        var token = AesCipher.Encrypt(Key, "jane@contoso.com", "EMAIL_ADDRESS");

        Base64Url.DecodeFromChars(token)[0].Should().Be(0x02);
        AesCipher.Decrypt(Key, token, "EMAIL_ADDRESS").Should().Be("jane@contoso.com");

        var otherContext = () => AesCipher.Decrypt(Key, token, "PERSON");
        var noContext = () => AesCipher.Decrypt(Key, token);
        otherContext.Should().ThrowExactly<AuthenticationTagMismatchException>();
        noContext.Should().ThrowExactly<AuthenticationTagMismatchException>();

        // no context and the empty context are the same thing
        AesCipher.Decrypt(Key, AesCipher.Encrypt(Key, "x"), string.Empty).Should().Be("x");
    }

    // written by the previous format (version 0x01, nothing bound) with the key above
    private const string TokenInThePreviousFormat = "AYuourlcsuDtc06uThw3I8R9gpO8knebNikaCg2Jx_12UQ6dwIZ8T188DJWN";

    [Fact]
    public void TokensInThePreviousFormat_ShouldStillDecrypt()
    {
        AesCipher.Decrypt(Key, TokenInThePreviousFormat).Should().Be("jane@contoso.com");
        AesCipher.Decrypt(Key, TokenInThePreviousFormat, "EMAIL_ADDRESS").Should().Be("jane@contoso.com");

        OperatorResult[] items = [new(5, 5 + TokenInThePreviousFormat.Length, "EMAIL_ADDRESS", TokenInThePreviousFormat, "encrypt")];
        _deanonymizer.Deanonymize("mail " + TokenInThePreviousFormat + " now", items, Map(("DEFAULT", Decrypt())))
            .Text.Should().Be("mail jane@contoso.com now");
    }

    [Fact]
    public void TokenInThePreviousFormat_ShouldNotPassAsTheCurrentOne()
    {
        var raw = Base64Url.DecodeFromChars(TokenInThePreviousFormat);
        raw[0].Should().Be(0x01);
        raw[0] = 0x02;

        var act = () => AesCipher.Decrypt(Key, Base64Url.EncodeToString(raw));

        act.Should().ThrowExactly<AuthenticationTagMismatchException>();
    }

    [Theory]
    [InlineData("{0}==")] // padding
    [InlineData("{0}\n")] // trailing line break
    [InlineData(" {0}")] // leading space
    [InlineData("{1} {2}")] // space inside
    public void Decrypt_ShouldRejectANonCanonicalSpellingOfAToken(string shape)
    {
        // 31 bytes: the canonical form has no padding, and the BCL decoder would take all of these
        var token = AesCipher.Encrypt(Key, "ab", "X");
        var other = shape.Replace("{0}", token).Replace("{1}", token[..10]).Replace("{2}", token[10..]);
        Base64Url.DecodeFromChars(other).Should().Equal(Base64Url.DecodeFromChars(token));

        var direct = () => AesCipher.Decrypt(Key, other, "X");
        var viaEngine = () => _deanonymizer.Deanonymize(other, [new OperatorResult(0, other.Length, "X", other, "encrypt")], Map(("DEFAULT", Decrypt())));

        direct.Should().ThrowExactly<FormatException>();
        viaEngine.Should().ThrowExactly<InvalidOperationException>().WithMessage("*not a valid base64url ciphertext*");
        AesCipher.Decrypt(Key, token, "X").Should().Be("ab");
    }

    // ---- properties that must survive any change to span resolution or the operators ----

    [Fact]
    public void RandomDetections_ShouldRoundTripExactly_ThroughEncryptAndReidentify()
    {
        var random = new Random(20261211);
        var decrypt = Map(("DEFAULT", Decrypt()));

        for (var round = 0; round < 4_000; round++)
        {
            var sample = RandomSample(random);

            // every type is encrypted or kept, so the whole text must come back
            var operators = Map(("DEFAULT", Encrypt()));
            foreach (var type in Types)
            {
                if (random.Next(4) == 0)
                {
                    operators[type] = new OperatorConfig("keep");
                }
            }

            var anonymized = _anonymizer.Anonymize(sample.Text, sample.Detections, operators, mergeEntitiesWithSpaces: random.Next(2) == 0);
            AssertItemsMatchText(anonymized);

            var stored = JsonSerializer.Serialize(PiiDeidentificationResult.FromEngineResult(anonymized));
            var loaded = JsonSerializer.Deserialize<PiiDeidentificationResult>(stored)!;
            loaded.IsReversible.Should().BeTrue();

            var restored = _deanonymizer.Deanonymize(loaded.AnonymizedText, loaded.Items, decrypt);

            restored.Text.Should().Be(sample.Text);
            restored.Unrestored.Should().BeEmpty();
            AssertItemsMatchText(restored);
        }
    }

    [Fact]
    public void RandomDetections_ShouldNeverLeaveRedactedTextInTheClear_WhateverTheOperators()
    {
        var random = new Random(11122026);
        var decrypt = Map(("DEFAULT", Decrypt()));

        // every operator output below is ASCII, and no glyph of the sample text is
        Func<OperatorConfig>[] choices =
        [
            () => new OperatorConfig("replace"),
            () => new OperatorConfig("replace", new Dictionary<string, object> { [OperatorParams.NewValue] = "#" }),
            () => new OperatorConfig("redact"),
            () => new OperatorConfig("hash"),
            () => Encrypt(),
            () => Custom(s => $"[{s.Length}]"),
            () => new OperatorConfig("keep"),
            () => new OperatorConfig("mask", new Dictionary<string, object>
            {
                [OperatorParams.CharsToMask] = random.Next(1, 6),
                [OperatorParams.FromEnd] = random.Next(2) == 0,
            }),
        ];

        for (var round = 0; round < 4_000; round++)
        {
            var sample = RandomSample(random);
            var operators = Map(("DEFAULT", choices[random.Next(choices.Length)]()));
            foreach (var type in Types)
            {
                if (random.Next(3) > 0)
                {
                    operators[type] = choices[random.Next(choices.Length)]();
                }
            }

            string OperatorOf(string type) => (operators.TryGetValue(type, out var config) ? config : operators["DEFAULT"]).OperatorName;

            var anonymized = _anonymizer.Anonymize(sample.Text, sample.Detections, operators, mergeEntitiesWithSpaces: random.Next(2) == 0);
            AssertItemsMatchText(anonymized);

            // what each glyph of the text is owed: gone, possibly masked, or untouched
            var redacted = new bool[sample.Glyphs.Count];
            var masked = new bool[sample.Glyphs.Count];
            foreach (var detection in sample.Detections)
            {
                var flags = OperatorOf(detection.EntityType) switch { "keep" => null, "mask" => masked, _ => redacted };
                for (var g = 0; flags is not null && g < sample.Glyphs.Count; g++)
                {
                    if (sample.Glyphs[g].Offset >= detection.Start && sample.Glyphs[g].Offset < detection.End)
                    {
                        flags[g] = true;
                    }
                }
            }

            var lastSeen = -1;
            for (var g = 0; g < sample.Glyphs.Count; g++)
            {
                var at = anonymized.Text.IndexOf(sample.Glyphs[g].Value, StringComparison.Ordinal);
                if (redacted[g])
                {
                    at.Should().Be(-1, "a character covered by a redacting detection must not survive (round {0})", round);
                }
                else if (!masked[g])
                {
                    at.Should().BeGreaterThan(lastSeen, "text outside every redacting detection stays, in order (round {0})", round);
                    lastSeen = at;
                }
            }

            // and a mixed result reverses in part without throwing
            var restored = _deanonymizer.Deanonymize(anonymized.Text, anonymized.Items, decrypt);
            AssertItemsMatchText(restored.Text, restored.Items);
            AssertItemsMatchText(restored.Text, restored.Unrestored);
            (restored.Items.Count + restored.Unrestored.Count).Should().Be(anonymized.Items.Count);
            restored.Unrestored.All(i => i.Operator is not ("encrypt" or "keep")).Should().BeTrue("every encrypted span is restored");
            restored.Items.All(i => i.Operator is "decrypt" or "keep").Should().BeTrue("nothing else holds original text");
        }
    }

    private static readonly string[] Types = ["T0", "T1", "T2", "T3"];

    // distinct non-ASCII glyphs: Greek and Cyrillic capitals, and emoji that need a surrogate pair
    private static readonly string[] GlyphPool =
    [
        .. Enumerable.Range(0x0391, 17).Select(char.ConvertFromUtf32),
        .. Enumerable.Range(0x0410, 32).Select(char.ConvertFromUtf32),
        .. Enumerable.Range(0x1F600, 40).Select(char.ConvertFromUtf32),
    ];

    private sealed record Sample(string Text, List<(int Offset, string Value)> Glyphs, List<RecognizerResult> Detections);

    // a text in which every glyph occurs once (so "did it survive" is a substring test), broken up by
    // spaces and line breaks, with a handful of random, overlapping detections that never cut a glyph
    private static Sample RandomSample(Random random)
    {
        var pool = (string[])GlyphPool.Clone();
        random.Shuffle(pool);

        var text = new StringBuilder();
        var glyphs = new List<(int Offset, string Value)>();
        var boundaries = new List<int> { 0 };
        foreach (var glyph in pool.Take(random.Next(8, 40)))
        {
            if (random.Next(5) == 0)
            {
                text.Append(random.Next(4) == 0 ? '\n' : ' ');
                boundaries.Add(text.Length);
            }

            glyphs.Add((text.Length, glyph));
            text.Append(glyph);
            boundaries.Add(text.Length);
        }

        var detections = new List<RecognizerResult>();
        for (var d = random.Next(1, 8); d > 0; d--)
        {
            var from = random.Next(boundaries.Count - 1);
            var to = random.Next(from + 1, Math.Min(boundaries.Count - 1, from + 10) + 1);
            detections.Add(new RecognizerResult(Types[random.Next(Types.Length)], boundaries[from], boundaries[to], random.Next(1, 5) / 4.0));
        }

        return new Sample(text.ToString(), glyphs, detections);
    }

    private static Dictionary<string, object> Json(string json) =>
        JsonSerializer.Deserialize<Dictionary<string, object>>(json)!;

    private static void AssertItemsMatchText(EngineResult result) => AssertItemsMatchText(result.Text, result.Items);

    private static void AssertItemsMatchText(string text, IReadOnlyList<OperatorResult> items)
    {
        var previousEnd = 0;
        foreach (var item in items)
        {
            item.Start.Should().BeGreaterThanOrEqualTo(previousEnd, "items are ordered and never overlap");
            text[item.Start..item.End].Should().Be(item.Text);
            previousEnd = item.End;
        }
    }

    private sealed class NamedOperator(string name, OperatorType type) : IOperator
    {
        public string Name => name;

        public OperatorType Type => type;

        public string Operate(string text, IReadOnlyDictionary<string, object> parameters) => $"{name}({text})";

        public void Validate(IReadOnlyDictionary<string, object> parameters)
        {
        }
    }
}
