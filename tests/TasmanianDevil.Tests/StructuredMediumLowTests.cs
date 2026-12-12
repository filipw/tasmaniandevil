using System.Collections;
using System.Collections.Frozen;
using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using FluentAssertions;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Anonymizer;
using TasmanianDevil.Anonymizer.Operators;
using TasmanianDevil.Batch;
using TasmanianDevil.Structured;
using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Regression tests for the medium- and low-severity structured (JSON/CSV) and batch findings of the
/// 2026-12-11 code review (STRUCT-4 to STRUCT-16 in CODE_REVIEW_2026-12-11.md). Every behaviour is
/// exercised through both the synchronous and the asynchronous path.
/// </summary>
public class StructuredMediumLowTests
{
    private const string Card = "4012888888881881"; // Luhn-valid Visa test number
    private const string Email = "<EMAIL_ADDRESS>";

    private static readonly StructuredEngine Engine = new();
    private static readonly bool[] Modes = [false, true];

    private static readonly IReadOnlyDictionary<string, OperatorConfig> Keep =
        new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("keep") };

    private static readonly IReadOnlyDictionary<string, OperatorConfig> Hash =
        new Dictionary<string, OperatorConfig>
        {
            ["DEFAULT"] = new("hash", new Dictionary<string, object> { [OperatorParams.Key] = "0123456789abcdef" }),
        };

    private static async Task<string> Json(
        bool useAsync,
        string json,
        JsonRedactionScope? scope = null,
        IReadOnlyDictionary<string, OperatorConfig>? operators = null,
        bool indented = false,
        StructuredEngine? engine = null)
    {
        engine ??= Engine;
        return useAsync
            ? await engine.AnonymizeJsonAsync(json, scope, operators, indented)
            : engine.AnonymizeJson(json, scope, operators, indented);
    }

    private static async Task<StructuredCsvResult> Csv(
        bool useAsync,
        IReadOnlyList<string> header,
        IEnumerable<IReadOnlyList<string>> rows,
        StructuredCsvOptions? options = null,
        StructuredEngine? engine = null)
    {
        engine ??= Engine;
        return useAsync
            ? await engine.AnonymizeCsvAsync(header, rows, options)
            : engine.AnonymizeCsv(header, rows, options);
    }

    // ---- STRUCT-4: JSON numbers are analyzed ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNumber_ShouldBeRedacted_AndBecomeAString(bool useAsync)
    {
        var redacted = await Json(useAsync, """{"card":4012888888881881,"cards":[4012888888881881,12],"note":"paid by card","paid":true}""");

        redacted.Should().Be("""{"card":"<CREDIT_CARD>","cards":["<CREDIT_CARD>",12],"note":"paid by card","paid":true}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNumber_ShouldUseThePropertyNameAsContext(bool useAsync)
    {
        // nine bare digits are an SSN only because the field says so
        var redacted = await Json(useAsync, """{"ssn":856456789,"total":856456789,"passport":{"number":123456789}}""");

        redacted.Should().Be("""{"ssn":"<US_SSN>","total":856456789,"passport":{"number":"<US_PASSPORT>"}}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNumber_ShouldBeAnalyzedAsWritten_NotAsADouble(bool useAsync)
    {
        // 19 digits do not survive a round trip through a double (it would read 4E+18), and a sign or
        // fraction around the digits stays in the resulting string
        var redacted = await Json(useAsync, """{"a":4000000000000000006,"b":-4012888888881881,"c":4012888888881881.0}""");

        redacted.Should().Be("""{"a":"<CREDIT_CARD>","b":"-<CREDIT_CARD>","c":"<CREDIT_CARD>.0"}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNumber_ShouldStayByteIdentical_WhenItIsNotPii(bool useAsync)
    {
        const string json =
            """{"age":42,"price":19.99,"qty":3,"ratio":0.50,"big":12345678901234567890123,"exp":1E+2,"neg":-0,"ms":1702300000123,"lat":51.507351,"lng":-0.127758,"year":2024,"port":8080,"zip":90210,"total":856456789,"small":1e-7,"id":48213}""";

        (await Json(useAsync, json)).Should().Be(json);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNumber_ShouldHonourScopeAndOperators(bool useAsync)
    {
        const string json = """{"card":4012888888881881,"backup":4012888888881881}""";

        var excluded = await Json(useAsync, json, new JsonRedactionScope { ExcludePaths = ["backup"] });
        var kept = await Json(useAsync, json, operators: Keep);
        var hashed = JsonNode.Parse(await Json(useAsync, json, operators: Hash))!;

        excluded.Should().Be("""{"card":"<CREDIT_CARD>","backup":4012888888881881}""");
        // an operator that returns the value as it was leaves the number a number
        kept.Should().Be(json);
        hashed["card"]!.GetValue<string>().Should().MatchRegex("^[0-9a-f]{64}$");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNumber_ShouldBeRedacted_WhenItIsTheWholeDocument_AndThroughTheFacade(bool useAsync)
    {
        using var facade = new PiiEngine();

        var root = await Json(useAsync, Card);
        var viaFacade = useAsync
            ? await facade.AnonymizeJsonAsync("""{"card":4012888888881881,"n":7}""")
            : facade.AnonymizeJson("""{"card":4012888888881881,"n":7}""");

        root.Should().Be("\"<CREDIT_CARD>\"");
        viaFacade.Should().Be("""{"card":"<CREDIT_CARD>","n":7}""");
    }

    // ---- STRUCT-5: property names are analyzed ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldBeRedacted_AndKeptApart_WhenTheyCollide(bool useAsync)
    {
        var redacted = await Json(
            useAsync,
            """{"contacts":{"jane@example.com":{"age":31},"bob@example.com":{"age":47},"mail carol@example.com first":{"age":52}}}""");

        redacted.Should().Be(
            """{"contacts":{"<EMAIL_ADDRESS>":{"age":31},"<EMAIL_ADDRESS>_2":{"age":47},"mail <EMAIL_ADDRESS> first":{"age":52}}}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldNeverShadowAMemberThatWasAlreadyThere(bool useAsync)
    {
        // the tag and its first suffix are taken by members that are not redacted, one of them later
        // in the object than the names that are
        var redacted = await Json(
            useAsync,
            """{"jane@example.com":1,"<EMAIL_ADDRESS>":2,"bob@example.com":3,"<EMAIL_ADDRESS>_2":4}""");

        redacted.Should().Be("""{"<EMAIL_ADDRESS>_3":1,"<EMAIL_ADDRESS>":2,"<EMAIL_ADDRESS>_4":3,"<EMAIL_ADDRESS>_2":4}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldStayAsTheyAre_WhenTheyAreOrdinaryFieldNames(bool useAsync)
    {
        const string json =
            """{"email":"x","phone_number":"y","firstName":"z","address":{"line1":"q","postal_code":"1"},"id":1,"created_at":"t","ssn":"n","credit_card":"n","items":[{"sku":"a","qty":1}],"is_active":true,"IBAN":"n","date-of-birth":"n","user name":"n","URL":"n","ip_address":"n"}""";

        (await Json(useAsync, json)).Should().Be(json);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldUseTheEnclosingPropertyAsContext(bool useAsync)
    {
        var redacted = await Json(useAsync, """{"ssn":{"856456789":true},"total":{"856456789":true}}""");

        redacted.Should().Be("""{"ssn":{"<US_SSN>":true},"total":{"856456789":true}}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldBeLeftAlone_OnlyWhenTheCallerSaysSo(bool useAsync)
    {
        const string json = """{"jane@example.com":"bob@example.com","4012888888881881":4012888888881881}""";

        var byDefault = await Json(useAsync, json);
        var namesKept = await Json(useAsync, json, new JsonRedactionScope { RedactPropertyNames = false });

        new JsonRedactionScope().RedactPropertyNames.Should().BeTrue();
        byDefault.Should().Be("""{"<EMAIL_ADDRESS>":"<EMAIL_ADDRESS>","<CREDIT_CARD>":"<CREDIT_CARD>"}""");
        namesKept.Should().Be("""{"jane@example.com":"<EMAIL_ADDRESS>","4012888888881881":"<CREDIT_CARD>"}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldFollowTheScope_LikeTheValuesTheyName(bool useAsync)
    {
        const string json = """{"a":{"jane@example.com":"x"},"b":{"bob@example.com":"y"}}""";

        var excluded = await Json(useAsync, json, new JsonRedactionScope { ExcludePaths = ["b"] });
        var included = await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["b"] });

        excluded.Should().Be("""{"a":{"<EMAIL_ADDRESS>":"x"},"b":{"bob@example.com":"y"}}""");
        included.Should().Be("""{"a":{"jane@example.com":"x"},"b":{"<EMAIL_ADDRESS>":"y"}}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldGetDistinctReplacements_WithoutSuffixes_WhenTheOperatorYieldsThem(bool useAsync)
    {
        var hashed = JsonNode.Parse(await Json(useAsync, """{"jane@example.com":1,"bob@example.com":2}""", operators: Hash))!.AsObject();
        var removed = await Json(
            useAsync,
            """{"jane@example.com":1,"bob@example.com":2}""",
            operators: new Dictionary<string, OperatorConfig> { ["DEFAULT"] = new("redact") });

        hashed.Select(p => p.Key).Should().HaveCount(2).And.OnlyContain(k => Regex.IsMatch(k, "^[0-9a-f]{64}$"));
        // even an operator that deletes the value cannot make two members one
        removed.Should().Be("""{"":1,"_2":2}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldStayUnique_WhenThousandsCollide(bool useAsync)
    {
        const int count = 20_000;
        var json = "{" + string.Join(",", Enumerable.Range(0, count).Select(i => $"\"user{i}@example.com\":{i}")) + "}";

        // one detection per name, without running every recognizer 20,000 times
        var engine = new StructuredEngine(new AnalyzerEngine(new RecognizerRegistry([new NeedleRecognizer("@example.com", wholeText: true)])));
        var redacted = JsonNode.Parse(await Json(useAsync, json, engine: engine))!.AsObject();

        redacted.Should().HaveCount(count);
        redacted.Select(p => p.Key).Should().OnlyContain(k => k.StartsWith("<NEEDLE>", StringComparison.Ordinal));
        redacted.Select(p => p.Value!.GetValue<int>()).Should().Equal(Enumerable.Range(0, count));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonNames_ShouldBeAnalyzedOncePerNameAndContext_NotOncePerOccurrence(bool useAsync)
    {
        var recorder = new RecordingRecognizer();
        var engine = new StructuredEngine(new AnalyzerEngine(new RecognizerRegistry([recorder])));
        var json = "[" + string.Join(",", Enumerable.Range(0, 50).Select(i => "{\"email\":\"v" + i + "\",\"tags\":{\"email\":\"w" + i + "\"}}")) + "]";

        await Json(useAsync, json, engine: engine);

        // "email" is analyzed once at the top level and once under "tags" (a different context)
        recorder.Seen.Count(t => t == "email").Should().Be(2);
        recorder.Seen.Count(t => t == "tags").Should().Be(1);
        recorder.Seen.Count(t => t.StartsWith('v')).Should().Be(50);
    }

    [Fact]
    public async Task JsonNamesAndNumbers_ShouldReachAsyncOnlyRecognizers_OnTheAsyncPath()
    {
        var engine = new StructuredEngine(new AnalyzerEngine(new RecognizerRegistry([new NeedleRecognizer("777000777", asyncOnly: true)])));
        const string json = """{"id 777000777":777000777,"n":[1777000777]}""";

        var redacted = await engine.AnonymizeJsonAsync(json);
        var sync = () => engine.AnonymizeJson(json);

        redacted.Should().Be("""{"id <NEEDLE>":"<NEEDLE>","n":["1<NEEDLE>"]}""");
        sync.Should().Throw<InvalidOperationException>().WithMessage("*Async*");
    }

    // ---- STRUCT-6 / STRUCT-12 / STRUCT-13: the path grammar ----

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("user.email ")]
    [InlineData(" user.email")]
    [InlineData("user. email")]
    [InlineData("user\t")]
    [InlineData("users[0].email")]
    [InlineData("users[*].email")]
    [InlineData("users.*")]
    [InlineData("$.")]
    [InlineData(".user")]
    [InlineData("user.")]
    [InlineData("user..email")]
    [InlineData("$..email")]
    [InlineData("user\\")]
    [InlineData("user\\name")]
    [InlineData("$['user']")]
    public void JsonScope_ShouldRejectAPathThatCouldNeverMatch_WhenItIsConfigured(string path)
    {
        var include = () => new JsonRedactionScope { IncludePaths = ["user", path] };
        var exclude = () => new JsonRedactionScope { ExcludePaths = [path] };

        include.Should().ThrowExactly<ArgumentException>().WithMessage("IncludePaths[1] is not a valid path*")
            .Which.ParamName.Should().Be("IncludePaths");
        exclude.Should().ThrowExactly<ArgumentException>().WithMessage("ExcludePaths[0] is not a valid path*");
    }

    [Fact]
    public void JsonScope_ShouldRejectANullPath_NamingTheListAndIndex()
    {
        var include = () => new JsonRedactionScope { IncludePaths = ["user", null!] };
        var exclude = () => new JsonRedactionScope { ExcludePaths = [null!] };

        include.Should().ThrowExactly<ArgumentException>().WithMessage("IncludePaths[1] is null.*");
        exclude.Should().ThrowExactly<ArgumentException>().WithMessage("ExcludePaths[0] is null.*");
    }

    [Fact]
    public void JsonScope_ShouldNotRepeatTheConfiguredPath_InItsErrorMessage()
    {
        var act = () => new JsonRedactionScope { IncludePaths = ["jane@example.com[0]"] };

        act.Should().ThrowExactly<ArgumentException>().Which.Message.Should().NotContain("jane");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldTreatADollarPrefixAsTheRoot(bool useAsync)
    {
        const string json = """{"user":{"email":"a@example.com","backup":"b@example.com"},"other":"c@example.com"}""";
        const string expected = """{"user":{"email":"<EMAIL_ADDRESS>","backup":"b@example.com"},"other":"c@example.com"}""";

        (await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["$.user.email"] })).Should().Be(expected);
        (await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["user.email"] })).Should().Be(expected);
        (await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["$"] }))
            .Should().Be("""{"user":{"email":"<EMAIL_ADDRESS>","backup":"<EMAIL_ADDRESS>"},"other":"<EMAIL_ADDRESS>"}""");
        (await Json(useAsync, json, new JsonRedactionScope { ExcludePaths = ["$"] })).Should().Be(json);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldAddressRootLevelValues_OnlyThroughTheRoot(bool useAsync)
    {
        (await Json(useAsync, "\"a@example.com\"", new JsonRedactionScope { IncludePaths = ["$"] })).Should().Be("\"<EMAIL_ADDRESS>\"");
        (await Json(useAsync, "\"a@example.com\"", new JsonRedactionScope { IncludePaths = ["user"] })).Should().Be("\"a@example.com\"");
        (await Json(useAsync, "\"a@example.com\"", new JsonRedactionScope { ExcludePaths = ["$"] })).Should().Be("\"a@example.com\"");

        // elements of a root array live at the root; a named path covers only what is under that name
        const string array = """["a@example.com",4012888888881881,{"k":"b@example.com"}]""";
        (await Json(useAsync, array, new JsonRedactionScope { IncludePaths = ["k"] }))
            .Should().Be("""["a@example.com",4012888888881881,{"k":"<EMAIL_ADDRESS>"}]""");
        (await Json(useAsync, array, new JsonRedactionScope { IncludePaths = ["$"] }))
            .Should().Be("""["<EMAIL_ADDRESS>","<CREDIT_CARD>",{"k":"<EMAIL_ADDRESS>"}]""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldAddressEveryArrayElement_ByTheArraysPath(bool useAsync)
    {
        const string json = """{"users":[{"email":"a@example.com","alt":"b@example.com"},{"email":"c@example.com"}],"tags":["d@example.com","e@example.com"]}""";

        var redacted = await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["users.email", "tags"] });

        redacted.Should().Be(
            """{"users":[{"email":"<EMAIL_ADDRESS>","alt":"b@example.com"},{"email":"<EMAIL_ADDRESS>"}],"tags":["<EMAIL_ADDRESS>","<EMAIL_ADDRESS>"]}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldRejectAPathThatMatchesOnlyWhenCaseIsIgnored(bool useAsync)
    {
        const string json = """{"user":{"email":"jane@example.com"}}""";

        var include = () => Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["user.phone", "User.Email"] });

        var thrown = await include.Should().ThrowExactlyAsync<ArgumentException>();
        thrown.WithMessage("IncludePaths[1]*letter case*").Which.Message.Should().NotContainAny("jane", "Email");

        // a mistyped exclusion excludes nothing, so the property is analyzed: nothing is left in clear
        var excluded = await Json(useAsync, json, new JsonRedactionScope { ExcludePaths = ["USER"] });
        excluded.Should().Be("""{"user":{"email":"<EMAIL_ADDRESS>"}}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldNotThrow_WhenAPathNamesAFieldThisDocumentDoesNotHave(bool useAsync)
    {
        const string json = """{"user":{"email":"jane@example.com"},"Email":"a@example.com","email":"b@example.com"}""";

        // an optional field that is absent
        var absent = await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["user.phone", "user.email"] });
        // both spellings are listed, as for documents from two producers
        var bothSpellings = await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["user.email", "user.Email"] });
        // the path names a property exactly; its differently-cased sibling is simply another property
        var sibling = await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["email"] });

        absent.Should().Be("""{"user":{"email":"<EMAIL_ADDRESS>"},"Email":"a@example.com","email":"b@example.com"}""");
        bothSpellings.Should().Be(absent);
        sibling.Should().Be("""{"user":{"email":"jane@example.com"},"Email":"a@example.com","email":"<EMAIL_ADDRESS>"}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldMatchEscapedCharactersLiterally(bool useAsync)
    {
        const string json =
            """{"user.email":"a@example.com","user":{"email":"b@example.com"},"a[0]":"c@example.com","$":"d@example.com","end ":"e@example.com","back\\slash":"f@example.com","st*r":"g@example.com"}""";

        // names are left alone here so that the members can be told apart by name afterwards
        async Task<string[]> Redacted(string path)
        {
            var scope = new JsonRedactionScope { IncludePaths = [path], RedactPropertyNames = false };
            var node = JsonNode.Parse(await Json(useAsync, json, scope))!.AsObject();
            return [.. node.Where(p => p.Value!.ToJsonString().Contains("EMAIL_ADDRESS", StringComparison.Ordinal)).Select(p => p.Key)];
        }

        (await Redacted(@"user\.email")).Should().Equal("user.email");
        (await Redacted("user.email")).Should().Equal("user");
        (await Redacted(@"a\[0\]")).Should().Equal("a[0]");
        (await Redacted(@"\$")).Should().Equal("$");
        (await Redacted(@"$.\$")).Should().Equal("$");
        (await Redacted(@"end\ ")).Should().Equal("end ");
        (await Redacted(@"back\\slash")).Should().Equal(@"back\slash");
        (await Redacted(@"st\*r")).Should().Equal("st*r");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldNotCollapseAnEmptyPropertyName(bool useAsync)
    {
        const string json = """{"":{"b":"a@example.com"},"b":"c@example.com","a":{"":"e@example.com"}}""";

        var excludeB = await Json(useAsync, json, new JsonRedactionScope { ExcludePaths = ["b"] });
        var includeB = await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["b"] });
        var includeA = await Json(useAsync, json, new JsonRedactionScope { IncludePaths = ["a"] });

        // "" -> "b" is one level deeper than the top-level "b"
        excludeB.Should().Be("""{"":{"b":"<EMAIL_ADDRESS>"},"b":"c@example.com","a":{"":"<EMAIL_ADDRESS>"}}""");
        includeB.Should().Be("""{"":{"b":"a@example.com"},"b":"<EMAIL_ADDRESS>","a":{"":"e@example.com"}}""");
        includeA.Should().Be("""{"":{"b":"a@example.com"},"b":"c@example.com","a":{"":"<EMAIL_ADDRESS>"}}""");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task JsonScope_ShouldKeepThePathsItWasGiven_AndTreatAnEmptyAllowlistAsNone(bool useAsync)
    {
        var paths = new List<string> { "a" };
        var scope = new JsonRedactionScope { IncludePaths = paths };
        paths[0] = "b";
        paths.Add("users[0]");

        scope.IncludePaths.Should().Equal("a");
        (await Json(useAsync, """{"a":"a@example.com","b":"b@example.com"}""", scope))
            .Should().Be("""{"a":"<EMAIL_ADDRESS>","b":"b@example.com"}""");
        (await Json(useAsync, """{"a":"a@example.com"}""", new JsonRedactionScope { IncludePaths = [] }))
            .Should().Be("""{"a":"<EMAIL_ADDRESS>"}""");
    }

    // ---- STRUCT-10: malformed documents fail with one exception type and no content ----

    [Theory]
    [InlineData("""{"jane@example.com":"secret-one","jane@example.com":"secret-two"}""")]
    [InlineData("""{"ok":{"n":[{"jane@example.com":1,"x":2,"jane@example.com":3}]}}""")]
    // the same name written with and without an escape
    [InlineData("{\"jane@example.com\":1,\"j\\u0061ne@example.com\":2}")]
    public async Task Json_ShouldRejectDuplicatePropertyNames_WithoutEchoingThem(string json)
    {
        foreach (var useAsync in Modes)
        {
            foreach (var scope in new[] { null, new JsonRedactionScope { ExcludePaths = ["$"] }, new JsonRedactionScope { RedactPropertyNames = false } })
            {
                var act = () => Json(useAsync, json, scope);

                (await act.Should().ThrowExactlyAsync<JsonException>())
                    .WithMessage("*duplicate property names*")
                    .Which.Message.Should().NotContainAny("jane", "example", "secret");
            }
        }
    }

    [Fact]
    public async Task Json_ShouldRejectUnpairedSurrogates_WithoutEchoingTheText()
    {
        string[] documents =
        [
            "{\"a\":\"secret \uD800 value\"}", // raw, in a value
            "{\"secret \uDC00 name\":1}", // raw, in a name
            "{\"a\":\"secret \\uD800 value\"}", // escaped high surrogate with nothing after it
            "{\"a\":\"secret \\uDC00 value\"}", // escaped low surrogate on its own
            "{\"a\":\"secret \\uD800\\u0041 value\"}", // high surrogate followed by a non-surrogate
            "{\"secret \\uD800 name\":1}", // escaped, in a name
            "[[{\"deep\":[\"secret \\uD83D value\"]}]]",
        ];

        foreach (var json in documents)
        {
            foreach (var useAsync in Modes)
            {
                foreach (var scope in new[] { null, new JsonRedactionScope { ExcludePaths = ["$"] } })
                {
                    var act = () => Json(useAsync, json, scope);

                    (await act.Should().ThrowExactlyAsync<JsonException>())
                        .WithMessage("*unpaired UTF-16 surrogate*")
                        .Which.Message.Should().NotContainAny("secret", "value", "name");
                }
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldAcceptPairedSurrogates_RawOrEscaped(bool useAsync)
    {
        var json = "{\"raw \uD83D\uDE00\":\"\uD83D\uDE00 smile\",\"escaped\":\"\\uD83D\\uDE00 smile\"}";

        (await Json(useAsync, json)).Should().Be(json);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{\"secret-name\":tru3}")]
    [InlineData("{\"secret-name\":secret}")]
    [InlineData("{\"secret-name\" \"secret-value\"}")]
    [InlineData("{\"secret-name\":\"secret\\qvalue\"}")]
    [InlineData("{\"secret-name\":\"secret-value\",}")]
    [InlineData("{\"secret-name\":\"secret-value\"} secret")]
    [InlineData("{\"secret-name\":\"secret-value")]
    [InlineData("{'secret-name':1}")]
    [InlineData("{\"secret-name\":1} // secret")]
    [InlineData("\uFEFF{\"secret-name\":1}")]
    public async Task Json_ShouldFailClosedOnInvalidJson_WithoutEchoingTheText(string json)
    {
        foreach (var useAsync in Modes)
        {
            var act = () => Json(useAsync, json);

            (await act.Should().ThrowExactlyAsync<JsonException>()).Which.Message.Should().NotContain("secret");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldCapNestingAt64Levels(bool useAsync)
    {
        static string Nested(int depth) =>
            string.Concat(Enumerable.Repeat("{\"a\":[", depth / 2)) + "\"jane@example.com\"" + string.Concat(Enumerable.Repeat("]}", depth / 2));

        var atLimit = await Json(useAsync, Nested(64));
        var beyond = () => Json(useAsync, Nested(66));
        var arrays = () => Json(useAsync, new string('[', 65) + new string(']', 65));

        atLimit.Should().Be(Nested(64).Replace("jane@example.com", Email, StringComparison.Ordinal));
        await beyond.Should().ThrowExactlyAsync<JsonException>();
        await arrays.Should().ThrowExactlyAsync<JsonException>();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldRejectANullDocument(bool useAsync)
    {
        var act = () => Json(useAsync, null!);

        await act.Should().ThrowExactlyAsync<ArgumentNullException>();
    }

    // ---- STRUCT-11: what was not redacted is written exactly as it was ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldCopyUntouchedStringsAndNames_ByteForByte(bool useAsync)
    {
        // HTML-safe and ASCII-only escaping, an escaped solidus, a surrogate pair and control
        // characters, in names and in values, next to a value that is redacted
        var json =
            "{\"h\\u003Cb\\u003E\":\"\\u003Cscript\\u003Ealert(1)\\u003C\\/script\\u003E \\u0026 it\\u0027s\"," +
            "\"caf\\u00e9\":\"na\\u00EFve \\ud83d\\ude00 \\u0041\",\"tab\\tname\":\"line\\none\\r\\n\\u000b\\u007f\"," +
            "\"plain\":\"caf\u00e9 \uD83D\uDE00 <b> & 'q' \u2028\",\"mail\":\"jane@example.com\"}";

        var redacted = await Json(useAsync, json);

        redacted.Should().Be(json.Replace("jane@example.com", Email, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldKeepARedactedValueMinimallyEscaped_WhenItsSourceWas(bool useAsync)
    {
        // everything around the address stays byte-identical, and the tag stays readable
        var json = "{\"note\":\"line\\none \\\"quoted\\\" back\\\\slash\\ttab caf\u00e9 \uD83D\uDE00 <b> & it's, mail jane@example.com now\"}";

        var redacted = await Json(useAsync, json);

        redacted.Should().Be(json.Replace("jane@example.com", Email, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("{\"note\":\"\\u003Cb\\u003Ebold\\u003C\\/b\\u003E \\u0026 it\\u0027s jane@example.com\"}", "<b>bold</b> & it's <EMAIL_ADDRESS>")]
    [InlineData("{\"note\":\"caf\\u00e9 jane@example.com\"}", "caf\u00e9 <EMAIL_ADDRESS>")]
    [InlineData("{\"note\":\"see https:\\/\\/example.com\\/a?b=1\\u0026c=2\"}", "see <URL>")]
    public async Task Json_ShouldNeverUnescapeARedactedValue_WhoseSourceWasEscapedForHtmlOrAscii(string json, string expectedText)
    {
        foreach (var useAsync in Modes)
        {
            var redacted = await Json(useAsync, json);

            // same text once decoded, but nothing HTML-sensitive or non-ASCII is written in clear
            JsonNode.Parse(redacted)!["note"]!.GetValue<string>().Should().Be(expectedText);
            redacted.Should().NotContainAny("<", ">", "&", "'").And.MatchRegex("^[\\x20-\\x7e]+$");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldApplyTheSameEscapingRule_ToRedactedNames(bool useAsync)
    {
        var minimal = await Json(useAsync, "{\"caf\u00e9 <jane@example.com>\":1}");
        var htmlSafe = await Json(useAsync, "{\"caf\\u00e9 \\u003Cjane@example.com\\u003E\":1}");

        minimal.Should().Be("{\"caf\u00e9 <<EMAIL_ADDRESS>>\":1}");
        htmlSafe.Should().NotContainAny("<", ">", "\u00e9");
        JsonNode.Parse(htmlSafe)!.AsObject().Single().Key.Should().Be("caf\u00e9 <<EMAIL_ADDRESS>>");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldWriteValidJson_WhenAnOperatorReturnsAwkwardText(bool useAsync)
    {
        // quotes, a backslash, a control character, half a surrogate pair
        var operators = new Dictionary<string, OperatorConfig>
        {
            ["DEFAULT"] = new("custom", new Dictionary<string, object> { [CustomOperator.Lambda] = (Func<string, string>)(_ => "\"q\" \\ \u0001 \uD83D end") }),
        };

        var redacted = await Json(useAsync, """{"jane@example.com":"bob@example.com","n":4012888888881881}""", operators: operators);
        var node = JsonNode.Parse(redacted)!.AsObject();

        node.Select(p => p.Key).Should().Equal("\"q\" \\ \u0001 \uFFFD end", "n");
        node["n"]!.GetValue<string>().Should().Be("\"q\" \\ \u0001 \uFFFD end");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Json_ShouldFormatLikeSystemTextJson_CompactAndIndented(bool useAsync)
    {
        const string json = """
              { "a" : 1 , "b" : [ 1.50 , { "c" : [ ] , "d" : { } } , [ [ ] ] ] ,
                "e" : null , "f" : true , "g" : "text" , "h" : { "i" : false } }
            """;
        var reference = JsonNode.Parse(json)!;

        (await Json(useAsync, json)).Should().Be(reference.ToJsonString());
        (await Json(useAsync, json, indented: true)).Should().Be(reference.ToJsonString(new JsonSerializerOptions { WriteIndented = true }));
        (await Json(useAsync, " [ ] ", indented: true)).Should().Be("[]");
        (await Json(useAsync, " null ")).Should().Be("null");
        (await Json(useAsync, "{\"m\":\"jane@example.com\"}", indented: true))
            .Should().Be("{" + Environment.NewLine + "  \"m\": \"<EMAIL_ADDRESS>\"" + Environment.NewLine + "}");
    }

    // ---- JSON: randomized documents ----

    [Theory]
    [InlineData(20261211, true)]
    [InlineData(4, true)]
    [InlineData(1701, false)]
    public async Task Json_RandomDocuments_ShouldLoseEveryPlantedValue_AndNothingElse(int seed, bool redactNames)
    {
        var scope = new JsonRedactionScope { RedactPropertyNames = redactNames };
        var totals = new int[3];

        for (var i = 0; i < 120; i++)
        {
            var generator = new DocumentGenerator(seed + i);
            var json = generator.Document();

            var redacted = Engine.AnonymizeJson(json, scope);
            (await Engine.AnonymizeJsonAsync(json, scope)).Should().Be(redacted, "the async path must agree (seed {0})", seed + i);

            using var input = JsonDocument.Parse(json);
            using var output = JsonDocument.Parse(redacted);

            // 1. nothing planted survives, raw or decoded, in a value or (unless names are kept) a name
            foreach (var card in DocumentGenerator.Cards)
            {
                Regex.IsMatch(redacted, $@"(?<!\d){card}(?!\d)").Should().BeFalse("a planted card survived (seed {0})", seed + i);
            }

            if (redactNames)
            {
                redacted.Should().NotContain(DocumentGenerator.Marker, "a planted address survived (seed {0})", seed + i);
            }

            // 2. the shape is the same, untouched values are byte-identical, redacted ones are what
            //    the anonymizer makes of the decoded text, and no two members share a name
            Compare(input.RootElement, output.RootElement, redactNames, totals, seed + i);

            // 3. every string and name that was not redacted is in the output exactly as written
            foreach (var token in generator.UntouchedTokens)
            {
                redacted.Should().Contain(token, "an untouched token changed (seed {0})", seed + i);
            }

            // 4. redacting the result again changes nothing
            Engine.AnonymizeJson(redacted, scope).Should().Be(redacted, "the output must be stable (seed {0})", seed + i);
        }

        // the documents really did contain what the test is about
        totals[0].Should().BeGreaterThan(100, "planted string values");
        totals[1].Should().BeGreaterThan(50, "planted numbers");
        if (redactNames)
        {
            totals[2].Should().BeGreaterThan(50, "planted names");
        }
    }

    private static void Compare(JsonElement input, JsonElement output, bool redactNames, int[] totals, int seed)
    {
        switch (input.ValueKind)
        {
            case JsonValueKind.Object:
                output.ValueKind.Should().Be(JsonValueKind.Object);
                var inputMembers = input.EnumerateObject().ToList();
                var outputMembers = output.EnumerateObject().ToList();
                outputMembers.Should().HaveSameCount(inputMembers);
                outputMembers.Select(m => m.Name).Should().OnlyHaveUniqueItems("no member may be shadowed (seed {0})", seed);
                for (var i = 0; i < inputMembers.Count; i++)
                {
                    var name = inputMembers[i].Name;
                    if (redactNames && name.Contains(DocumentGenerator.Marker, StringComparison.Ordinal))
                    {
                        totals[2]++;
                        outputMembers[i].Name.Should().MatchRegex("^<EMAIL_ADDRESS>(_[0-9]+)?$", "seed {0}", seed);
                    }
                    else
                    {
                        outputMembers[i].Name.Should().Be(name, "seed {0}", seed);
                    }

                    Compare(inputMembers[i].Value, outputMembers[i].Value, redactNames, totals, seed);
                }

                break;

            case JsonValueKind.Array:
                output.ValueKind.Should().Be(JsonValueKind.Array);
                output.GetArrayLength().Should().Be(input.GetArrayLength());
                for (var i = 0; i < input.GetArrayLength(); i++)
                {
                    Compare(input[i], output[i], redactNames, totals, seed);
                }

                break;

            case JsonValueKind.String when input.GetString()!.Contains(DocumentGenerator.Marker, StringComparison.Ordinal):
                totals[0]++;
                output.ValueKind.Should().Be(JsonValueKind.String);
                output.GetString().Should().Be(DocumentGenerator.Address.Replace(input.GetString()!, Email), "seed {0}", seed);
                break;

            case JsonValueKind.Number when DocumentGenerator.Cards.Contains(input.GetRawText()):
                totals[1]++;
                output.ValueKind.Should().Be(JsonValueKind.String);
                output.GetString().Should().Be("<CREDIT_CARD>", "seed {0}", seed);
                break;

            default:
                output.GetRawText().Should().Be(input.GetRawText(), "an untouched value must be byte-identical (seed {0})", seed);
                break;
        }
    }

    [Fact]
    public async Task Json_ShouldGiveTheSameResult_FromManyThreadsAtOnce()
    {
        var documents = Enumerable.Range(0, 40).Select(i => new DocumentGenerator(9000 + i).Document()).ToList();
        var expected = documents.Select(d => Engine.AnonymizeJson(d)).ToList();

        var tasks = Enumerable.Range(0, 400).Select(i => Task.Run(async () =>
        {
            var json = documents[i % documents.Count];
            var redacted = i % 2 == 0 ? Engine.AnonymizeJson(json) : await Engine.AnonymizeJsonAsync(json);
            return redacted == expected[i % documents.Count];
        }));

        (await Task.WhenAll(tasks)).Should().OnlyContain(same => same);
    }

    // ---- STRUCT-7 / STRUCT-8: CSV column selection, no sampling ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Csv_IncludeColumns_ShouldBeAnAllowlist_EvenForColumnsFullOfPii(bool useAsync)
    {
        IReadOnlyList<string>[] rows =
        [
            ["a@example.com", "b@example.com", Card],
            ["c@example.com", "d@example.com", Card],
            ["e@example.com", "f@example.com", Card],
        ];

        var result = await Csv(useAsync, ["primary", "secondary", "card"], rows, new StructuredCsvOptions { IncludeColumns = ["primary"] });

        result.Rows.Select(r => string.Join("|", r)).Should().Equal(
            $"{Email}|b@example.com|{Card}",
            $"{Email}|d@example.com|{Card}",
            $"{Email}|f@example.com|{Card}");
        result.ColumnEntities.Should().Equal(new Dictionary<string, string> { ["primary"] = "EMAIL_ADDRESS" });
    }

    [Theory]
    [InlineData("Email", true)]
    [InlineData("EMAIL", true)]
    [InlineData("email ", true)]
    [InlineData("e-mail", true)]
    [InlineData("Email", false)]
    [InlineData("email ", false)]
    public async Task Csv_ShouldRejectAColumnName_ThatIsNotExactlyInTheHeader(string name, bool include)
    {
        IReadOnlyList<string>[] rows = [["a@example.com", "x"]];
        var options = include
            ? new StructuredCsvOptions { IncludeColumns = ["notes", name] }
            : new StructuredCsvOptions { ExcludeColumns = [name] };

        foreach (var useAsync in Modes)
        {
            var act = () => Csv(useAsync, ["email", "notes"], rows, options);

            (await act.Should().ThrowExactlyAsync<ArgumentException>())
                .WithMessage(include ? "IncludeColumns names columns that are not in the header*" : "ExcludeColumns names columns that are not in the header*");
        }
    }

    [Fact]
    public void CsvOptions_ShouldHaveNoSamplingOrThresholdSettings()
    {
        // SampleSize and MinPiiCellRatio could silently switch redaction off; they no longer exist
        typeof(StructuredCsvOptions).GetProperties(BindingFlags.Public | BindingFlags.Instance)
            .Select(p => p.Name)
            .Should().BeEquivalentTo("Operators", "IncludeColumns", "ExcludeColumns");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Csv_ShouldRedactTheOnePiiCell_InALongBenignColumn_WhereverItIs(bool useAsync)
    {
        // one cell in 400, far beyond the 100 rows that used to be sampled
        var rows = Enumerable.Range(0, 400)
            .Select(i => (IReadOnlyList<string>)[i.ToString(CultureInfo.InvariantCulture), i == 377 ? "ask jane@example.com" : "nothing to see"])
            .ToList();

        var result = await Csv(useAsync, ["id", "notes"], rows);

        result.Rows[377][1].Should().Be($"ask {Email}");
        result.Rows.Where((_, i) => i != 377).Should().OnlyContain(r => r[1] == "nothing to see");
        result.Rows.Select(r => r[0]).Should().Equal(rows.Select(r => r[0]));
    }

    // ---- STRUCT-16: one pass over the rows, one analysis per cell ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Csv_ShouldAnalyzeEachCellOnce_AndReadTheRowsOnce_AsItGoes(bool useAsync)
    {
        var recorder = new RecordingRecognizer();
        var engine = new StructuredEngine(new AnalyzerEngine(new RecognizerRegistry([recorder])));
        var rows = new RecordingRows(recorder.Seen, Enumerable.Range(0, 150).Select(i => (IReadOnlyList<string>)[$"a{i}", "", $"skipped{i}", $"extra{i}"]));

        var result = await Csv(useAsync, ["one", "blank", "ignored"], rows, new StructuredCsvOptions { ExcludeColumns = ["ignored"] }, engine);

        rows.Enumerations.Should().Be(1);
        result.Rows.Should().HaveCount(150);

        // each row is pulled only after the cells of the row before it were analyzed, every analyzed
        // cell appears exactly once, and excluded or empty cells never reach a recognizer
        var expected = Enumerable.Range(0, 150).SelectMany(i => new[] { $"row {i}", $"a{i}", $"extra{i}" });
        recorder.Seen.Should().Equal(expected);
    }

    // ---- STRUCT-13 / STRUCT-15: CSV arguments ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Csv_ShouldRejectNullEntries_NamingWhereTheyAre_NotWhatIsAroundThem(bool useAsync)
    {
        IReadOnlyList<string>[] good = [["jane@example.com", "x"]];
        IReadOnlyList<string>[] nullRow = [["jane@example.com", "x"], null!];
        IReadOnlyList<string>[] nullCell = [["jane@example.com", "x"], ["bob@example.com", null!]];

        var header = () => Csv(useAsync, ["a", null!], good);
        var row = () => Csv(useAsync, ["a", "b"], nullRow);
        var cell = () => Csv(useAsync, ["a", "b"], nullCell);
        var column = () => Csv(useAsync, ["a", "b"], good, new StructuredCsvOptions { IncludeColumns = ["a", null!] });
        var noHeader = () => Csv(useAsync, null!, good);
        var noRows = () => Csv(useAsync, ["a"], null!);

        (await header.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("Header entry 1 is null.*").Which.ParamName.Should().Be("header");
        (await row.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("Row 1 is null.*").Which.ParamName.Should().Be("rows");
        (await cell.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("Row 1 has a null cell at index 1.*")
            .Which.Message.Should().NotContainAny("jane", "bob");
        (await column.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("IncludeColumns[1] is null.*");
        await noHeader.Should().ThrowExactlyAsync<ArgumentNullException>();
        await noRows.Should().ThrowExactlyAsync<ArgumentNullException>();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Csv_ColumnsThatShareAName_ShouldBeSelectedAndCountedTogether(bool useAsync)
    {
        IReadOnlyList<string>[] rows = [["a@example.com", "856-45-6789", "c@example.com"], ["b@example.com", "d@example.com", "e@example.com"]];
        string[] header = ["contact", "contact", "other"];

        var all = await Csv(useAsync, header, rows);
        var included = await Csv(useAsync, header, rows, new StructuredCsvOptions { IncludeColumns = ["contact"] });

        all.ColumnEntities.Should().Equal(new Dictionary<string, string> { ["contact"] = "EMAIL_ADDRESS", ["other"] = "EMAIL_ADDRESS" });
        included.Rows.Select(r => string.Join("|", r)).Should().Equal($"{Email}|<US_SSN>|c@example.com", $"{Email}|{Email}|e@example.com");
        included.Header.Should().BeSameAs(header);
    }

    // ---- STRUCT-9 / STRUCT-13: a null in a batch ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BatchAnalyzer_ShouldRejectANullEntryUpFront_NamingItsIndex(bool useAsync)
    {
        var recorder = new RecordingRecognizer();
        var batch = new BatchAnalyzerEngine(new AnalyzerEngine(new RecognizerRegistry([recorder])));

        // a lazy sequence, so "up front" means before the first analysis, not merely before the null
        IEnumerable<string> Texts()
        {
            yield return "mail jane@example.com";
            yield return "second";
            yield return null!;
            yield return "fourth";
        }

        var act = async () => useAsync ? await batch.AnalyzeAsync(Texts()) : batch.Analyze(Texts());

        (await act.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("texts[2] is null.*")
            .Which.ParamName.Should().Be("texts");
        recorder.Seen.Should().BeEmpty();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BatchAnalyzer_ShouldRejectANullRecordValue_WithoutNamingAnyKey(bool useAsync)
    {
        var recorder = new RecordingRecognizer();
        var batch = new BatchAnalyzerEngine(new AnalyzerEngine(new RecognizerRegistry([recorder])));
        var records = new Dictionary<string, string> { ["jane@example.com"] = "first", ["bob@example.com"] = null!, ["third"] = "x" };

        var act = async () => useAsync ? await batch.AnalyzeAsync(records) : batch.Analyze(records);

        (await act.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("Entry 1 of records*null value*")
            .Which.Message.Should().NotContainAny("jane", "bob", "third");
        recorder.Seen.Should().BeEmpty();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BatchAnalyzer_ShouldStillAcceptEmptyAndWhitespaceEntries(bool useAsync)
    {
        var batch = new BatchAnalyzerEngine(new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry("en")));
        string[] texts = ["", "   ", "mail jane@example.com", "nothing here"];
        var records = new Dictionary<string, string> { ["empty"] = "", ["email"] = "jane@example.com" };

        var list = useAsync ? await batch.AnalyzeAsync(texts) : batch.Analyze(texts);
        var keyed = useAsync ? await batch.AnalyzeAsync(records) : batch.Analyze(records);

        list.Select(r => r.Count).Should().Equal(0, 0, 1, 0);
        keyed["empty"].Should().BeEmpty();
        keyed["email"].Should().ContainSingle().Which.EntityType.Should().Be("EMAIL_ADDRESS");
    }

    [Fact]
    public void BatchAnonymizer_ShouldRejectNullEntriesUpFront_NamingTheirIndex()
    {
        var calls = 0;
        var operators = new Dictionary<string, OperatorConfig>
        {
            ["DEFAULT"] = new("custom", new Dictionary<string, object> { [CustomOperator.Lambda] = (Func<string, string>)(_ => { calls++; return "X"; }) }),
        };
        var batch = new BatchAnonymizerEngine();
        IReadOnlyList<RecognizerResult> hit = [new RecognizerResult("EMAIL_ADDRESS", 0, 16, 1.0)];

        var nullText = () => batch.Anonymize(["jane@example.com", null!], [hit, []], operators);
        var nullList = () => batch.Anonymize(["jane@example.com", "x", "y"], [hit, [], null!], operators);
        var nullResult = () => batch.Anonymize(["jane@example.com", "bob@example.com"], [hit, [hit[0], null!]], operators);

        nullText.Should().ThrowExactly<ArgumentException>().WithMessage("texts[1] is null.*").Which.ParamName.Should().Be("texts");
        nullList.Should().ThrowExactly<ArgumentException>().WithMessage("analyzerResults[2] is null.*").Which.ParamName.Should().Be("analyzerResults");
        nullResult.Should().ThrowExactly<ArgumentException>().WithMessage("analyzerResults[1] contains a null at index 1.*")
            .Which.Message.Should().NotContainAny("jane", "bob");

        // nothing was anonymized before the batch was found to be bad
        calls.Should().Be(0);
    }

    [Fact]
    public void BatchAnonymizer_Keyed_ShouldRejectNullAndMissingEntriesUpFront_WithoutNamingAnyKey()
    {
        var batch = new BatchAnonymizerEngine();
        IReadOnlyList<RecognizerResult> none = [];
        var texts = new Dictionary<string, string> { ["jane@example.com"] = "a", ["bob@example.com"] = "b" };

        var nullValue = () => batch.Anonymize(
            new Dictionary<string, string> { ["jane@example.com"] = "a", ["bob@example.com"] = null! },
            new Dictionary<string, IReadOnlyList<RecognizerResult>> { ["jane@example.com"] = none, ["bob@example.com"] = none });
        var missing = () => batch.Anonymize(texts, new Dictionary<string, IReadOnlyList<RecognizerResult>> { ["jane@example.com"] = none });
        var nullList = () => batch.Anonymize(
            texts, new Dictionary<string, IReadOnlyList<RecognizerResult>> { ["jane@example.com"] = none, ["bob@example.com"] = null! });
        var nullResult = () => batch.Anonymize(
            texts, new Dictionary<string, IReadOnlyList<RecognizerResult>> { ["jane@example.com"] = [null!], ["bob@example.com"] = none });

        nullValue.Should().ThrowExactly<ArgumentException>().WithMessage("Entry 1 of texts*null value*").Which.ParamName.Should().Be("texts");
        // STRUCT-14: a missing detection list is an error, as documented - never "no detections"
        missing.Should().ThrowExactly<ArgumentException>().WithMessage("Entry 1 of texts*no detection list*").Which.ParamName.Should().Be("analyzerResults");
        nullList.Should().ThrowExactly<ArgumentException>().WithMessage("*entry 1 of texts*is null.*");
        nullResult.Should().ThrowExactly<ArgumentException>().WithMessage("*entry 0 of texts*contains a null at index 0.*");

        foreach (var act in new[] { nullValue, missing, nullList, nullResult })
        {
            act.Should().Throw<ArgumentException>().Which.Message.Should().NotContainAny("jane", "bob", "example");
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Facade_AnonymizeBatch_ShouldRejectANullRecord_InsteadOfLosingTheBatch(bool useAsync)
    {
        using var engine = new PiiEngine();
        string[] texts = ["mail jane@example.com", null!, "third"];
        var records = new Dictionary<string, string> { ["email"] = "jane@example.com", ["note"] = null! };

        var list = async () => useAsync ? await engine.AnonymizeBatchAsync(texts) : engine.AnonymizeBatch(texts);
        var keyed = async () => useAsync ? await engine.AnonymizeBatchAsync(records) : engine.AnonymizeBatch(records);

        (await list.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("texts[1] is null.*");
        (await keyed.Should().ThrowExactlyAsync<ArgumentException>()).WithMessage("Entry 1 of records*null value*");
    }

    // ---- STRUCT-15: results are keyed the way the input was ----

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Batch_ShouldKeepTheCallersKeyComparer(bool useAsync)
    {
        using var facade = new PiiEngine();
        var analyzer = new BatchAnalyzerEngine(new AnalyzerEngine(PiiRecognizers.CreateDefaultRegistry("en")));
        var anonymizer = new BatchAnonymizerEngine();
        var source = new Dictionary<string, string> { ["Email"] = "jane@example.com", ["Note"] = "nothing" };

        IReadOnlyDictionary<string, string>[] caseInsensitive =
        [
            new Dictionary<string, string>(source, StringComparer.OrdinalIgnoreCase),
            new System.Collections.Concurrent.ConcurrentDictionary<string, string>(source, StringComparer.OrdinalIgnoreCase),
            source.ToImmutableDictionary(StringComparer.OrdinalIgnoreCase),
            source.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
        ];

        foreach (var records in caseInsensitive)
        {
            var detections = useAsync ? await analyzer.AnalyzeAsync(records) : analyzer.Analyze(records);
            var anonymized = anonymizer.Anonymize(records, detections);
            var viaFacade = useAsync ? await facade.AnonymizeBatchAsync(records) : facade.AnonymizeBatch(records);

            detections["EMAIL"].Should().ContainSingle();
            anonymized["email"].Text.Should().Be(Email);
            viaFacade["eMail"].Text.Should().Be(Email);
            viaFacade.Keys.Should().BeEquivalentTo("Email", "Note");
        }

        // an ordinal source stays ordinal, and a source of an unknown type falls back to ordinal,
        // which can never merge two of its keys
        var ordinal = useAsync ? await facade.AnonymizeBatchAsync(source) : facade.AnonymizeBatch(source);
        var wrapped = new System.Collections.ObjectModel.ReadOnlyDictionary<string, string>(caseInsensitive[0].ToDictionary(StringComparer.OrdinalIgnoreCase));
        var fallback = useAsync ? await facade.AnonymizeBatchAsync(wrapped) : facade.AnonymizeBatch(wrapped);

        ordinal.ContainsKey("email").Should().BeFalse();
        ordinal["Email"].Text.Should().Be(Email);
        fallback.ContainsKey("email").Should().BeFalse();
        fallback["Email"].Text.Should().Be(Email);
    }

    // ---- helpers ----

    /// <summary>Records every text it is asked to analyze and detects nothing.</summary>
    private sealed class RecordingRecognizer() : EntityRecognizer(["RECORDED"])
    {
        public List<string> Seen { get; } = [];

        public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities)
        {
            Seen.Add(text);
            return [];
        }
    }

    /// <summary>Detects one fixed string (or the whole text containing it), optionally only on the async path.</summary>
    private sealed class NeedleRecognizer(string needle, bool wholeText = false, bool asyncOnly = false) : EntityRecognizer(["NEEDLE"])
    {
        public override bool RequiresAsync => asyncOnly;

        public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities)
        {
            var index = text.IndexOf(needle, StringComparison.Ordinal);
            if (index < 0)
            {
                return [];
            }

            return wholeText
                ? [new RecognizerResult("NEEDLE", 0, text.Length, MaxScore)]
                : [new RecognizerResult("NEEDLE", index, index + needle.Length, MaxScore)];
        }

        public override async ValueTask<IReadOnlyList<RecognizerResult>> AnalyzeAsync(
            string text, IReadOnlyList<string> entities, CancellationToken ct = default)
        {
            await Task.Yield();
            return Analyze(text, entities);
        }
    }

    /// <summary>Rows that log, into the same list as the recognizer, when each one is pulled.</summary>
    private sealed class RecordingRows(List<string> log, IEnumerable<IReadOnlyList<string>> rows) : IEnumerable<IReadOnlyList<string>>
    {
        public int Enumerations { get; private set; }

        public IEnumerator<IReadOnlyList<string>> GetEnumerator()
        {
            Enumerations++;
            var index = 0;
            foreach (var row in rows)
            {
                log.Add($"row {index++}");
                yield return row;
            }
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    /// <summary>
    /// Builds a random nested JSON document as text, so that the escaping of every string is under
    /// the test's control. Addresses are planted in string values and property names, card numbers
    /// as JSON numbers; everything else is text and numbers no recognizer reacts to.
    /// </summary>
    private sealed class DocumentGenerator(int seed)
    {
        /// <summary>Part of every planted address, and of nothing else.</summary>
        public const string Marker = "@plant";

        public static readonly Regex Address = new(@"p[0-9]+\.user@plant[0-9]\.example\.org", RegexOptions.CultureInvariant);

        public static readonly string[] Cards = ["4012888888881881", "4111111111111111", "5555555555554444", "378282246310005", "6011111111111117"];

        private static readonly string[] Words =
        [
            "alpha", "bravo charlie", "delta-echo", "foxtrot_golf", "hotel 12", "Juliet said: \"hi\"", "kilo <b>bold</b> & more",
            "caf\u00e9 lima", "mike\nnovember", "oscar \uD83D\uDE00 papa", "x", "quebec/romeo", "it's sierra", "back\\slash", "tab\there", "",
            " ", "\u00fcber \u4e2d\u6587",
        ];

        private static readonly string[] Numbers = ["0", "7", "42", "-3", "19.99", "0.50", "1e3", "-0", "48213", "1.5E-7", "12345678901234567890123"];

        private readonly Random _random = new(seed);
        private int _next;

        /// <summary>The raw tokens (quotes included) of strings and names nothing was planted in.</summary>
        public List<string> UntouchedTokens { get; } = [];

        public string Document()
        {
            var json = new StringBuilder();
            Value(json, depth: 0);
            return json.ToString();
        }

        private void Value(StringBuilder json, int depth)
        {
            var roll = _random.Next(10);
            var container = depth == 0 || (depth < 5 && roll < 3);
            if (container && roll % 2 == 0)
            {
                json.Append('{');
                var members = _random.Next(7);
                for (var i = 0; i < members; i++)
                {
                    json.Append(i == 0 ? "" : ",").Append(Space());
                    if (_random.Next(5) == 0)
                    {
                        json.Append(Encode(Plant()));
                    }
                    else
                    {
                        // unique within the document, so within the object
                        json.Append(Untouched(Words[_random.Next(Words.Length)] + " k" + _next++.ToString(CultureInfo.InvariantCulture)));
                    }

                    json.Append(Space()).Append(':').Append(Space());
                    Value(json, depth + 1);
                }

                json.Append(Space()).Append('}');
            }
            else if (container)
            {
                json.Append('[');
                var items = _random.Next(7);
                for (var i = 0; i < items; i++)
                {
                    json.Append(i == 0 ? "" : ",").Append(Space());
                    Value(json, depth + 1);
                }

                json.Append(Space()).Append(']');
            }
            else
            {
                switch (_random.Next(10))
                {
                    case 0:
                        json.Append(Encode(Plant()));
                        break;
                    case 1:
                        // surrounded by text that must survive, including text that needs escaping
                        json.Append(Encode(Words[_random.Next(Words.Length)] + " <" + Plant() + "> " + Words[_random.Next(Words.Length)]));
                        break;
                    case 2:
                        json.Append(Cards[_random.Next(Cards.Length)]);
                        break;
                    case 3:
                        json.Append(Numbers[_random.Next(Numbers.Length)]);
                        break;
                    case 4:
                        json.Append(_random.Next(3) switch { 0 => "true", 1 => "false", _ => "null" });
                        break;
                    default:
                        json.Append(Untouched(Words[_random.Next(Words.Length)]));
                        break;
                }
            }
        }

        private string Plant() =>
            "p" + _next++.ToString(CultureInfo.InvariantCulture) + ".user" + Marker + _random.Next(10).ToString(CultureInfo.InvariantCulture) + ".example.org";

        private string Space() => _random.Next(4) == 0 ? " " : "";

        private string Untouched(string text)
        {
            var token = Encode(text);
            UntouchedTokens.Add(token);
            return token;
        }

        // a JSON string token for text, escaping what must be escaped and, at random, what need not be
        private string Encode(string text)
        {
            var heavy = _random.Next(3) == 0;
            var token = new StringBuilder("\"");
            for (var i = 0; i < text.Length; i++)
            {
                var c = text[i];
                if (char.IsHighSurrogate(c))
                {
                    // a pair is escaped or left alone as a whole
                    token.Append(heavy && _random.Next(2) == 0 ? Hex(c) + Hex(text[i + 1]) : text.Substring(i, 2));
                    i++;
                }
                else if (c is '"' or '\\')
                {
                    token.Append(_random.Next(4) == 0 ? Hex(c) : "\\" + c);
                }
                else if (c < ' ')
                {
                    token.Append(_random.Next(2) == 0 ? Hex(c) : c switch { '\n' => "\\n", '\t' => "\\t", _ => Hex(c) });
                }
                else if (c == '/' && heavy && _random.Next(2) == 0)
                {
                    token.Append("\\/");
                }
                else if (heavy && _random.Next(3) == 0)
                {
                    token.Append(Hex(c));
                }
                else
                {
                    token.Append(c);
                }
            }

            return token.Append('"').ToString();
        }

        private string Hex(char c) =>
            "\\u" + ((int)c).ToString(_random.Next(2) == 0 ? "x4" : "X4", CultureInfo.InvariantCulture);
    }
}
