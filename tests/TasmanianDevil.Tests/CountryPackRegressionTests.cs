using System.Diagnostics;
using FluentAssertions;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Recognizers.Germany;
using TasmanianDevil.Recognizers.India;
using TasmanianDevil.Recognizers.Uk;
using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Regression tests for defects found in the opt-in country packs: each case runs the sentence that
/// reproduced the defect through the public <see cref="PiiEngine"/> with the pack enabled.
/// </summary>
public class CountryPackRegressionTests
{
    private static readonly IReadOnlyList<string> All = [];

    // --- Germany: identity document serials ---

    [Theory]
    [InlineData("Personalausweisnummer: L01X00T47", "L01X00T47")]
    [InlineData("Personalausweisnummer: L01X00T471", "L01X00T471")]
    [InlineData("Reisepassnummer C01X00T47", "C01X00T47")]
    [InlineData("Reisepassnummer C01X00T478", "C01X00T478")]
    [InlineData("Ausweisnummer T22000129", "T22000129")]
    [InlineData("Ausweisnummer T220001293", "T220001293")]
    public void DeIdDocument_ShouldDetectTheOfficialSpecimens_WithContext(string text, string serial)
    {
        using var engine = PiiEngine.Create("en", "de");

        Detected(engine, text, PiiEntities.DeIdDocument).Should().Contain(serial);
    }

    [Theory]
    [InlineData("ticket T12345678 closed")]
    [InlineData("Vorgang L01X00T47 abgelegt")]
    public void DeIdDocument_ShouldNotRedactABareNineCharacterToken_WithoutContext(string text)
    {
        // nine characters carry no check digit, and the shape is that of any ticket or part number
        using var engine = PiiEngine.Create("en", "de");

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.DeIdDocument);
        engine.Anonymize(text).Text.Should().Be(text);
    }

    [Fact]
    public void DeIdDocument_ShouldDetectASerialWithAValidCheckDigit_WithoutContext()
    {
        using var engine = PiiEngine.Create("en", "de");

        Detected(engine, "Vorgang L01X00T471 abgelegt", PiiEntities.DeIdDocument).Should().Contain("L01X00T471");
    }

    [Theory]
    [InlineData("Personalausweisnummer: L01X00T472")]
    [InlineData("Reisepassnummer C01X00T470")]
    public void DeIdDocument_ShouldDropASerialWithAWrongCheckDigit_EvenWithContext(string text)
    {
        using var engine = PiiEngine.Create("en", "de");

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.DeIdDocument);
    }

    [Theory]
    [InlineData("")]
    [InlineData("L01X00T4")]
    [InlineData("L01X00T4711")]
    [InlineData("A01X00T47")] // A is not in the serial alphabet
    [InlineData("101X00T47")] // the first character must be a letter
    [InlineData("L01X00T47X")] // the tenth character must be a digit
    [InlineData("L٠١X٠٠T٤٧١")] // Arabic-Indic digits
    public void DeIdDocument_ValidateResult_ShouldRejectAnythingThatIsNotASerial(string value)
    {
        new DeIdDocumentRecognizer().ValidateResult(value).Should().Be(false);
    }

    // --- Germany: driving licence ---

    [Theory]
    [InlineData("Führerscheinnummer B072RRE2I55", "B072RRE2I55")]
    [InlineData("Fuehrerschein J010ABCD123", "J010ABCD123")]
    [InlineData("Fahrerlaubnis Nr. B072RRE2CX1", "B072RRE2CX1")]
    public void DeFuehrerschein_ShouldDetectTheElevenCharacterNumber_WithContext(string text, string number)
    {
        using var engine = PiiEngine.Create("en", "de");

        Detected(engine, text, PiiEntities.DeFuehrerschein).Should().Contain(number);
    }

    [Theory]
    [InlineData("Bestellung B072RRE2I55 versandt")]
    [InlineData("Bestellung 01701234567 versandt")]
    public void DeFuehrerschein_ShouldNeedContext(string text)
    {
        using var engine = PiiEngine.Create("en", "de");

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.DeFuehrerschein);
    }

    [Fact]
    public void DeFuehrerschein_ShouldNotMatchTheOldTwoLettersEightDigitsShape()
    {
        // "[A-Z]{2}\d{8}[A-Z0-9]" was never the licence number format
        new DeFuehrerscheinRecognizer().Analyze("AB12345678C", All).Should().BeEmpty();
    }

    [Theory]
    [InlineData("B072RRE2I55", true)] // the documented example: weighted sum 467, 467 mod 11 = 5
    [InlineData("b072rre2i55", true)]
    [InlineData("B072RRE2CX1", true)] // remainder 10 is written X
    [InlineData("J010ABCD153", true)]
    [InlineData("B072RRE2I45", false)]
    [InlineData("B072RRE2C01", false)]
    [InlineData("J010ABCD123", false)] // a placeholder number, its check character would be 5
    [InlineData("B072RRE2I5", false)]
    [InlineData("B072RRE2I555", false)]
    [InlineData("B٠٧٢RRE2I55", false)]
    [InlineData("", false)]
    public void DeFuehrerschein_ShouldComputeTheMod11CheckCharacter(string number, bool expected)
    {
        DeFuehrerscheinRecognizer.HasValidCheckCharacter(number).Should().Be(expected);
    }

    [Fact]
    public void DeFuehrerschein_ShouldNeverPromote_AndOnlyDropOnAWrongCheckCharacterInStrictMode()
    {
        var lenient = new DeFuehrerscheinRecognizer();
        var strict = new DeFuehrerscheinRecognizer(strictChecksum: true);

        // a passing mod-11 character keeps the below-threshold pattern score in both modes
        lenient.Analyze("B072RRE2I55", All).Should().ContainSingle().Which.Score.Should().BeLessThan(0.4);
        strict.Analyze("B072RRE2I55", All).Should().ContainSingle().Which.Score.Should().BeLessThan(0.4);

        // a failing one is kept by default (recall) and dropped in strict mode
        lenient.Analyze("J010ABCD123", All).Should().ContainSingle().Which.Score.Should().BeLessThan(0.4);
        strict.Analyze("J010ABCD123", All).Should().BeEmpty();
    }

    // --- Germany: tax number ---

    [Theory]
    [InlineData("Steuernummer 9181081508155", "9181081508155")] // Bayern
    [InlineData("Steuernummer 5133081508159", "5133081508159")] // Nordrhein-Westfalen
    [InlineData("Steuernummer 2893081508152", "2893081508152")] // Baden-Württemberg
    [InlineData("Steuernummer 1121081508150", "1121081508150")] // Berlin
    [InlineData("Steuernummer 133/8150/8159", "133/8150/8159")] // 3/4/4
    [InlineData("Steuernummer 181/815/08155", "181/815/08155")] // 3/3/5
    [InlineData("Steuernummer 21/815/08150", "21/815/08150")] // 2/3/5
    [InlineData("Steuernummer 75/123/4567", "75/123/4567")]
    [InlineData("Steuernummer 93815/08152", "93815/08152")] // 5/5
    [InlineData("Steuernummer 75 815 08152", "75 815 08152")] // spaced
    [InlineData("Steuernummer 013 815 08153", "013 815 08153")]
    public void DeTaxNumber_ShouldDetectFederalAndRegionalForms_WithContext(string text, string number)
    {
        using var engine = PiiEngine.Create("en", "de");

        Detected(engine, text, PiiEntities.DeTaxNumber).Should().Contain(number);
    }

    [Theory]
    [InlineData("Steuer-Nr. 75/123/4567", "75/123/4567")]
    [InlineData("Steuer-Nr.: 133/8150/8159", "133/8150/8159")]
    [InlineData("St.-Nr. 133/8150/8159", "133/8150/8159")]
    [InlineData("St.-Nr.: 133/8150/8159", "133/8150/8159")]
    [InlineData("StNr 93815/08152", "93815/08152")]
    [InlineData("Finanzamt Bremen 75 815 08152", "75 815 08152")]
    [InlineData("Die Umsatzsteuer wird unter 2893081508152 geführt", "2893081508152")]
    public void DeTaxNumber_ShouldBeTriggeredByTheUsualLabels(string text, string number)
    {
        // the hyphenated and dotted labels used to be listed verbatim, which can never match because
        // the context tokenizer splits on punctuation
        using var engine = PiiEngine.Create("en", "de");

        Detected(engine, text, PiiEntities.DeTaxNumber).Should().Contain(number);
    }

    [Fact]
    public void DeTaxNumber_ShouldNotRedactAMillisecondTimestamp()
    {
        // every Unix-millisecond timestamp from 2001 to 2023 used to match the "state prefix 01-16"
        // pattern at 0.5 with no context
        using var engine = PiiEngine.Create("en", "de");
        const string Text = "event ts=1650000000000 processed";

        engine.Analyze(Text).Should().NotContain(r => r.EntityType == PiiEntities.DeTaxNumber);
        engine.Anonymize(Text).Text.Should().Be(Text);
    }

    [Theory]
    [InlineData("Artikel 9181081508155 geliefert")]
    [InlineData("Messwert 133/8150/8159 notiert")]
    [InlineData("Charge 93815/08152 freigegeben")]
    [InlineData("Werte 75 815 08152 gemessen")]
    public void DeTaxNumber_ShouldNeedContext(string text)
    {
        using var engine = PiiEngine.Create("en", "de");

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.DeTaxNumber);
    }

    [Theory]
    [InlineData("1081081508155")] // Saarland
    [InlineData("1181081508155")] // Berlin
    [InlineData("2181081508155")] // Schleswig-Holstein
    [InlineData("2281081508155")] // Hamburg
    [InlineData("2381081508155")] // Niedersachsen
    [InlineData("2481081508155")] // Bremen
    [InlineData("2681081508155")] // Hessen
    [InlineData("2781081508155")] // Rheinland-Pfalz
    [InlineData("2881081508155")] // Baden-Württemberg
    [InlineData("3081081508155")] // Brandenburg
    [InlineData("3181081508155")] // Sachsen-Anhalt
    [InlineData("3281081508155")] // Sachsen
    [InlineData("4081081508155")] // Mecklenburg-Vorpommern
    [InlineData("4181081508155")] // Thüringen
    [InlineData("5081081508155")] // Nordrhein-Westfalen
    [InlineData("5981081508155")]
    [InlineData("9081081508155")] // Bayern
    [InlineData("9981081508155")]
    public void DeTaxNumber_ShouldAcceptEveryFederalStatePrefix_BelowTheThreshold(string number)
    {
        new DeTaxNumberRecognizer().Analyze(number, All)
            .Should().ContainSingle().Which.Score.Should().BeLessThan(0.4);
    }

    [Theory]
    [InlineData("0181081508155")] // 01-09 and 12-16 are not state prefixes
    [InlineData("1281081508155")]
    [InlineData("1650000000000")]
    [InlineData("2081081508155")]
    [InlineData("2581081508155")]
    [InlineData("2981081508155")]
    [InlineData("3381081508155")]
    [InlineData("4281081508155")]
    [InlineData("6081081508155")]
    [InlineData("8981081508155")]
    [InlineData("9181181508155")] // the fifth digit of the federal format is always 0
    [InlineData("918108150815")] // 12 digits
    [InlineData("91810815081555")] // 14 digits
    public void DeTaxNumber_ShouldRejectThirteenDigitRunsThatAreNotTheFederalFormat(string number)
    {
        new DeTaxNumberRecognizer().Analyze(number, All).Should().BeEmpty();
    }

    // --- India: PAN ---

    [Theory]
    [InlineData("Our company management team met in 2024.")]
    [InlineData("The expansion of the university campus cost 5000 dollars")]
    public void InPan_ShouldNotRedactATenLetterWord_WhenFourDigitsAppearLaterInTheText(string text)
    {
        // the removed "PAN (Low)" pattern's lookaheads ran to the end of the document, and "pan" is a
        // substring of "company" / "expansion" / "campus", which supplied the context boost
        using var engine = PiiEngine.Create("en", "in");

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.InPan);
        engine.Anonymize(text).Text.Should().Be(text);
    }

    [Theory]
    [InlineData("PAN ABCPD1234E")]
    [InlineData("Permanent account number: ABCPD1234E")]
    [InlineData("My PAN is abcpd1234e.")]
    public void InPan_ShouldStillDetectARealPan(string text)
    {
        using var engine = PiiEngine.Create("en", "in");

        Detected(engine, text, PiiEntities.InPan).Should().ContainSingle()
            .Which.Should().BeEquivalentTo("ABCPD1234E");
    }

    [Fact]
    public void InPan_ShouldScanALargeSeparatorHeavyTextInLinearTime()
    {
        // 200 KB of "A-B-" took well over ten seconds with the unbounded lookaheads; it now takes
        // milliseconds, so the bound here is deliberately loose to stay robust on a busy machine
        var text = string.Concat(Enumerable.Repeat("A-B-", 50_000));
        var recognizer = new InPanRecognizer();
        recognizer.Analyze("warm-up ABCPD1234E", All).Should().NotBeEmpty();

        var stopwatch = Stopwatch.StartNew();
        var results = recognizer.Analyze(text, All);
        stopwatch.Stop();

        results.Should().BeEmpty();
        stopwatch.Elapsed.Should().BeLessThan(TimeSpan.FromSeconds(5));
    }

    // --- UK: vehicle registration ---

    [Theory]
    [InlineData("Revenue in FY24 was up 10%")]
    [InlineData("He moved to SW19 the following year")]
    public void UkVehicleRegistration_ShouldNotRedactOrdinaryText_ThatHasThePlateShape(string text)
    {
        // "FY24 was" / "SW19 the" fit the current-format pattern; an in-range age identifier used to
        // promote them to full confidence
        using var engine = PiiEngine.Create("en", "uk");

        engine.Analyze(text).Should().NotContain(r => r.EntityType == PiiEntities.UkVehicleRegistration);
        engine.Anonymize(text).Text.Should().Be(text);
    }

    [Theory]
    [InlineData("My car registration is AB51 ABC", "AB51 ABC")]
    [InlineData("Vehicle reg AB51ABC was seen", "AB51ABC")]
    public void UkVehicleRegistration_ShouldStillDetectAPlate_WithContext(string text, string plate)
    {
        using var engine = PiiEngine.Create("en", "uk");

        Detected(engine, text, PiiEntities.UkVehicleRegistration).Should().Contain(plate);
    }

    [Theory]
    [InlineData("AB01CDE", null)]
    [InlineData("AB49CDE", null)]
    [InlineData("AB51 CDE", null)]
    [InlineData("AB99-CDE", null)]
    [InlineData("AB00CDE", false)]
    [InlineData("AB50CDE", false)]
    [InlineData("A123BCD", null)] // prefix format: no age identifier to check
    [InlineData("AB٥١CDE", null)] // Arabic-Indic digits are not an age identifier, and must not throw
    [InlineData("", null)]
    public void UkVehicleRegistration_ValidateResult_ShouldNeverPromote(string plate, bool? expected)
    {
        new UkVehicleRegistrationRecognizer().ValidateResult(plate).Should().Be(expected);
    }

    // --- validators must be total: digits from other scripts used to reach int.Parse ---

    [Theory]
    [InlineData("١٥٠٧٠٦٤٩C١٠٣")] // Arabic-Indic
    [InlineData("१५०७०६४९C१०३")] // Devanagari
    [InlineData("１５０７０６４９Ｃ１０３")] // fullwidth
    [InlineData("15070649C10३")] // mixed
    [InlineData("15٠٧0649C103")]
    [InlineData("15070649c10")]
    [InlineData("")]
    public void DeSocialSecurity_ValidateResult_ShouldReturnFalse_RatherThanThrow_OnNonAsciiDigits(string value)
    {
        new DeSocialSecurityRecognizer().ValidateResult(value).Should().Be(false);
    }

    [Fact]
    public void DeSocialSecurity_ValidateResult_ShouldStillAcceptAValidNumber()
    {
        var r = new DeSocialSecurityRecognizer();

        r.ValidateResult("15070649C103").Should().Be(true);
        r.ValidateResult("15070649c103").Should().Be(true);
        r.ValidateResult("15070649C104").Should().Be(false);
        r.ValidateResult("15320649C103").Should().Be(false); // day 32
        r.ValidateResult("15071349C103").Should().Be(false); // month 13
    }

    [Theory]
    [InlineData("MH12AB१२३४")] // Devanagari registration digits
    [InlineData("MH१२AB1234")]
    [InlineData("MH12AB١٢٣٤")]
    [InlineData("DL१CD1234")]
    [InlineData("UP१२CD٣٤٥")]
    [InlineData("MH12AB१२३४५६७८९०१२३४५६७८९०")]
    [InlineData("")]
    public void InVehicleRegistration_ValidateResult_ShouldAbstain_RatherThanThrow_OnNonAsciiDigits(string value)
    {
        new InVehicleRegistrationRecognizer().ValidateResult(value).Should().BeNull();
    }

    [Fact]
    public void InVehicleRegistration_ValidateResult_ShouldStillPromoteAValidPlate()
    {
        var r = new InVehicleRegistrationRecognizer();

        r.ValidateResult("MH12AB1234").Should().Be(true);
        r.ValidateResult("MH-12-AB-1234").Should().Be(true);
        r.ValidateResult("MH99AB1234").Should().BeNull();
    }

    [Theory]
    [InlineData("de", "SV-Nummer ١٥٠٧٠٦٤٩C١٠٣")]
    [InlineData("de", "Rentenversicherungsnummer १५०७०६४९C१०३")]
    [InlineData("in", "Vehicle MH12AB१२३४")]
    [InlineData("in", "Vehicle registration MH१२AB١٢٣٤")]
    [InlineData("uk", "Vehicle registration AB٥١ CDE")]
    public void Analyze_ShouldNotThrow_WhenAnIdentifierIsWrittenWithNonAsciiDigits(string country, string text)
    {
        // whether such a number is detected depends on digit folding in the engine; what the country
        // validators owe the caller is that the whole analysis does not blow up
        using var engine = PiiEngine.Create("en", country);

        var analyze = () => engine.Analyze(text);
        var anonymize = () => engine.Anonymize(text);

        analyze.Should().NotThrow();
        anonymize.Should().NotThrow();
    }

    // the text of every detection of the given entity type
    private static List<string> Detected(PiiEngine engine, string text, string entityType) =>
        engine.Analyze(text)
            .Where(r => r.EntityType == entityType)
            .Select(r => text[r.Start..r.End])
            .ToList();
}
