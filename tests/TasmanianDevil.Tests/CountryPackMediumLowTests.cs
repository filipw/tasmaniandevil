using System.Diagnostics;
using FluentAssertions;
using TasmanianDevil.Analyzer;
using TasmanianDevil.Recognizers.Germany;
using TasmanianDevil.Recognizers.India;
using TasmanianDevil.Recognizers.Italy;
using TasmanianDevil.Recognizers.Spain;
using TasmanianDevil.Recognizers.TheNetherlands;
using TasmanianDevil.Recognizers.Uk;
using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Tests for the medium- and low-severity country-pack findings of the 2026-12-11 code review (IDs in
/// the comments refer to CODE_REVIEW_2026-12-11.md). Every case runs a sentence through the public
/// <see cref="PiiEngine"/> with the pack enabled, at the default threshold, unless it tests a
/// validator directly.
/// </summary>
/// <remarks>
/// Test numbers: none is a real person's. Identifiers with a check digit are either the example the
/// issuing body or its documentation uses (NHS <c>943 476 5919</c>, GSTIN <c>27AAPFU0939F1ZV</c>, the
/// German Mustermann serials) or were constructed with the published algorithm; identifiers without
/// one are arbitrary strings of the right shape.
/// </remarks>
[Collection(TimingSensitive.Name)]
public class CountryPackMediumLowTests
{
    private const string Uk = "uk";
    private const string De = "de";
    private const string In = "in";
    private const string It = "it";
    private const string Es = "es";
    private const string Nl = "nl";

    private static readonly IReadOnlyList<string> All = [];

    // ---- CTRY-6: Dutch BSN with a leading zero, as eight digits, dotted and spaced ----

    [Theory]
    [InlineData("Mijn BSN is 111222333.", "111222333")]
    [InlineData("BSN: 012345672", "012345672")] // leading zero
    [InlineData("BSN 010464554", "010464554")]
    [InlineData("BSN-nummer 12345672 (oud)", "12345672")] // the same number with the zero left off
    [InlineData("Burgerservicenummer 1234.56.782", "1234.56.782")]
    [InlineData("burgerservicenummer (BSN): 123 456 782", "123 456 782")]
    [InlineData("Sofinummer 123-456-782", "123-456-782")]
    [InlineData("Sofi-nummer: 123456782", "123456782")]
    [InlineData("bsnnummer 123456782", "123456782")]
    [InlineData("Citizen service number 123456782", "123456782")]
    [InlineData("BSN \uFF11\uFF12\uFF13\uFF14\uFF15\uFF16\uFF17\uFF18\uFF12", "\uFF11\uFF12\uFF13\uFF14\uFF15\uFF16\uFF17\uFF18\uFF12")] // fullwidth digits
    public void NlBsn_ShouldBeDetected_InTheFormsItIsWritten(string text, string value) =>
        AssertDetected(Nl, PiiEntities.NlBsn, text, value);

    [Theory]
    [InlineData("Order reference 111222333 shipped.")] // valid 11-proef, no context
    [InlineData("Factuur 123456782 is betaald.")]
    [InlineData("Invoice 012345672 was paid.")]
    [InlineData("De Belastingdienst betaalde 123456782 euro terug.")] // an agency is not a label
    [InlineData("BSN 123456789")] // 11-proef fails
    [InlineData("BSN 000000000")]
    [InlineData("BSN 1234567")] // seven digits
    [InlineData("BSN 1234567890")] // ten digits
    [InlineData("bsn 1.123.456.782,00")] // an amount
    public void NlBsn_ShouldNotBeDetected_WithoutContextOrWithAWrongChecksum(string text) =>
        AssertNotDetected(Nl, PiiEntities.NlBsn, text);

    [Theory]
    [InlineData("111222333", null)]
    [InlineData("012345672", null)]
    [InlineData("12345672", null)]
    [InlineData("1234.56.782", null)]
    [InlineData("123 456 782", null)]
    [InlineData("123456789", false)]
    [InlineData("000000000", false)]
    [InlineData("00000000", false)]
    [InlineData("1234567", false)]
    [InlineData("1234567890", false)]
    [InlineData("\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0662", false)] // Arabic-Indic digits
    [InlineData("", false)]
    public void NlBsn_ValidateResult_ShouldRejectOrAbstain_ButNeverPromote(string value, bool? expected) =>
        new NlBsnRecognizer().ValidateResult(value).Should().Be(expected);

    // ---- CTRY-7: a UK passport number is nine digits ----

    [Theory]
    [InlineData("Passport number 123456789", "123456789")]
    [InlineData("Passport No. 533401372", "533401372")]
    [InlineData("British passport: 123456789", "123456789")]
    [InlineData("Her passport (no. 925076473) expires in 2030", "925076473")]
    [InlineData("UK passport number: \u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669", "\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669")]
    [InlineData("passport AB1234567", "AB1234567")] // the shape other countries use, kept as a weak pattern
    public void UkPassport_ShouldBeDetected_WithContext(string text, string value) =>
        AssertDetected(Uk, PiiEntities.UkPassport, text, value);

    [Theory]
    [InlineData("Customer order 123456789 shipped")]
    [InlineData("Order 123456789 shipped")]
    [InlineData("His Majesty received 123456789 letters")] // "majesty" is not evidence of a passport
    [InlineData("password 123456789")]
    [InlineData("passport 12345678")]
    [InlineData("passport 1234567890")]
    [InlineData("Ticket AB1234567 closed")]
    public void UkPassport_ShouldNotBeDetected_WithoutContext(string text) =>
        AssertNotDetected(Uk, PiiEntities.UkPassport, text);

    // ---- CTRY-8: the separator forms people write; CTRY-12: the span ends with the identifier ----

    [Theory]
    [InlineData(In, PiiEntities.InVehicleRegistration, "Vehicle MH 12 AB 1234", "MH 12 AB 1234")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "MH-12-AB-1234 was towed", "MH-12-AB-1234")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "The car MH12AB1234 was towed", "MH12AB1234")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "Vehicle number KA 01 MG 5555", "KA 01 MG 5555")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "DL 1C AA 1234 parked outside", "DL 1C AA 1234")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "BH series 22 BH 1234 AA", "22 BH 1234 AA")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "Vehicle number XX 12 AB 1234", "XX 12 AB 1234")] // unknown state: needs the context
    [InlineData(De, PiiEntities.DeTaxId, "Steuer-ID: 86 095 742 719", "86 095 742 719")]
    [InlineData(De, PiiEntities.DeSocialSecurity, "RVNR 15 070649 C 103", "15 070649 C 103")]
    [InlineData(De, PiiEntities.DeSocialSecurity, "SV-Nummer 15070649C103", "15070649C103")]
    [InlineData(Es, PiiEntities.EsNif, "DNI 12.345.678-Z", "12.345.678-Z")]
    [InlineData(Es, PiiEntities.EsNif, "DNI: 12345678Z", "12345678Z")]
    [InlineData(Es, PiiEntities.EsNif, "NIF 12345678-Z", "12345678-Z")]
    [InlineData(Es, PiiEntities.EsNif, "con DNI 12345678 Z y domicilio", "12345678 Z")]
    [InlineData(Es, PiiEntities.EsNif, "D.N.I. 12 345 678 Z", "12 345 678 Z")]
    [InlineData(Es, PiiEntities.EsNif, "dni 12345678z", "12345678z")]
    [InlineData(Es, PiiEntities.EsNif, "DNI 1234567L", "1234567L")] // leading zero left off
    [InlineData(Es, PiiEntities.EsNif, "El cliente 12345678Z ha pagado", "12345678Z")]
    [InlineData(Es, PiiEntities.EsNie, "NIE X-1234567-L", "X-1234567-L")]
    [InlineData(Es, PiiEntities.EsNie, "NIE: X1234567L", "X1234567L")]
    [InlineData(Es, PiiEntities.EsNie, "NIE Y 1234567 X", "Y 1234567 X")]
    [InlineData(Es, PiiEntities.EsNie, "nie z1234567r", "z1234567r")]
    [InlineData(Es, PiiEntities.EsNie, "N\u00FAmero de Identidad de Extranjero X-1.234.567-L", "X-1.234.567-L")]
    [InlineData(Uk, PiiEntities.UkNino, "NINO AB-12-34-56-C", "AB-12-34-56-C")]
    [InlineData(Uk, PiiEntities.UkNino, "National Insurance number: AB 12 34 56 C", "AB 12 34 56 C")]
    [InlineData(Uk, PiiEntities.UkNino, "NI No. AB123456C", "AB123456C")]
    [InlineData(Uk, PiiEntities.UkNino, "my ni number is ab123456c", "ab123456c")]
    [InlineData(It, PiiEntities.ItVatCode, "P.IVA IT07643520567", "IT07643520567")]
    [InlineData(It, PiiEntities.ItVatCode, "Fornitore IT07643520567 srl", "IT07643520567")] // the prefix is context enough
    [InlineData(It, PiiEntities.ItVatCode, "Partita IVA 07643520567 srl", "07643520567")]
    [InlineData(It, PiiEntities.ItVatCode, "VAT number IT 07643520567", "07643520567")]
    public void SeparatedForms_ShouldBeDetected_AndTheSpanShouldBeTheIdentifier(string country, string entity, string text, string value) =>
        AssertDetected(country, entity, text, value);

    [Theory]
    [InlineData(In, PiiEntities.InVehicleRegistration, "meeting at 10 am 2024-05-01")] // the separated form is capitals only
    [InlineData(In, PiiEntities.InVehicleRegistration, "MEETING AT 10 AM 2024")] // capitals, but no such state and no context
    [InlineData(Es, PiiEntities.EsNif, "DNI 12345678A")] // wrong control letter
    [InlineData(Es, PiiEntities.EsNif, "pag\u00F3 10000012 a Juan")] // "a" is the right letter for 10000012, but it is a word
    [InlineData(Es, PiiEntities.EsNif, "pedido 123456789Z")]
    [InlineData(Es, PiiEntities.EsNif, "NIE X-1234567-L")] // the tail of a NIE is not a NIF
    [InlineData(Es, PiiEntities.EsNie, "NIE X1234567A")]
    [InlineData(Es, PiiEntities.EsNie, "manzanas y 1234567 x peras")] // "y" is "and"
    [InlineData(Es, PiiEntities.EsNie, "NIE W1234567L")]
    [InlineData(Uk, PiiEntities.UkNino, "NINO GB123456C")] // prefix never issued
    [InlineData(Uk, PiiEntities.UkNino, "NINO AB123456E")] // suffix is A-D
    [InlineData(Uk, PiiEntities.UkNino, "NINO AB--12-34-56-C")]
    [InlineData(De, PiiEntities.DeSocialSecurity, "SV-Nummer 15 070649 C 104")] // wrong check digit
    [InlineData(De, PiiEntities.DeSocialSecurity, "SV-Nummer 15 320649 C 103")] // day 32
    public void SeparatedForms_ShouldNotBeDetected_WhenTheyAreProseOrFailValidation(string country, string entity, string text) =>
        AssertNotDetected(country, entity, text);

    [Fact]
    public void ItVatCode_SpanShouldNotIncludeTheFollowingSpace()
    {
        // CTRY-12: the old pattern swallowed the space, so the output read "<IT_VAT_CODE>srl"
        using var engine = PiiEngine.Create("en", It);

        engine.Anonymize("partita iva 07643520567 srl").Text.Should().Be("partita iva <IT_VAT_CODE> srl");
    }

    // ---- CTRY-9: a one-digit checksum rejects, it does not promote ----

    [Theory]
    [InlineData(Uk, PiiEntities.UkNhs, "Order 4010232137 shipped")] // mod 11 passes
    [InlineData(Uk, PiiEntities.UkNhs, "Call 401-023-2137 today")]
    [InlineData(Uk, PiiEntities.UkNhs, "Invoice 9434765919 was paid")]
    [InlineData(In, PiiEntities.InAadhaar, "Order 234123412346 shipped")] // Verhoeff passes
    [InlineData(In, PiiEntities.InAadhaar, "Batch 4991 1866 5246 received")]
    [InlineData(It, PiiEntities.ItVatCode, "Ordine 07643520567 spedito")] // Luhn passes
    [InlineData(It, PiiEntities.ItVatCode, "call it 07643520567 now")]
    [InlineData(It, PiiEntities.ItVatCode, "Call IT 07643520567 for support")]
    [InlineData(De, PiiEntities.DeTaxId, "Bestellung 86095742719 versandt")] // check digit and digit rule pass
    [InlineData(De, PiiEntities.DeTaxId, "Order 47036892816 shipped")]
    public void ChecksumValidNumber_ShouldNotBeDetected_WithoutContext(string country, string entity, string text) =>
        AssertNotDetected(country, entity, text);

    [Theory]
    [InlineData(Uk, PiiEntities.UkNhs, "NHS number 943 476 5919", "943 476 5919")]
    [InlineData(Uk, PiiEntities.UkNhs, "NHS No: 9434765919", "9434765919")]
    [InlineData(Uk, PiiEntities.UkNhs, "Her NHS no. is 943-476-5919.", "943-476-5919")]
    [InlineData(Uk, PiiEntities.UkNhs, "CHI number 9434765919", "9434765919")]
    [InlineData(Uk, PiiEntities.UkNhs, "Patient (National Health Service) 943 476 5919", "943 476 5919")]
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar 234123412346", "234123412346")]
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar No: 2341 2341 2346", "2341 2341 2346")]
    [InlineData(In, PiiEntities.InAadhaar, "Aadhar card number 2341-2341-2346", "2341-2341-2346")]
    [InlineData(In, PiiEntities.InAadhaar, "My aadhaar number is 499118665246.", "499118665246")]
    [InlineData(In, PiiEntities.InAadhaar, "UIDAI: 4991 1866 5246", "4991 1866 5246")]
    [InlineData(In, PiiEntities.InAadhaar, "\u0906\u0927\u093E\u0930 \u0938\u0902\u0916\u094D\u092F\u093E 2341 2341 2346", "2341 2341 2346")] // Hindi label
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar \u0968\u0969\u096A\u0967\u0968\u0969\u096A\u0967\u0968\u0969\u096A\u096C", "\u0968\u0969\u096A\u0967\u0968\u0969\u096A\u0967\u0968\u0969\u096A\u096C")] // Devanagari digits
    [InlineData(It, PiiEntities.ItVatCode, "P. IVA: 07643520567", "07643520567")]
    [InlineData(It, PiiEntities.ItVatCode, "P.I. 07643520567", "07643520567")]
    [InlineData(It, PiiEntities.ItVatCode, "piva 07643520567", "07643520567")]
    [InlineData(It, PiiEntities.ItVatCode, "C.F. e P.IVA 07643520567", "07643520567")]
    [InlineData(De, PiiEntities.DeTaxId, "Steuer-ID 86095742719", "86095742719")]
    [InlineData(De, PiiEntities.DeTaxId, "Steuer-IdNr. 86095742719", "86095742719")]
    [InlineData(De, PiiEntities.DeTaxId, "IdNr. 47036892816", "47036892816")]
    [InlineData(De, PiiEntities.DeTaxId, "IDNR 47036892816", "47036892816")]
    [InlineData(De, PiiEntities.DeTaxId, "Id.-Nr. 47036892816", "47036892816")]
    [InlineData(De, PiiEntities.DeTaxId, "Steueridentifikationsnummer 65929970489", "65929970489")]
    [InlineData(De, PiiEntities.DeTaxId, "Steuerliche Identifikationsnummer: 57549285017", "57549285017")]
    [InlineData(De, PiiEntities.DeTaxId, "Identifikations-Nr. 25768131411", "25768131411")]
    [InlineData(De, PiiEntities.DeTaxId, "SteuerID 86095742719", "86095742719")]
    [InlineData(De, PiiEntities.DeTaxId, "TIN: 86095742719", "86095742719")]
    [InlineData(De, PiiEntities.DeTaxId, "tax_id=86095742719", "86095742719")]
    public void ChecksumValidNumber_ShouldBeDetected_WithContext(string country, string entity, string text, string value) =>
        AssertDetected(country, entity, text, value);

    [Theory]
    [InlineData(Uk, PiiEntities.UkNhs, "NHS number 943 476 5918")]
    [InlineData(Uk, PiiEntities.UkNhs, "NHS number 1111111111")] // every repdigit passes the arithmetic
    [InlineData(Uk, PiiEntities.UkNhs, "NHS number 999 999 9999")]
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar 234123412347")]
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar 123412341234")] // starts with 1
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar 200000000002")] // palindrome
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar 5105 2341 2341 2346")] // three groups of a longer number
    [InlineData(In, PiiEntities.InAadhaar, "Aadhaar 2341 2341 2346 9999")]
    [InlineData(It, PiiEntities.ItVatCode, "Partita IVA 07643520568")]
    [InlineData(It, PiiEntities.ItVatCode, "P.IVA 00000000000")]
    [InlineData(It, PiiEntities.ItVatCode, "P.IVA IT07643520568")]
    [InlineData(De, PiiEntities.DeTaxId, "Steuer-ID 86095742718")] // wrong check digit
    [InlineData(De, PiiEntities.DeTaxId, "Steuer-ID 12345678903")] // right check digit, no repeated digit
    [InlineData(De, PiiEntities.DeTaxId, "Steuer-ID 01234567890")] // leading zero
    public void ChecksumInvalidNumber_ShouldBeDropped_EvenWithContext(string country, string entity, string text) =>
        AssertNotDetected(country, entity, text);

    [Fact]
    public void WeakChecksumValidators_ShouldNeverReturnTrue()
    {
        new UkNhsRecognizer().ValidateResult("943 476 5919").Should().BeNull();
        new UkNhsRecognizer().ValidateResult("9434765918").Should().Be(false);
        new InAadhaarRecognizer().ValidateResult("2341 2341 2346").Should().BeNull();
        new InAadhaarRecognizer().ValidateResult("234123412347").Should().Be(false);
        new ItVatCodeRecognizer().ValidateResult("07643520567").Should().BeNull();
        new ItVatCodeRecognizer().ValidateResult("IT07643520567").Should().BeNull();
        new ItVatCodeRecognizer().ValidateResult("07643520568").Should().Be(false);
        new DeTaxIdRecognizer().ValidateResult("86 095 742 719").Should().BeNull();
        new DeTaxIdRecognizer().ValidateResult("86095742718").Should().Be(false);
    }

    [Fact]
    public void ChecksumPass_ShouldRarelyHappenByChance_AndNeverSurfaceWithoutContext()
    {
        // 20,000 arbitrary numbers per identifier: some pass the checksum (which is the point of the
        // finding), none may come out of the engine
        using var engine = new PiiEngine(new PiiOptions { Countries = [Uk, In, It, De] });
        string[] weak = [PiiEntities.UkNhs, PiiEntities.InAadhaar, PiiEntities.ItVatCode, PiiEntities.DeTaxId];
        var random = new Random(20261211);
        var lines = new List<string>();
        for (var i = 0; i < 20_000; i++)
        {
            lines.Add($"ref {random.NextInt64(1_000_000_000, 10_000_000_000)}");
            lines.Add($"ref {random.NextInt64(10_000_000_000, 100_000_000_000)}");
            lines.Add($"ref {random.NextInt64(200_000_000_000, 1_000_000_000_000)}");
        }

        var results = engine.Analyze(string.Join("\n", lines));

        results.Should().NotContain(r => weak.Contains(r.EntityType));
    }

    // ---- CTRY-9 / CTRY-13: GSTIN check character and state codes ----

    [Theory]
    [InlineData("27AAPFU0939F1ZV")] // the sample used in GST and library documentation
    [InlineData("27AAACR5055K1Z7")] // further numbers of the regular-taxpayer form whose check character verifies
    [InlineData("27AAACR4849R1ZL")]
    [InlineData("29AAICA3918J1ZE")]
    [InlineData("33AAACH7409R1Z8")]
    [InlineData("24AAACC4175D1Z4")]
    [InlineData("01AAPFU0939F1Z9")] // constructed: the documentation sample moved to other state codes
    [InlineData("38AAPFU0939F1ZS")] // 38 Ladakh
    [InlineData("97AAPFU0939F1ZO")] // 97 other territory
    [InlineData("99AAPFU0939F1ZK")] // 99 centre jurisdiction
    [InlineData("27aapfu0939f1zv")]
    public void InGstin_ShouldAcceptANumberWithTheRightCheckCharacter(string gstin)
    {
        new InGstinRecognizer().ValidateResult(gstin).Should().Be(true);
        InGstinRecognizer.ComputeCheckCharacter(gstin.ToUpperInvariant().AsSpan(0, 14)).Should().Be(char.ToUpperInvariant(gstin[14]));

        AssertDetected(In, PiiEntities.InGstin, $"GSTIN {gstin} on the invoice", gstin);

        // the check character is evidence enough without a label
        AssertDetected(In, PiiEntities.InGstin, $"Supplier {gstin}, Mumbai", gstin);
    }

    [Fact]
    public void InGstin_ShouldRejectEverySingleCharacterCorruption()
    {
        // the review found 443 of 443 corrupted numbers accepted: there was no check at all
        const string Valid = "27AAPFU0939F1ZV";
        const string Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        var recognizer = new InGstinRecognizer();
        var accepted = new List<string>();

        for (var position = 0; position < Valid.Length; position++)
        {
            foreach (var replacement in Alphabet)
            {
                if (replacement == Valid[position])
                {
                    continue;
                }

                var corrupted = Valid[..position] + replacement + Valid[(position + 1)..];
                if (recognizer.ValidateResult(corrupted) is not false)
                {
                    accepted.Add(corrupted);
                }
            }
        }

        accepted.Should().BeEmpty();
    }

    [Theory]
    [InlineData("GSTIN 27AAPFU0939F1ZX")] // wrong check character
    [InlineData("GSTIN 27AAPFU0939F1Z7")]
    [InlineData("GSTIN 37AAPFU0939F1ZV")] // right for state 27, not for 37
    [InlineData("GSTIN 39AAPFU0939F1ZV")] // no such state
    [InlineData("GSTIN 00AAPFU0939F1ZV")]
    [InlineData("GSTIN 27AAPFU0939F0ZV")] // entity number 0
    [InlineData("GSTIN 27AAPFU0939F1AV")] // the 14th character is always Z
    [InlineData("GSTIN 2712PFU0939F1ZV")] // the PAN starts with five letters
    [InlineData("key X27AAPFU0939F1ZV")] // inside a longer token
    public void InGstin_ShouldDropAnInvalidNumber_EvenWithContext(string text) =>
        AssertNotDetected(In, PiiEntities.InGstin, text);

    // ---- CTRY-10: German ID document context, and plates in capitals only ----

    [Theory]
    [InlineData("Personalausweisnummer: L01X00T47", "L01X00T47")]
    [InlineData("Ausweis-Nr. L01X00T47", "L01X00T47")]
    [InlineData("Reisepass C01X00T47", "C01X00T47")]
    [InlineData("Reisepassnummer: C01X00T478", "C01X00T478")]
    [InlineData("Passnummer C01X00T47", "C01X00T47")]
    [InlineData("Pass-Nr.: C01X00T47", "C01X00T47")]
    [InlineData("Pass Nr. C01X00T47", "C01X00T47")]
    [InlineData("passport number C01X00T47", "C01X00T47")]
    [InlineData("Dokumentennummer T22000129", "T22000129")]
    [InlineData("nPA T22000129", "T22000129")]
    public void DeIdDocument_ShouldBeDetected_AfterTheWordsThatNameIt(string text, string value) =>
        AssertDetected(De, PiiEntities.DeIdDocument, text, value);

    [Theory]
    [InlineData("ticket T12345678 closed")]
    [InlineData("password T12345678 reset")] // "pass" must not be found inside "password"
    [InlineData("Passwort: T12345678")]
    [InlineData("Der Kompass T12345678 passt")]
    [InlineData("Personal-Nr. T12345678")]
    public void DeIdDocument_ShouldNotBeDetected_AfterWordsThatOnlyContainPass(string text) =>
        AssertNotDetected(De, PiiEntities.DeIdDocument, text);

    [Theory]
    [InlineData("Kennzeichen M AB 1234", "M AB 1234")]
    [InlineData("Kfz-Kennzeichen: B-AB 1234", "B-AB 1234")]
    [InlineData("amtl. Kennzeichen HH-XY 12E", "HH-XY 12E")]
    [InlineData("Das Fahrzeug M\u00DC-K 7 wurde abgeschleppt", "M\u00DC-K 7")]
    [InlineData("Kfz B-MW 1234H zugelassen", "B-MW 1234H")]
    [InlineData("KFZ-Kennz.: KA-PA 777", "KA-PA 777")]
    [InlineData("Nummernschild B-AB1234", "B-AB1234")]
    [InlineData("Mein Auto (HD-AB 123) steht dort", "HD-AB 123")]
    [InlineData("license plate B AB 1234", "B AB 1234")]
    [InlineData("Fahrzeugschein: Kennzeichen S\u2011XY\u00A04711", "S\u2011XY\u00A04711")] // non-breaking hyphen and space
    public void DeKfz_ShouldBeDetected_WithContext(string text, string value) =>
        AssertDetected(De, PiiEntities.DeKfz, text, value);

    [Theory]
    [InlineData("the temperature is at 50 degrees")]
    [InlineData("mit ca 80 Teilnehmern")]
    [InlineData("Das Auto ist ab 18 Uhr da")] // context, but lowercase words
    [InlineData("Das Fahrzeug mit ca 80 PS")]
    [InlineData("Kfz log-in 3 mal fehlgeschlagen")]
    [InlineData("Bestellung M AB 1234 versandt")] // a plate shape, no context
    [InlineData("Kennzeichen M AB 0123")] // no leading zero
    [InlineData("Kennzeichen B-AB 12345")]
    [InlineData("Kennzeichen ABCD-E 12")]
    public void DeKfz_ShouldNotBeDetected_InProseOrWithoutContext(string text) =>
        AssertNotDetected(De, PiiEntities.DeKfz, text);

    [Fact]
    public void DeKfz_ShouldHaveNoPatternThatAnotherMakesRedundant()
    {
        // CTRY-17: the two "ASCII only" patterns were subsets of higher-scored ones
        var recognizer = new DeKfzRecognizer();

        recognizer.Patterns.Should().ContainSingle();
        recognizer.Analyze("M AB 1234", All).Should().ContainSingle().Which.Score.Should().BeLessThan(0.4);
        recognizer.Analyze("m ab 1234", All).Should().BeEmpty();
    }

    // ---- CTRY-11: the word "de" is not a VAT prefix ----

    [Theory]
    [InlineData("USt-IdNr. DE123456788", "DE123456788")]
    [InlineData("USt-IdNr.: DE 123 456 788", "DE 123 456 788")]
    [InlineData("USt-IdNr. DE 123 456 789", "DE 123 456 789")] // check digit wrong: kept, with context
    [InlineData("UStIdNr DE 123 456 789", "DE 123 456 789")]
    [InlineData("UST-IDNR DE 123 456 789", "DE 123 456 789")]
    [InlineData("USt-ID: DE 123 456 789", "DE 123 456 789")]
    [InlineData("Umsatzsteuer-Identifikationsnummer DE 123.456.789", "DE 123.456.789")]
    [InlineData("VAT ID DE-123456789", "DE-123456789")]
    [InlineData("ust-idnr de123456788", "de123456788")]
    [InlineData("Lieferant DE123456788", "DE123456788")] // one token with the prefix needs no label
    public void DeVatId_ShouldBeDetected(string text, string value) =>
        AssertDetected(De, PiiEntities.DeVatId, text, value);

    [Theory]
    [InlineData("Tel\u00E9fono de 612 345 678")]
    [InlineData("llamar al numero de 612 345 675")] // the check digit happens to pass
    [InlineData("Paket DE 123 456 789 zugestellt")] // capitals, wrong check digit, no context
    [InlineData("IBAN DE89370400440532013000")]
    public void DeVatId_ShouldNotBeDetected_AfterTheWordDe(string text) =>
        AssertNotDetected(De, PiiEntities.DeVatId, text);

    // ---- CTRY-14: the fiscal code is a token of its own ----

    [Theory]
    [InlineData("codice fiscale MRTMTT25D09F205Z", "MRTMTT25D09F205Z")]
    [InlineData("C.F. MRTMTT25D09F205Z", "MRTMTT25D09F205Z")]
    [InlineData("Cod. Fisc.: mrtmtt25d09f205z", "mrtmtt25d09f205z")]
    [InlineData("Il cliente MRTMTT25D09F205Z ha pagato", "MRTMTT25D09F205Z")] // control character right: no label needed
    [InlineData("CF: MRTMTT25D09F205A", "MRTMTT25D09F205A")] // control character wrong: kept, with context
    [InlineData("cf_MRTMTT25D09F205Z", "MRTMTT25D09F205Z")]
    public void ItFiscalCode_ShouldBeDetected(string text, string value) =>
        AssertDetected(It, PiiEntities.ItFiscalCode, text, value);

    [Theory]
    [InlineData("xxMRTMTT25D09F205Zyy")]
    [InlineData("token 9MRTMTT25D09F205Z1")]
    [InlineData("hash AMRTMTT25D09F205Z")]
    [InlineData("Il cliente MRTMTT25D09F205A ha pagato")] // control character wrong and no context
    public void ItFiscalCode_ShouldNotBeDetected_InsideALongerToken(string text) =>
        AssertNotDetected(It, PiiEntities.ItFiscalCode, text);

    [Theory]
    [InlineData("AB")] // used to "validate": B is the control character of A
    [InlineData("MRTMTT25D09F205")]
    [InlineData("MRTMTT25D09F205ZZ")]
    [InlineData("MRTMTT25D09F205A")]
    [InlineData("MRTMTT\uFF12\uFF15D09F205Z")]
    [InlineData("")]
    public void ItFiscalCode_ValidateResult_ShouldOnlyPromoteASixteenCharacterCode(string value) =>
        new ItFiscalCodeRecognizer().ValidateResult(value).Should().BeNull();

    // ---- CTRY-15: the diplomatic-plate check is reachable, and rejects rather than promotes ----

    [Theory]
    [InlineData("77CD1234", null)] // mission codes 1-80 are in use
    [InlineData("77 CD 1234", null)]
    [InlineData("12CC345", null)]
    [InlineData("5UN12", null)]
    [InlineData("84CD12", null)] // one of the listed codes above 80
    [InlineData("150CD1234", false)] // no such mission
    [InlineData("81CD1234", false)]
    [InlineData("0CD1234", false)]
    public void InVehicleRegistration_ShouldCheckTheMissionCodeOfADiplomaticPlate(string plate, bool? expected) =>
        new InVehicleRegistrationRecognizer().ValidateResult(plate).Should().Be(expected);

    [Fact]
    public void InVehicleRegistration_ShouldDropADiplomaticPlateWithAnUnknownMission()
    {
        AssertDetected(In, PiiEntities.InVehicleRegistration, "embassy vehicle 77CD1234", "77CD1234");
        AssertNotDetected(In, PiiEntities.InVehicleRegistration, "embassy vehicle 150CD1234");
    }

    // ---- CTRY-16: public validators are total ----

    private static List<string> HostileValues()
    {
        var values = new List<string>
        {
            string.Empty,
            " ",
            "-",
            "X",
            "\0",
            "\uD83D\uDE00",
            "\uD83D", // a lone surrogate
            new string('9', 10_000),
            new string('Z', 10_000),
            string.Concat(Enumerable.Repeat("12 ", 5_000)),
            string.Concat(Enumerable.Repeat("1.", 5_000)),
        };

        // every identifier the tests use, in digits of other scripts and with stray separators
        string[] samples =
        [
            "AB51ABC", "234123412346", "2341 2341 2346", "27AAPFU0939F1ZV", "12345678Z", "12.345.678-Z",
            "X1234567L", "X-1234567-L", "9434765919", "07643520567", "IT07643520567", "86095742719",
            "DE123456788", "15070649C103", "111222333", "1234.56.782", "MH12AB1234", "77CD1234",
            "MRTMTT25D09F205Z", "MORGA657054SM9IJ", "L01X00T471", "B072RRE2I55", "99999999999999999999Z",
            "X99999999999999999999L",
        ];
        foreach (var sample in samples)
        {
            values.Add(sample);
            values.Add(OtherDigits(sample, '\u0660')); // Arabic-Indic
            values.Add(OtherDigits(sample, '\u0966')); // Devanagari
            values.Add(OtherDigits(sample, '\uFF10')); // fullwidth
            values.Add(sample + sample);
            values.Add("-" + sample + "-");
            values.Add(sample[..^1]);
        }

        return values;
    }

    [Fact]
    public void EveryCountryValidator_ShouldReturnRatherThanThrow()
    {
        // one test rather than a theory: the values hold lone surrogates and control characters,
        // which do not belong in test names
        string[] countries = [Uk, De, In, It, Es, Nl];
        var recognizers = countries
            .SelectMany(c => PiiRecognizers.CreateForCountry(c))
            .OfType<PatternRecognizer>()
            .ToList();
        var values = HostileValues();
        var failures = new List<string>();

        foreach (var recognizer in recognizers)
        {
            for (var i = 0; i < values.Count; i++)
            {
                try
                {
                    recognizer.ValidateResult(values[i]);
                    recognizer.InvalidateResult(values[i]);
                }
                catch (Exception e)
                {
                    failures.Add($"{recognizer.Name} threw {e.GetType().Name} on value #{i}");
                }
            }
        }

        recognizers.Should().HaveCount(32);
        failures.Should().BeEmpty();
    }

    [Theory]
    [InlineData("\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668Z")] // Arabic-Indic digits used to reach long.Parse
    [InlineData("99999999999999999999Z")] // twenty digits used to overflow
    [InlineData("12345678")]
    [InlineData("Z")]
    public void EsNifAndNie_ValidateResult_ShouldReturnFalse_OnNonAsciiDigitsAndOverlongInput(string value)
    {
        new EsNifRecognizer().ValidateResult(value).Should().Be(false);
        new EsNieRecognizer().ValidateResult("X" + value).Should().Be(false);
    }

    [Theory]
    [InlineData("\u0968\u0969\u096A\u0967\u0968\u0969\u096A\u0967\u0968\u0969\u096A\u096C")] // a valid Aadhaar in Devanagari digits
    [InlineData("\uFF12\uFF13\uFF14\uFF11\uFF12\uFF13\uFF14\uFF11\uFF12\uFF13\uFF14\uFF16")]
    public void InAadhaar_ValidateResult_ShouldReturnFalse_OnNonAsciiDigits(string value) =>
        new InAadhaarRecognizer().ValidateResult(value).Should().Be(false);

    [Theory]
    [InlineData("\u0968\u096DAAPFU0939F1ZV")] // Devanagari state code used to reach int.Parse
    [InlineData("27AAPFU\uFF10\uFF19\uFF13\uFF19F1ZV")]
    [InlineData("27AAPFU0939F1Z")]
    [InlineData("27AAPFU0939F1ZVV")]
    public void InGstin_ValidateResult_ShouldReturnFalse_OnNonAsciiOrMisSizedInput(string value) =>
        new InGstinRecognizer().ValidateResult(value).Should().Be(false);

    // ---- CORE-7 / CORE-8: context lists; CTRY-18: street names before a postcode ----

    [Theory]
    [InlineData("PLZ 10115 Berlin", "10115")]
    [InlineData("PLZ/Ort: 80331 M\u00FCnchen", "80331")]
    [InlineData("Postleitzahl: 01067", "01067")]
    [InlineData("Hauptstra\u00DFe 5, 10115 Berlin", "10115")] // CTRY-18
    [InlineData("Hauptstrasse 5, 10115 Berlin", "10115")]
    [InlineData("HAUPTSTRASSE 5, 10115 BERLIN", "10115")]
    [InlineData("Ku\u0308nstlerstra\u00DFe 7, 20095 Hamburg", "20095")] // decomposed umlaut
    [InlineData("Lieferadresse: Musterweg 3, 50667 K\u00F6ln", "50667")]
    [InlineData("Anschrift: Am Markt 1, 28195 Bremen", "28195")]
    [InlineData("wohnhaft in 04109 Leipzig", "04109")]
    [InlineData("K\u00F6nigsallee 1, 40212 D\u00FCsseldorf", "40212")]
    [InlineData("Postfach 10 20 30, 70173 Stuttgart", "70173")]
    [InlineData("Postal code 10115, Berlin", "10115")]
    public void DePlz_ShouldBeDetected_AfterALabelOrAStreet(string text, string value) =>
        AssertDetected(De, PiiEntities.DePlz, text, value);

    [Theory]
    [InlineData("We support 20000 customers")] // "ort" inside "support"
    [InlineData("Vor Ort waren 20000 Besucher.")] // "Ort" as a word, next to a count
    [InlineData("Die Stadt hat 50000 Einwohner.")]
    [InlineData("Das Dorf sammelte 12345 Euro.")]
    [InlineData("Die Gemeinde z\u00E4hlt 10115 Haushalte im Bundesland.")]
    [InlineData("Bestellung 10115 wurde versandt")]
    [InlineData("PLZ 00000")]
    [InlineData("PLZ 99999")]
    [InlineData("PLZ 101150")]
    public void DePlz_ShouldNotBeDetected_NextToWordsThatOnlyNameAPlace(string text) =>
        AssertNotDetected(De, PiiEntities.DePlz, text);

    [Theory]
    [InlineData("Postcode: 1234 AB", "1234 AB")]
    [InlineData("postcode 1234AB Amsterdam", "1234AB")]
    [InlineData("postcode 1234ab", "1234ab")]
    [InlineData("Het adres is Dorpsstraat 12, 1234 AB Amsterdam.", "1234 AB")]
    [InlineData("Woonadres: Kerklaan 5, 2511 CV Den Haag", "2511 CV")]
    [InlineData("Keizersgracht 100, 1015 CV Amsterdam", "1015 CV")]
    [InlineData("Postbus 123, 3500 GA Utrecht", "3500 GA")]
    public void NlPostcode_ShouldBeDetected_AfterALabelOrAStreet(string text, string value) =>
        AssertDetected(Nl, PiiEntities.NlPostcode, text, value);

    [Theory]
    [InlineData("The treaty dates to 3000 BC and later.")]
    [InlineData("De gemeente heeft in 2023 de straat vernieuwd.")] // "2023 de" after "gemeente"
    [InlineData("Op dit adres is in 2024 is het aantal gestegen")] // context, but a year and a lowercase word
    [InlineData("Model 5500 XT is op voorraad in de stad.")]
    [InlineData("De gemeente bestelde 5500 XT voor het dorp")]
    [InlineData("Het adres weegt 1200 kg volgens de vrachtbrief")]
    [InlineData("postcode 1234 SS")] // never issued
    [InlineData("postcode 0123 AB")]
    public void NlPostcode_ShouldNotBeDetected_InProse(string text) =>
        AssertNotDetected(Nl, PiiEntities.NlPostcode, text);

    [Theory]
    [InlineData(De, PiiEntities.DeTaxNumber, "St.-Nr. 75/123/4567", "75/123/4567")] // CORE-7: punctuated entries
    [InlineData(De, PiiEntities.DeTaxNumber, "Steuer-Nr.: 133/8150/8159", "133/8150/8159")]
    [InlineData(De, PiiEntities.DeTaxNumber, "StNr 93815/08152", "93815/08152")]
    [InlineData(De, PiiEntities.DeTaxNumber, "Steuer-Nummer: 181/815/08155", "181/815/08155")]
    [InlineData(De, PiiEntities.DeTaxNumber, "Tax number 21/815/08150", "21/815/08150")]
    [InlineData(De, PiiEntities.DeFuehrerschein, "F\u00FChrerschein-Nr.: B072RRE2I55", "B072RRE2I55")]
    [InlineData(De, PiiEntities.DeFuehrerschein, "Fu\u0308hrerschein B072RRE2I55", "B072RRE2I55")] // decomposed umlaut (CORE-18)
    [InlineData(De, PiiEntities.DeFuehrerschein, "FUEHRERSCHEIN B072RRE2I55", "B072RRE2I55")]
    [InlineData(De, PiiEntities.DeFuehrerschein, "Fahrerlaubnisnummer B072RRE2I55", "B072RRE2I55")]
    [InlineData(De, PiiEntities.DeFuehrerschein, "driving licence number B072RRE2I55", "B072RRE2I55")]
    [InlineData(De, PiiEntities.DeHandelsregister, "Amtsgericht M\u00FCnchen, HRB 123456", "HRB 123456")]
    [InlineData(De, PiiEntities.DeHandelsregister, "eingetragen unter HRA 4711", "HRA 4711")]
    [InlineData(De, PiiEntities.DeHandelsregister, "Register: HRB12345", "HRB12345")]
    [InlineData(Nl, PiiEntities.NlPassport, "Paspoortnummer: NX90R18C7", "NX90R18C7")]
    [InlineData(Nl, PiiEntities.NlPassport, "paspoort NL1234567", "NL1234567")]
    [InlineData(Nl, PiiEntities.NlPassport, "Documentnummer identiteitskaart: IA1B2C3D4", "IA1B2C3D4")]
    [InlineData(Nl, PiiEntities.NlPassport, "ID-kaart nr. NX90R18C7", "NX90R18C7")]
    [InlineData(Uk, PiiEntities.UkPostcode, "Postcode: SW1A 2AA", "SW1A 2AA")]
    [InlineData(Uk, PiiEntities.UkPostcode, "post code M1 1AE", "M1 1AE")]
    [InlineData(Uk, PiiEntities.UkPostcode, "Address: 10 Downing Street, London SW1A 2AA", "SW1A 2AA")]
    [InlineData(Uk, PiiEntities.UkPostcode, "221B Baker Street, London NW1 6XE", "NW1 6XE")] // a plain address line
    [InlineData(Uk, PiiEntities.UkPostcode, "12 Mill Road, Cambridge CB1 2AD", "CB1 2AD")]
    [InlineData(Uk, PiiEntities.UkDrivingLicence, "Driving licence number MORGA657054SM9IJ", "MORGA657054SM9IJ")]
    [InlineData(Uk, PiiEntities.UkDrivingLicence, "drivers licence: morga657054sm9ij", "morga657054sm9ij")]
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "reg no: ab51abc", "ab51abc")]
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "Number plate A123 BCD", "A123 BCD")]
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "VRM: ABC 123D", "ABC 123D")]
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "Registration: BD51 SMR", "BD51 SMR")]
    [InlineData(In, PiiEntities.InPan, "PAN No. ABCPD1234E", "ABCPD1234E")]
    [InlineData(In, PiiEntities.InPan, "pan card: abcpd1234e", "abcpd1234e")]
    [InlineData(In, PiiEntities.InPassport, "Passport No. J8369854", "J8369854")]
    [InlineData(In, PiiEntities.InPassport, "Indian passport number: J83 69854", "J83 69854")]
    [InlineData(In, PiiEntities.InPassport, "\u092A\u093E\u0938\u092A\u094B\u0930\u094D\u091F J8369854", "J8369854")]
    [InlineData(In, PiiEntities.InVoter, "Voter ID: ABC1234567", "ABC1234567")]
    [InlineData(In, PiiEntities.InVoter, "EPIC No. XGN2345671", "XGN2345671")]
    [InlineData(In, PiiEntities.InVoter, "Elector's Photo Identity Card ABC1234567", "ABC1234567")]
    [InlineData(In, PiiEntities.InVoter, "voter card no abc1234567", "abc1234567")]
    [InlineData(In, PiiEntities.InVoter, "\u092E\u0924\u0926\u093E\u0924\u093E \u092A\u0939\u091A\u093E\u0928 \u092A\u0924\u094D\u0930 ABC1234567", "ABC1234567")]
    [InlineData(It, PiiEntities.ItDriverLicense, "Patente di guida n. AB1234567C", "AB1234567C")]
    [InlineData(It, PiiEntities.ItDriverLicense, "patente U1H12Y345Z", "U1H12Y345Z")]
    [InlineData(It, PiiEntities.ItIdentityCard, "Carta d'identit\u00E0 n. AB 1234567", "AB 1234567")]
    [InlineData(It, PiiEntities.ItIdentityCard, "carta di identit\u00E0 AB1234567", "AB1234567")]
    [InlineData(It, PiiEntities.ItIdentityCard, "CIE CA00000AA", "CA00000AA")]
    [InlineData(It, PiiEntities.ItIdentityCard, "carta d'identita\u0300 elettronica 1234567AA", "1234567AA")]
    [InlineData(It, PiiEntities.ItIdentityCard, "documento d'identit\u00E0: ca00000aa", "ca00000aa")]
    [InlineData(It, PiiEntities.ItPassport, "Passaporto n. YA1234567", "YA1234567")]
    [InlineData(It, PiiEntities.ItPassport, "passport number YA1234567", "YA1234567")]
    [InlineData(Es, PiiEntities.EsPassport, "Pasaporte n\u00BA AAA123456", "AAA123456")]
    [InlineData(Es, PiiEntities.EsPassport, "passport PAB123456", "PAB123456")]
    public void Identifier_ShouldBeDetected_AfterTheLabelsPeopleUse(string country, string entity, string text, string value) =>
        AssertDetected(country, entity, text, value);

    [Theory]
    [InlineData(De, PiiEntities.DeTaxNumber, "Die Steuerung 2893081508152 meldet einen Fehler")] // "steuer" inside "Steuerung"
    [InlineData(De, PiiEntities.DeTaxNumber, "gesteuert \u00FCber 133/8150/8159")]
    [InlineData(De, PiiEntities.DeFuehrerschein, "Dokument Nr. 12345678901")]
    [InlineData(De, PiiEntities.DeFuehrerschein, "Feld 5: 12345678901")]
    [InlineData(De, PiiEntities.DeHandelsregister, "HRC 12345")]
    [InlineData(De, PiiEntities.DeHandelsregister, "CHRB 12345")]
    [InlineData(Nl, PiiEntities.NlPassport, "Bestelling NX90R18C7 is verzonden")]
    [InlineData(Nl, PiiEntities.NlPassport, "wachtwoord NX90R18C7")]
    [InlineData(Uk, PiiEntities.UkPostcode, "Part SW1A 2AA is out of stock")]
    [InlineData(Uk, PiiEntities.UkDrivingLicence, "licence 99999657054SM9IJ")]
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "The car was 3 m long")] // suffix-format shape in lowercase prose
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "My car, an Audi A4 was stolen")] // prefix-format shape
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "The vehicle park level B2 was full")]
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "Kind regards, the card and 2 a")] // "reg" in "regards", "car" in "card"
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "the motor has 4 d rings")] // "mot" in "motor"
    [InlineData(Uk, PiiEntities.UkVehicleRegistration, "vehicle AB50 ABC")] // 50 is not an age identifier
    [InlineData(In, PiiEntities.InPan, "Our company ABCDE1234F team")] // "pan" inside "company"
    [InlineData(In, PiiEntities.InPan, "Japan ABCDE1234F")]
    [InlineData(In, PiiEntities.InPassport, "Order J8369854 shipped")]
    [InlineData(In, PiiEntities.InPassport, "passport J0369854")]
    [InlineData(In, PiiEntities.InVoter, "Invoice INV1234567 was paid")] // used to score 0.4 with no context
    [InlineData(In, PiiEntities.InVoter, "Order ORD1234567 shipped")]
    [InlineData(In, PiiEntities.InVoter, "voter ABCD1234567")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "Registration AB1234 for the conference")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "flight AI1234 registration closed")]
    [InlineData(In, PiiEntities.InVehicleRegistration, "lab plate A1234")]
    [InlineData(It, PiiEntities.ItDriverLicense, "Ordine AB1234567C spedito")]
    [InlineData(It, PiiEntities.ItIdentityCard, "fattura elettronica n. AB1234567")]
    [InlineData(It, PiiEntities.ItIdentityCard, "carta di credito AB1234567")]
    [InlineData(It, PiiEntities.ItIdentityCard, "identit\u00E0: codice di 1234567 euro")] // "di 1234567" is not a card number
    [InlineData(It, PiiEntities.ItPassport, "cliente italiano AB1234567")]
    [InlineData(It, PiiEntities.ItPassport, "biglietto di viaggio AB1234567")]
    [InlineData(It, PiiEntities.ItPassport, "dogana AB1234567")]
    [InlineData(Es, PiiEntities.EsPassport, "Pedido AAA123456 enviado")]
    public void Identifier_ShouldNotBeDetected_NextToWordsThatAreNotEvidence(string country, string entity, string text) =>
        AssertNotDetected(country, entity, text);

    // ---- patterns stay linear on separator-heavy input ----

    [Theory]
    [InlineData("12 ")]
    [InlineData("123 456 ")]
    [InlineData("1.")]
    [InlineData("12.345.")]
    [InlineData("AB 12 ")]
    [InlineData("X-1-")]
    [InlineData("DE 123 ")]
    [InlineData("HRB  ")]
    public void CountryPatterns_ShouldScaleLinearly(string unit)
    {
        using var engine = new PiiEngine(new PiiOptions { Countries = [Uk, De, In, It, Es, Nl] });
        string Build(int length) => string.Concat(Enumerable.Repeat(unit, length / unit.Length));

        AssertScalesLinearly(length => engine.Analyze(Build(length)), 60_000);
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

        // a linear scan measured on a busy machine can exceed the bound once, so only a ratio that
        // stays high over several attempts fails
        var (small, large) = (TimeSpan.Zero, TimeSpan.Zero);
        for (var attempt = 0; attempt < 4; attempt++)
        {
            small = Best(run, size);
            large = Best(run, size * 2);
            if (large <= TimeSpan.FromMilliseconds(40) || large / small < 3.2)
            {
                break;
            }
        }

        large.Should().BeLessThan(TimeSpan.FromSeconds(30));
        if (large > TimeSpan.FromMilliseconds(40))
        {
            (large / small).Should().BeLessThan(3.2, $"{size} characters took {small.TotalMilliseconds:0} ms and {size * 2} took {large.TotalMilliseconds:0} ms");
        }
    }

    // exactly one detection of the entity, spanning exactly the value, and the value is gone from
    // the anonymized text
    private static void AssertDetected(string country, string entity, string text, string value)
    {
        using var engine = PiiEngine.Create("en", country);

        var found = engine.Analyze(text)
            .Where(r => r.EntityType == entity)
            .Select(r => text[r.Start..r.End])
            .ToList();

        found.Should().Equal([value], $"\"{text}\" contains one {entity}");
        engine.Anonymize(text).Text.Should().NotContain(value);
    }

    private static void AssertNotDetected(string country, string entity, string text)
    {
        using var engine = PiiEngine.Create("en", country);

        engine.Analyze(text).Should().NotContain(r => r.EntityType == entity, $"\"{text}\" contains no {entity}");
    }

    private static string OtherDigits(string value, char zero) =>
        string.Concat(value.Select(c => char.IsAsciiDigit(c) ? (char)(zero + (c - '0')) : c));
}
