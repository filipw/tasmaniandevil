using TasmanianDevil.Analyzer;
using TasmanianDevil.Recognizers.Generic;
using TasmanianDevil.Recognizers.Germany;
using TasmanianDevil.Recognizers.India;
using TasmanianDevil.Recognizers.Italy;
using TasmanianDevil.Recognizers.Spain;
using TasmanianDevil.Recognizers.TheNetherlands;
using TasmanianDevil.Recognizers.Uk;
using TasmanianDevil.Recognizers.Us;

namespace TasmanianDevil;

/// <summary>Factory for the built-in recognizers: a generic set plus opt-in country-specific packs.</summary>
public static class PiiRecognizers
{
    /// <summary>
    /// Creates the default recognizers: the generic set plus the complete US pack. Country packs other
    /// than US are opt-in via <see cref="CreateRegistry"/> to avoid the high false-positive rate of
    /// enabling every national identifier at once.
    /// </summary>
    public static IReadOnlyList<EntityRecognizer> CreateDefault(string language = "en") =>
    [
        .. CreateGeneric(language),
        .. CreateForCountry(PiiCountries.Us, language),
    ];

    /// <summary>Creates a registry pre-loaded with the default recognizers (generic + US).</summary>
    public static RecognizerRegistry CreateDefaultRegistry(string language = "en") =>
        new(CreateDefault(language));

    /// <summary>
    /// Creates a registry with the generic recognizers, the US pack, and the requested additional
    /// country packs (by ISO 3166-1 alpha-2 code, case-insensitive).
    /// </summary>
    /// <param name="language">The analysis language assigned to every recognizer.</param>
    /// <param name="countries">Additional country packs to enable, or null for none beyond US.</param>
    /// <exception cref="ArgumentException">A country code is null or not one of <see cref="SupportedCountries"/>.</exception>
    public static RecognizerRegistry CreateRegistry(string language = "en", IReadOnlyList<string>? countries = null)
    {
        // dedup on the resolved pack, not the raw code, so aliases (e.g. "gb"/"uk") and the
        // always-on US pack are never added twice
        var packs = new List<string> { PiiCountries.Us };
        foreach (var country in countries ?? [])
        {
            var pack = CanonicalCountry(country);
            if (!packs.Contains(pack))
            {
                packs.Add(pack);
            }
        }

        var recognizers = new List<EntityRecognizer>(CreateGeneric(language, packs));
        foreach (var pack in packs)
        {
            recognizers.AddRange(CreateForCountry(pack, language));
        }

        return new RecognizerRegistry(recognizers);
    }

    /// <summary>Creates the generic (country-agnostic) recognizers for the given language.</summary>
    /// <param name="language">The analysis language assigned to every recognizer.</param>
    /// <param name="countries">
    /// The countries whose data is expected (by ISO 3166-1 alpha-2 code, case-insensitive). Phone
    /// numbers written in the national format of these countries are recognized in addition to those
    /// of <see cref="PhoneRecognizer.DefaultRegions"/>; numbers in international format (<c>+34 ...</c>)
    /// are recognized for every country regardless.
    /// </param>
    /// <exception cref="ArgumentException">A country code is null or not one of <see cref="SupportedCountries"/>.</exception>
    public static IReadOnlyList<EntityRecognizer> CreateGeneric(string language = "en", IReadOnlyList<string>? countries = null) =>
    [
        new CreditCardRecognizer(supportedLanguage: language),
        new EmailRecognizer(supportedLanguage: language),
        new IbanRecognizer(supportedLanguage: language),
        new CryptoRecognizer(supportedLanguage: language),
        new IpRecognizer(supportedLanguage: language),
        new UrlRecognizer(supportedLanguage: language),
        new MacAddressRecognizer(supportedLanguage: language),
        new PhoneRecognizer(
            supportedLanguage: language,
            supportedRegions: [.. PhoneRecognizer.DefaultRegions, .. (countries ?? []).Select(CanonicalCountry)]),
    ];

    /// <summary>The country codes that have a recognizer pack (see <see cref="PiiCountries"/>).</summary>
    public static IReadOnlyList<string> SupportedCountries { get; } =
        [PiiCountries.Us, PiiCountries.Uk, PiiCountries.De, PiiCountries.In, PiiCountries.It, PiiCountries.Es, PiiCountries.Nl];

    // maps aliases to a single canonical pack code so a pack is never selected twice. An unknown
    // code is an error, not an empty pack: "germany" or "DEU" would otherwise switch a country's
    // recognizers off without a word.
    private static string CanonicalCountry(string country)
    {
        if (country is null)
        {
            throw new ArgumentException("A country code must not be null.", nameof(country));
        }

        var code = country.ToLowerInvariant();
        if (code == "gb")
        {
            return PiiCountries.Uk;
        }

        if (!SupportedCountries.Contains(code, StringComparer.Ordinal))
        {
            throw new ArgumentException(
                $"Unknown country code '{country}'. Supported codes: {string.Join(", ", SupportedCountries)} (and gb for uk).",
                nameof(country));
        }

        return code;
    }

    /// <summary>
    /// Creates the recognizer pack for a single country (by ISO 3166-1 alpha-2 code,
    /// case-insensitive).
    /// </summary>
    /// <exception cref="ArgumentException">The code is null or not one of <see cref="SupportedCountries"/>.</exception>
    public static IReadOnlyList<EntityRecognizer> CreateForCountry(string country, string language = "en") =>
        CanonicalCountry(country) switch
        {
            PiiCountries.Us =>
            [
                new UsSsnRecognizer(supportedLanguage: language),
                new UsItinRecognizer(supportedLanguage: language),
                new AbaRoutingRecognizer(supportedLanguage: language),
                new UsBankRecognizer(supportedLanguage: language),
                new UsDriverLicenseRecognizer(supportedLanguage: language),
                new UsPassportRecognizer(supportedLanguage: language),
                new UsNpiRecognizer(supportedLanguage: language),
                new UsMbiRecognizer(supportedLanguage: language),
                new MedicalLicenseRecognizer(supportedLanguage: language),
            ],
            PiiCountries.Uk =>
            [
                new UkNinoRecognizer(supportedLanguage: language),
                new UkNhsRecognizer(supportedLanguage: language),
                new UkPostcodeRecognizer(supportedLanguage: language),
                new UkPassportRecognizer(supportedLanguage: language),
                new UkDrivingLicenceRecognizer(supportedLanguage: language),
                new UkVehicleRegistrationRecognizer(supportedLanguage: language),
            ],
            PiiCountries.De =>
            [
                new DeIdDocumentRecognizer(supportedLanguage: language),
                new DeTaxIdRecognizer(supportedLanguage: language),
                new DePlzRecognizer(supportedLanguage: language),
                new DeSocialSecurityRecognizer(supportedLanguage: language),
                new DeVatIdRecognizer(supportedLanguage: language),
                new DeFuehrerscheinRecognizer(supportedLanguage: language),
                new DeKfzRecognizer(supportedLanguage: language),
                new DeTaxNumberRecognizer(supportedLanguage: language),
                new DeHandelsregisterRecognizer(supportedLanguage: language),
            ],
            PiiCountries.In =>
            [
                new InAadhaarRecognizer(supportedLanguage: language),
                new InPanRecognizer(supportedLanguage: language),
                new InGstinRecognizer(supportedLanguage: language),
                new InPassportRecognizer(supportedLanguage: language),
                new InVoterRecognizer(supportedLanguage: language),
                new InVehicleRegistrationRecognizer(supportedLanguage: language),
            ],
            PiiCountries.It =>
            [
                new ItFiscalCodeRecognizer(supportedLanguage: language),
                new ItVatCodeRecognizer(supportedLanguage: language),
                new ItDriverLicenseRecognizer(supportedLanguage: language),
                new ItIdentityCardRecognizer(supportedLanguage: language),
                new ItPassportRecognizer(supportedLanguage: language),
            ],
            PiiCountries.Es =>
            [
                new EsNifRecognizer(supportedLanguage: language),
                new EsNieRecognizer(supportedLanguage: language),
                new EsPassportRecognizer(supportedLanguage: language),
            ],
            PiiCountries.Nl =>
            [
                new NlPostcodeRecognizer(supportedLanguage: language),
                new NlBsnRecognizer(supportedLanguage: language),
                new NlPassportRecognizer(supportedLanguage: language),
            ],
            var code => throw new InvalidOperationException($"No recognizer pack is wired up for supported country '{code}'."),
        };
}
