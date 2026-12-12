using TasmanianDevil.Analyzer;
using PhoneNumbers;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes phone numbers using libphonenumber. A number in international format
/// (<c>+48 22 123 45 67</c>) is recognized whatever its country; a number in national format
/// (<c>(212) 555-0182</c>, <c>020 7946 0958</c>) is recognized when it is valid in one of the
/// recognizer's regions.
/// </summary>
/// <remarks>
/// A number written the way phone numbers are written - with a <c>+</c>, separators or brackets, or
/// with the leading <c>0</c> of a national format - is reported at the default threshold on its own.
/// A plain run of digits (<c>2125550182</c>) is also what a timestamp, an order number or an amount
/// looks like, and so many of those are valid numbers in some region that reporting them all would
/// turn most integers in a log line or a JSON document into phone numbers; such a run scores below
/// the threshold and is reported only when a word next to it, a JSON key, a CSV header or a record
/// key says it is a phone number.
/// </remarks>
public sealed class PhoneRecognizer : EntityRecognizer
{
    /// <summary>
    /// The fewest digits a phone number can have: no country's numbering plan has a shorter number.
    /// Shorter runs of digits are not handed to the library at all.
    /// </summary>
    internal const int MinDigits = 4;

    private const double Score = 0.4;

    // a plain run of digits: below the default threshold until context confirms it
    private const double BareDigitsScore = 0.2;

    // how far past a run of digits the text handed to the library extends, so that an extension
    // ("ext. 55", "extension: 1234") is seen together with its number
    private const int Tail = 32;

    private static readonly IReadOnlyList<string> DefaultContext =
        ["phone", "telephone", "tel", "cell", "cellphone", "mobile", "call", "fax", "sms", "whatsapp", "dial", "hotline", "msisdn"];

    private readonly PhoneNumberUtil.Leniency _leniency;
    private readonly PhoneNumberUtil _phoneUtil = PhoneNumberUtil.GetInstance();

    /// <summary>Initializes a new instance of the <see cref="PhoneRecognizer"/> class.</summary>
    /// <param name="supportedEntity">The entity type reported for a phone number.</param>
    /// <param name="supportedLanguage">The language this recognizer is registered for.</param>
    /// <param name="supportedRegions">
    /// The regions whose national number formats are recognized, as ISO 3166-1 alpha-2 codes in
    /// either case (<c>UK</c> is accepted for <c>GB</c>). Defaults to <see cref="DefaultRegions"/>.
    /// </param>
    /// <param name="leniency">How strictly a candidate is checked. Defaults to a valid number.</param>
    /// <exception cref="ArgumentException">
    /// <paramref name="supportedRegions"/> is empty, or contains a null entry or a code that is not a
    /// region libphonenumber knows.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="leniency"/> is not a defined value.</exception>
    public PhoneRecognizer(
        string supportedEntity = "PHONE_NUMBER",
        string supportedLanguage = "en",
        IReadOnlyList<string>? supportedRegions = null,
        PhoneNumberUtil.Leniency leniency = PhoneNumberUtil.Leniency.VALID)
        : base([supportedEntity], supportedLanguage: supportedLanguage, context: DefaultContext)
    {
        if (!Enum.IsDefined(leniency))
        {
            throw new ArgumentOutOfRangeException(nameof(leniency));
        }

        SupportedRegions = NormalizeRegions(supportedRegions ?? DefaultRegions, _phoneUtil);
        _leniency = leniency;
    }

    /// <summary>
    /// The regions whose national formats are recognized when none are given: US, GB, DE, FR, IL, IN,
    /// CA and BR.
    /// </summary>
    public static IReadOnlyList<string> DefaultRegions { get; } = ["US", "GB", "DE", "FR", "IL", "IN", "CA", "BR"];

    /// <summary>The regions whose national number formats this recognizer accepts (upper-case ISO codes).</summary>
    public IReadOnlyList<string> SupportedRegions { get; }

    /// <inheritdoc />
    public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities)
    {
        ArgumentNullException.ThrowIfNull(text);

        // like the pattern recognizers, match on folded text: any space is a space, any dash a hyphen
        var folded = MatchText.Fold(text);

        // the same number is usually valid in several regions; keep the first hit per span rather than
        // building (and then de-duplicating) one result per region
        var seen = new HashSet<(int Start, int End)>();
        var results = new List<RecognizerResult>();
        foreach (var (windowStart, windowEnd) in CandidateWindows(folded))
        {
            var window = windowStart == 0 && windowEnd == folded.Length ? folded : folded[windowStart..windowEnd];
            foreach (var region in SupportedRegions)
            {
                foreach (var match in _phoneUtil.FindNumbers(window, region, _leniency, long.MaxValue))
                {
                    var start = windowStart + match.Start;
                    var end = start + match.RawString.Length;
                    if (!seen.Add((start, end)))
                    {
                        continue;
                    }

                    var score = IsBareDigits(match.RawString) ? BareDigitsScore : Score;
                    results.Add(new RecognizerResult(
                        entityType: SupportedEntities[0],
                        start: start,
                        end: end,
                        score: score,
                        recognitionMetadata: new Dictionary<string, object>
                        {
                            [RecognizerResult.RecognizerNameKey] = Name,
                            [RecognizerResult.RecognizerIdentifierKey] = Id,
                        },
                        analysisExplanation: new AnalysisExplanation(
                            recognizer: nameof(PhoneRecognizer),
                            originalScore: score,
                            textualExplanation: $"Recognized as {region} region phone number, using PhoneRecognizer")));
                }
            }
        }

        return RemoveDuplicates(results);
    }

    // digits only, and not in the national format that starts with a 0 (which no integer does)
    private static bool IsBareDigits(string number)
    {
        if (number.Length == 0 || number[0] == '0')
        {
            return false;
        }

        foreach (var c in number)
        {
            if (!char.IsAsciiDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    // The parts of the text that can hold a phone number: each run of digits and phone punctuation
    // with at least MinDigits digits, plus one character before it and Tail characters after it for
    // the library's own checks on what surrounds a number. The library is slow on a candidate it
    // rejects (it throws and catches an exception for each, once per region), and in text such as
    // "1:1:1:..." or a hex dump every digit is a candidate, so only runs that can be a number are
    // handed to it. One pass, and the windows cover each character at most once.
    internal static List<(int Start, int End)> CandidateWindows(string text)
    {
        var windows = new List<(int Start, int End)>();
        var i = 0;
        while (i < text.Length)
        {
            if (!IsNumberChar(text[i]))
            {
                i++;
                continue;
            }

            // a plus sign only ever starts a number, so one that follows digits starts the next run
            var runStart = i;
            var digits = 0;
            for (; i < text.Length && IsNumberChar(text[i]) && !(text[i] == '+' && digits > 0); i++)
            {
                if (char.IsAsciiDigit(text[i]))
                {
                    digits++;
                }
            }

            if (digits < MinDigits)
            {
                continue;
            }

            var start = Math.Max(0, runStart - 1);
            var end = Math.Min(text.Length, i + Tail);

            // never end inside a later run: the library would see a shorter extension than is there
            while (end < text.Length && IsNumberChar(text[end - 1]) && IsNumberChar(text[end]) && text[end] != '+')
            {
                end++;
            }

            if (windows.Count > 0 && start <= windows[^1].End)
            {
                windows[^1] = (windows[^1].Start, Math.Max(windows[^1].End, end));
            }
            else
            {
                windows.Add((start, end));
            }
        }

        return windows;
    }

    // the characters libphonenumber allows inside a number: digits, a leading plus, and its
    // punctuation set (the text is already folded, so every digit, space and dash is the ASCII one)
    private static bool IsNumberChar(char c) =>
        char.IsAsciiDigit(c) ||
        c is ' ' or '-' or '+' or '(' or ')' or '[' or ']' or '.' or '/' or '~' or 'x' or 'X'
            or '\u00AD' or '\u200B' or '\u2060' or '\u30FC' or '\u2053' or '\u223C';

    private static List<string> NormalizeRegions(IReadOnlyList<string> supportedRegions, PhoneNumberUtil phoneUtil)
    {
        if (supportedRegions.Count == 0)
        {
            throw new ArgumentException("At least one region is required.", nameof(supportedRegions));
        }

        var known = phoneUtil.GetSupportedRegions();
        var normalized = new List<string>(supportedRegions.Count);
        foreach (var region in supportedRegions)
        {
            if (region is null)
            {
                throw new ArgumentException("A region code must not be null.", nameof(supportedRegions));
            }

            // the country packs call the United Kingdom "uk"; its ISO region code is GB
            var code = region.ToUpperInvariant();
            if (code == "UK")
            {
                code = "GB";
            }

            // the library reports no national number at all for a region it does not know, without
            // an error, so an unknown code has to be caught here
            if (!known.Contains(code))
            {
                throw new ArgumentException(
                    $"Unknown phone region '{region}'. Use an ISO 3166-1 alpha-2 country code such as US, GB or DE.",
                    nameof(supportedRegions));
            }

            if (!normalized.Contains(code))
            {
                normalized.Add(code);
            }
        }

        return normalized;
    }
}
