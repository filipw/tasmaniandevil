using System.Globalization;
using System.Text.RegularExpressions;

namespace TasmanianDevil.Analyzer;

/// <summary>
/// A PII recognizer driven by regular expressions and/or deny-lists, with optional checksum-style
/// validation.
/// </summary>
public class PatternRecognizer : EntityRecognizer
{
    /// <summary>
    /// Default regex options: <c>DOTALL | MULTILINE | IGNORECASE | CULTUREINVARIANT</c>.
    /// <see cref="RegexOptions.CultureInvariant"/> is essential: without it
    /// <see cref="RegexOptions.IgnoreCase"/> folds case using <see cref="CultureInfo.CurrentCulture"/>,
    /// so the same text would yield different detections under e.g. a Turkish locale (where dotless
    /// <c>&#x131;</c> is equivalent to <c>I</c>).
    /// </summary>
    public const RegexOptions DefaultRegexOptions =
        RegexOptions.Singleline | RegexOptions.Multiline | RegexOptions.IgnoreCase |
        RegexOptions.CultureInvariant | RegexOptions.Compiled;

    /// <summary>
    /// Default per-pattern match timeout for inputs of up to <see cref="TimeoutScaleLength"/> characters.
    /// Longer inputs get a proportionally larger budget, so the timeout bounds super-linear matching
    /// (ReDoS) without failing on a document merely for being large.
    /// </summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(1);

    /// <summary>The input length, in characters, that one unit of match timeout covers.</summary>
    public const int TimeoutScaleLength = 250_000;

    private readonly RegexOptions _regexOptions;
    private readonly TimeSpan _timeout;

    /// <summary>Initializes a new instance of the <see cref="PatternRecognizer"/> class.</summary>
    public PatternRecognizer(
        string supportedEntity,
        string? name = null,
        string supportedLanguage = "en",
        IReadOnlyList<Pattern>? patterns = null,
        IReadOnlyList<string>? denyList = null,
        IReadOnlyList<string>? context = null,
        double denyListScore = 1.0,
        RegexOptions regexOptions = DefaultRegexOptions,
        TimeSpan? timeout = null,
        string? countryCode = null)
        : base([supportedEntity], name, supportedLanguage, context, countryCode)
    {
        if ((patterns is null || patterns.Count == 0) && (denyList is null || denyList.Count == 0))
        {
            throw new ArgumentException("Pattern recognizer should be initialized with patterns or with a deny list.");
        }

        if (patterns is not null && patterns.Contains(null!))
        {
            throw new ArgumentException("A pattern must not be null.", nameof(patterns));
        }

        if (denyList is not null && denyList.Any(string.IsNullOrEmpty))
        {
            // an empty entry would turn the deny list into a pattern that matches everywhere
            throw new ArgumentException("A deny-list entry must not be null or empty.", nameof(denyList));
        }

        if (!(denyListScore >= MinScore && denyListScore <= MaxScore))
        {
            throw new ArgumentOutOfRangeException(nameof(denyListScore), "Must be between 0 and 1.");
        }

        if (timeout is { } given && given <= TimeSpan.Zero && given != Regex.InfiniteMatchTimeout)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "Must be positive, or Regex.InfiniteMatchTimeout.");
        }

        _regexOptions = regexOptions;
        _timeout = timeout ?? DefaultTimeout;

        var allPatterns = new List<Pattern>(patterns ?? []);
        if (denyList is { Count: > 0 })
        {
            allPatterns.Add(DenyListToRegex(denyList, denyListScore));
            DenyList = denyList;
        }
        else
        {
            DenyList = [];
        }

        Patterns = allPatterns;
    }

    /// <summary>The entity type this recognizer detects.</summary>
    public string SupportedEntity => SupportedEntities[0];

    /// <summary>The patterns evaluated by this recognizer (deny-list compiled to a pattern is appended).</summary>
    public IReadOnlyList<Pattern> Patterns { get; }

    /// <summary>The configured deny-list words, if any.</summary>
    public IReadOnlyList<string> DenyList { get; }

    /// <inheritdoc />
    public override IReadOnlyList<RecognizerResult> Analyze(string text, IReadOnlyList<string> entities)
    {
        ArgumentNullException.ThrowIfNull(text);

        var results = new List<RecognizerResult>();
        if (Patterns.Count > 0)
        {
            results.AddRange(AnalyzePatterns(text));
        }

        return results;
    }

    /// <summary>
    /// Validate a matched string, e.g. via checksum. Return <c>true</c> to snap the score to
    /// <see cref="EntityRecognizer.MaxScore"/>, <c>false</c> to drop the match, or <c>null</c> when not applicable.
    /// </summary>
    public virtual bool? ValidateResult(string patternText) => null;

    /// <summary>
    /// Invalidate a matched string via pruning logic. Return <c>true</c> to drop the match,
    /// or <c>null</c> when not applicable.
    /// </summary>
    public virtual bool? InvalidateResult(string patternText) => null;

    /// <summary>
    /// Lets a recognizer narrow a regex match before it is validated, returning how many leading
    /// characters of <paramref name="matchText"/> form the entity. Patterns for variable-length
    /// identifiers are necessarily greedy and can run on into the text that follows (an IBAN swallowing
    /// the next word, a URL its trailing full stop); override this to cut the match back to the real
    /// value. Return the full length to keep the match as is (the default), or zero to discard it.
    /// </summary>
    protected virtual int RefineMatchLength(string matchText) => matchText.Length;

    /// <summary>
    /// When <c>true</c>, a candidate that is rejected (by <see cref="RefineMatchLength"/>,
    /// <see cref="ValidateResult"/> or <see cref="InvalidateResult"/>) does not consume its text: the
    /// search resumes one character after the candidate's start rather than after its end, so an
    /// entity that begins inside a rejected candidate ("3052 4111 1111 1111 1111": an invoice number
    /// followed by a card number) is still found. Only enable this for patterns whose match length is
    /// bounded - with an unbounded pattern, rescanning makes matching quadratic. Defaults to
    /// <c>false</c>.
    /// </summary>
    protected virtual bool RescanRejectedMatches => false;

    /// <summary>Builds an <see cref="AnalysisExplanation"/> for a regex match.</summary>
    protected AnalysisExplanation BuildRegexExplanation(string patternName, string pattern, double score, bool? validationResult) =>
        new(
            recognizer: Name,
            originalScore: score,
            patternName: patternName,
            pattern: pattern,
            validationResult: validationResult,
            textualExplanation: $"Detected by `{Name}` using pattern `{patternName}`");

    /// <summary>Runs every pattern over the text and returns the surviving results.</summary>
    /// <exception cref="RecognizerTimeoutException">
    /// A pattern exceeded its match timeout. Analysis fails rather than returning results that may be
    /// missing whatever the timed-out pattern would have found.
    /// </exception>
    protected IReadOnlyList<RecognizerResult> AnalyzePatterns(string text)
    {
        // match against folded digits and separators; offsets are unchanged, so results map onto the
        // original
        var matchText = MatchText.Fold(text);
        var timeout = ScaleTimeout(_timeout, matchText.Length);

        var results = new List<RecognizerResult>();
        foreach (var pattern in Patterns)
        {
            var regex = pattern.GetCompiled(_regexOptions, timeout);

            // Regex.Matches returns a lazy MatchCollection: no matching happens until the
            // collection is enumerated, so a RegexMatchTimeoutException surfaces from MoveNext
            // rather than from Matches itself. The enumeration must therefore be inside the try.
            try
            {
                CollectMatches(regex, pattern, matchText, results);
            }
            catch (RegexMatchTimeoutException)
            {
                // fail closed: results gathered so far cannot be trusted to be complete. The regex
                // exception is deliberately not chained - its Input property holds the analyzed text
                throw new RecognizerTimeoutException(Name, pattern.Name, timeout);
            }
        }

        return RemoveDuplicates(results);
    }

    // the budget grows in power-of-two steps so a pattern only ever needs a handful of compiled
    // variants, however varied the input sizes are
    private static TimeSpan ScaleTimeout(TimeSpan timeout, int textLength)
    {
        if (textLength <= TimeoutScaleLength || timeout <= TimeSpan.Zero)
        {
            return timeout;
        }

        var units = (uint)((textLength + TimeoutScaleLength - 1) / TimeoutScaleLength);
        return timeout * System.Numerics.BitOperations.RoundUpToPowerOf2(units);
    }

    private void CollectMatches(Regex regex, Pattern pattern, string text, List<RecognizerResult> results)
    {
        var match = regex.Match(text);
        while (match.Success)
        {
            // where to look for the next match; -1 continues after the whole of this one
            var resumeAt = -1;

            if (match.Length > 0)
            {
                var accepted = TryBuildResult(match, pattern, out var result);
                if (accepted)
                {
                    results.Add(result!);

                    // a trimmed match gave back its tail, which may hold the next entity
                    // ("<IBAN> <IBAN>": the greedy pattern ran from the first into the second)
                    if (result!.End < match.Index + match.Length)
                    {
                        resumeAt = result.End;
                    }
                }
                else if (RescanRejectedMatches)
                {
                    resumeAt = match.Index + 1;
                }
            }

            match = resumeAt < 0 ? match.NextMatch() : regex.Match(text, resumeAt);
        }
    }

    private bool TryBuildResult(Match match, Pattern pattern, out RecognizerResult? result)
    {
        result = null;

        var currentMatch = match.Value;
        var length = RefineMatchLength(currentMatch);
        if (length <= 0)
        {
            return false;
        }

        if (length < currentMatch.Length)
        {
            currentMatch = currentMatch[..length];
        }

        var score = pattern.Score;

        var validationResult = ValidateResult(currentMatch);
        var explanation = BuildRegexExplanation(pattern.Name, pattern.Regex, score, validationResult);

        result = new RecognizerResult(
            entityType: SupportedEntity,
            start: match.Index,
            end: match.Index + currentMatch.Length,
            score: score,
            recognitionMetadata: new Dictionary<string, object>
            {
                [RecognizerResult.RecognizerNameKey] = Name,
                [RecognizerResult.RecognizerIdentifierKey] = Id,
            },
            analysisExplanation: explanation);

        if (validationResult is not null)
        {
            result.Score = validationResult.Value ? MaxScore : MinScore;
        }

        if (InvalidateResult(currentMatch) is true)
        {
            result.Score = MinScore;
        }

        explanation.Score = result.Score;
        return result.Score > MinScore;
    }

    private static Pattern DenyListToRegex(IReadOnlyList<string> denyList, double denyListScore)
    {
        // matching runs on folded text, so the entries are folded the same way. Longest first: an
        // alternation takes the first branch that matches, so "John" listed before "John Smith"
        // would leave " Smith" behind.
        var escaped = denyList
            .Select(MatchText.Fold)
            .Distinct(StringComparer.Ordinal)
            .OrderByDescending(entry => entry.Length)
            .Select(Regex.Escape);
        var regex = @"(?:^|(?<=\W))(" + string.Join("|", escaped) + @")(?:(?=\W)|$)";
        return new Pattern("deny_list", regex, denyListScore);
    }
}
