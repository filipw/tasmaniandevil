namespace TasmanianDevil.Analyzer.Context;

/// <summary>How recognizer context words are matched against the normalized surrounding tokens.</summary>
public enum ContextMatchingMode
{
    /// <summary>Match a context word when it appears as a substring of a surrounding token (default).</summary>
    Substring,

    /// <summary>Match a context word only when it equals a surrounding token exactly.</summary>
    WholeWord,
}

/// <summary>
/// A context-aware enhancer that boosts a result's score when normalized (stemmed) keywords near the
/// match correspond to the recognizer's context words. It improves on plain surface-form matching by
/// normalizing both the surrounding tokens and the recognizer context words through an
/// <see cref="ITokenNormalizer"/>, and by filtering out stop words and punctuation. This is an offline
/// approximation of dictionary-lemma context matching, not a bit-exact equivalent.
/// </summary>
public sealed class LemmaContextAwareEnhancer : IContextAwareEnhancer
{
    private readonly double _contextSimilarityFactor;
    private readonly double _minScoreWithContextSimilarity;
    private readonly int _contextPrefixCount;
    private readonly int _contextSuffixCount;
    private readonly ContextMatchingMode _contextMatchingMode;
    private readonly ITokenNormalizer _normalizer;

    /// <summary>Initializes a new instance of the <see cref="LemmaContextAwareEnhancer"/> class.</summary>
    /// <param name="contextSimilarityFactor">Score increment applied on a context hit.</param>
    /// <param name="minScoreWithContextSimilarity">Floor a boosted score is raised to.</param>
    /// <param name="contextPrefixCount">Number of preceding keyword tokens inspected.</param>
    /// <param name="contextSuffixCount">Number of following keyword tokens inspected.</param>
    /// <param name="contextMatchingMode">Substring (default) or whole-word matching.</param>
    /// <param name="normalizer">Token normalizer. Defaults to <see cref="EnglishTokenNormalizer"/>.</param>
    public LemmaContextAwareEnhancer(
        double contextSimilarityFactor = 0.35,
        double minScoreWithContextSimilarity = 0.4,
        int contextPrefixCount = 5,
        int contextSuffixCount = 0,
        ContextMatchingMode contextMatchingMode = ContextMatchingMode.Substring,
        ITokenNormalizer? normalizer = null)
    {
        _contextSimilarityFactor = contextSimilarityFactor;
        _minScoreWithContextSimilarity = minScoreWithContextSimilarity;
        _contextPrefixCount = contextPrefixCount;
        _contextSuffixCount = contextSuffixCount;
        _contextMatchingMode = contextMatchingMode;
        _normalizer = normalizer ?? EnglishTokenNormalizer.Instance;
    }

    /// <inheritdoc />
    public IReadOnlyList<RecognizerResult> EnhanceUsingContext(
        string text,
        IReadOnlyList<RecognizerResult> rawResults,
        IReadOnlyList<EntityRecognizer> recognizers,
        IReadOnlyList<string>? externalContext = null)
    {
        // the same recognizer instance may legitimately appear twice in a registry; ToDictionary
        // would throw on the duplicate Id, so build the lookup tolerantly
        var recognizerById = new Dictionary<string, EntityRecognizer>(StringComparer.Ordinal);
        foreach (var recognizer in recognizers)
        {
            recognizerById[recognizer.Id] = recognizer;
        }

        // tokenizing and stemming the whole text is the dominant cost of a call; skip it entirely
        // when no result could be boosted anyway
        if (rawResults.Count == 0 || !recognizers.Any(r => r.Context is { Count: > 0 }))
        {
            return rawResults;
        }

        // normalized per word, the same way recognizer context entries are, so a multi-word external
        // entry ("driving licence") lines up with a multi-word recognizer entry
        var external = externalContext?.Select(NormalizePhrase).ToList() ?? [];

        var tokens = BuildTokens(text);

        // stemming a recognizer's context list is per recognizer, not per result
        var normalizedContext = new Dictionary<string, string[]>(StringComparer.Ordinal);

        foreach (var result in rawResults)
        {
            if (result.RecognitionMetadata is null ||
                !result.RecognitionMetadata.TryGetValue(RecognizerResult.RecognizerIdentifierKey, out var idObj) ||
                idObj is not string id ||
                !recognizerById.TryGetValue(id, out var recognizer))
            {
                continue;
            }

            if (recognizer.Context is null || recognizer.Context.Count == 0)
            {
                continue;
            }

            if (result.RecognitionMetadata.TryGetValue(RecognizerResult.IsScoreEnhancedByContextKey, out var flag) && flag is true)
            {
                continue;
            }

            var surrounding = ExtractSurroundingWords(tokens, result.Start, result.End);
            surrounding.AddRange(external);

            if (!normalizedContext.TryGetValue(recognizer.Id, out var contextStems))
            {
                contextStems = recognizer.Context.Select(NormalizePhrase).ToArray();
                normalizedContext[recognizer.Id] = contextStems;
            }

            var supportiveWord = FindSupportiveWord(surrounding, recognizer.Context, contextStems);
            if (supportiveWord is not null)
            {
                result.Score += _contextSimilarityFactor;
                result.Score = Math.Max(result.Score, _minScoreWithContextSimilarity);
                result.Score = Math.Min(result.Score, EntityRecognizer.MaxScore);
                result.RecognitionMetadata[RecognizerResult.IsScoreEnhancedByContextKey] = true;
                result.AnalysisExplanation?.SetSupportiveContextWord(supportiveWord);
                result.AnalysisExplanation?.SetImprovedScore(result.Score);
            }
        }

        return rawResults;
    }

    // normalizes each whitespace-separated part separately, so a multi-word entry lines up with the
    // token n-grams in ExtractSurroundingWords (which are built from individually normalized tokens)
    private string NormalizePhrase(string phrase)
    {
        if (!phrase.Contains(' ', StringComparison.Ordinal))
        {
            return _normalizer.Normalize(phrase.Trim());
        }

        var parts = phrase.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return string.Join(' ', parts.Select(_normalizer.Normalize));
    }

    private List<Token> BuildTokens(string text)
    {
        var raw = _normalizer.Tokenize(text);
        var tokens = new List<Token>(raw.Count);
        foreach (var (token, start, end) in raw)
        {
            var isKeyword = !_normalizer.IsPunctuation(token) && !_normalizer.IsStopWord(token);
            tokens.Add(new Token(_normalizer.Normalize(token), start, end, isKeyword));
        }

        return tokens;
    }

    private List<string> ExtractSurroundingWords(List<Token> tokens, int matchStart, int matchEnd)
    {
        if (tokens.Count == 0)
        {
            return [];
        }

        // tokens are in text order, so both lookups are binary searches: with thousands of
        // detections a linear scan per result made the whole pass quadratic

        // first token whose span reaches past matchStart
        var index = FirstIndex(tokens, 0, matchStart, static (token, value) => value < token.End);
        if (index == tokens.Count)
        {
            index = tokens.Count - 1;
        }

        // first token that starts at or after the entity's end - a multi-token entity
        // (e.g. "123-45-6789") must not spend the suffix budget on its own tokens
        var afterIndex = FirstIndex(tokens, index, matchEnd, static (token, value) => token.Start >= value);

        var words = new HashSet<string>(StringComparer.Ordinal);

        // collect up to prefixCount keyword tokens backward (the entity token counts, hence + 1)
        CollectKeywords(tokens, index, _contextPrefixCount + 1, isBackward: true, words);

        // collect up to suffixCount keyword tokens forward, starting past the entity
        if (_contextSuffixCount > 0 && afterIndex < tokens.Count)
        {
            CollectKeywords(tokens, afterIndex, _contextSuffixCount, isBackward: false, words);
        }

        // multi-word context entries ("mac address", "driving licence") can never equal a single
        // token, so also offer the adjacent token n-grams for matching
        AddPhrases(tokens, index, afterIndex, words);

        return words.ToList();
    }

    // joins runs of up to MaxPhraseTokens adjacent tokens around the entity, so a context entry
    // spanning several words has something to match against
    private void AddPhrases(List<Token> tokens, int index, int afterIndex, HashSet<string> sink)
    {
        var from = Math.Max(0, index - (_contextPrefixCount + 1));
        var to = Math.Min(tokens.Count, afterIndex + _contextSuffixCount);

        for (var i = from; i < to; i++)
        {
            var phrase = tokens[i].Normalized;
            for (var n = 1; n < MaxPhraseTokens && i + n < to; n++)
            {
                phrase = $"{phrase} {tokens[i + n].Normalized}";
                sink.Add(phrase);
            }
        }
    }

    private static void CollectKeywords(List<Token> tokens, int index, int count, bool isBackward, HashSet<string> sink)
    {
        var i = index;
        var remaining = count;
        while (i >= 0 && i < tokens.Count && remaining > 0)
        {
            if (tokens[i].IsKeyword)
            {
                sink.Add(tokens[i].Normalized);
                remaining--;
            }

            i = isBackward ? i - 1 : i + 1;
        }
    }

    // first index in [from, tokens.Count) for which the monotone predicate holds, or tokens.Count
    private static int FirstIndex(List<Token> tokens, int from, int value, Func<Token, int, bool> predicate)
    {
        var lo = from;
        var hi = tokens.Count;
        while (lo < hi)
        {
            var mid = (lo + hi) >>> 1;
            if (predicate(tokens[mid], value))
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }

        return lo;
    }

    private string? FindSupportiveWord(
        IReadOnlyCollection<string> surroundingWords,
        IReadOnlyList<string> recognizerContext,
        string[] normalizedRecognizerContext)
    {
        for (var c = 0; c < recognizerContext.Count; c++)
        {
            var contextWord = recognizerContext[c];
            var normalizedContext = normalizedRecognizerContext[c];
            foreach (var word in surroundingWords)
            {
                var matched = _contextMatchingMode == ContextMatchingMode.WholeWord
                    ? string.Equals(word, normalizedContext, StringComparison.Ordinal)
                    : word.Contains(normalizedContext, StringComparison.Ordinal);

                if (matched)
                {
                    return contextWord;
                }
            }
        }

        return null;
    }

    // longest multi-word context entry the built-in recognizers use is three tokens
    // ("deutsche rentenversicherung", "bundeszentralamt fur steuern")
    private const int MaxPhraseTokens = 4;

    private readonly record struct Token(string Normalized, int Start, int End, bool IsKeyword);
}
