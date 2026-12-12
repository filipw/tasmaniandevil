namespace TasmanianDevil.Analyzer.Context;

/// <summary>How a recognizer's context words are matched against the words around a detection.</summary>
public enum ContextMatchingMode
{
    /// <summary>
    /// A context word matches a surrounding word that is the same word (compared by normalized form,
    /// so inflections match), and a context word of at least
    /// <see cref="LemmaContextAwareEnhancer.MinCompoundContextLength"/> characters also matches inside
    /// a longer word - <c>nummer</c> in <c>Steuernummer</c>, <c>passport</c> in <c>passportnumber</c>.
    /// Shorter context words (<c>us</c>, <c>pan</c>, <c>ip</c>) only ever match a whole word, so they
    /// are not found inside <c>customer</c>, <c>company</c> or <c>shipping</c>. This is the default.
    /// </summary>
    Compound,

    /// <summary>A context word matches only a surrounding word that is the same word.</summary>
    WholeWord,
}

/// <summary>
/// A context-aware enhancer that boosts a result's score when one of the recognizer's context words
/// occurs near the match. The text, the recognizer's context entries and any caller-supplied context
/// are all split into words and normalized by the same <see cref="ITokenNormalizer"/>, so an entry
/// written with punctuation (<c>st.-nr</c>, <c>passport#</c>) or as several words
/// (<c>date of birth</c>) matches the same sequence of words in the text. This is an offline
/// approximation of dictionary-lemma context matching, not a bit-exact equivalent.
/// </summary>
public sealed class LemmaContextAwareEnhancer : IContextAwareEnhancer
{
    /// <summary>
    /// The length from which a context word is also looked for inside longer words in
    /// <see cref="ContextMatchingMode.Compound"/> mode.
    /// </summary>
    public const int MinCompoundContextLength = 5;

    private readonly double _contextSimilarityFactor;
    private readonly double _minScoreWithContextSimilarity;
    private readonly int _contextPrefixCount;
    private readonly int _contextSuffixCount;
    private readonly ContextMatchingMode _contextMatchingMode;
    private readonly ITokenNormalizer _normalizer;

    /// <summary>Initializes a new instance of the <see cref="LemmaContextAwareEnhancer"/> class.</summary>
    /// <param name="contextSimilarityFactor">Score increment applied on a context hit.</param>
    /// <param name="minScoreWithContextSimilarity">Floor a boosted score is raised to.</param>
    /// <param name="contextPrefixCount">Number of words (stop words not counted) inspected before the match.</param>
    /// <param name="contextSuffixCount">Number of words (stop words not counted) inspected after the match.</param>
    /// <param name="contextMatchingMode">How a context word is compared with a surrounding word.</param>
    /// <param name="normalizer">Token normalizer. Defaults to <see cref="EnglishTokenNormalizer"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">A score is not a number between 0 and 1, or a count is negative.</exception>
    public LemmaContextAwareEnhancer(
        double contextSimilarityFactor = 0.35,
        double minScoreWithContextSimilarity = 0.4,
        int contextPrefixCount = 5,
        int contextSuffixCount = 0,
        ContextMatchingMode contextMatchingMode = ContextMatchingMode.Compound,
        ITokenNormalizer? normalizer = null)
    {
        // "!(x >= 0 && x <= 1)" also rejects NaN, which every comparison below would silently pass
        if (!(contextSimilarityFactor >= 0 && contextSimilarityFactor <= 1))
        {
            throw new ArgumentOutOfRangeException(nameof(contextSimilarityFactor), "Must be between 0 and 1.");
        }

        if (!(minScoreWithContextSimilarity >= 0 && minScoreWithContextSimilarity <= 1))
        {
            throw new ArgumentOutOfRangeException(nameof(minScoreWithContextSimilarity), "Must be between 0 and 1.");
        }

        ArgumentOutOfRangeException.ThrowIfNegative(contextPrefixCount);
        ArgumentOutOfRangeException.ThrowIfNegative(contextSuffixCount);
        if (!Enum.IsDefined(contextMatchingMode))
        {
            throw new ArgumentOutOfRangeException(nameof(contextMatchingMode));
        }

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
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(rawResults);
        ArgumentNullException.ThrowIfNull(recognizers);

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

        // caller-supplied context (a JSON key, a CSV header) is not positioned in the text: each
        // entry is a run of words of its own that any context entry may match
        var external = new List<Word[]>();
        if (externalContext is not null)
        {
            foreach (var entry in externalContext)
            {
                if (entry is not null && ToWords(entry) is { Length: > 0 } words)
                {
                    external.Add(words);
                }
            }
        }

        var tokens = BuildTokens(text);

        // splitting and stemming a recognizer's context list is per recognizer, not per result
        var contextByRecognizer = new Dictionary<string, ContextEntry[]>(StringComparer.Ordinal);
        var window = new List<Word>();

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

            if (!contextByRecognizer.TryGetValue(recognizer.Id, out var entries))
            {
                entries = BuildContext(recognizer.Context);
                contextByRecognizer[recognizer.Id] = entries;
            }

            var supportiveWord = FindSupportiveWord(entries, text, tokens, result.Start, result.End, external, window);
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

    private ContextEntry[] BuildContext(IReadOnlyList<string> context)
    {
        var entries = new List<ContextEntry>(context.Count);
        foreach (var entry in context)
        {
            // an entry with no word in it ("#") can never match; it is not an error worth failing
            // every analysis for
            if (entry is null || ToWords(entry) is not { Length: > 0 } words)
            {
                continue;
            }

            entries.Add(new ContextEntry(entry, words));

            // an entry written with inner capitals ("IdNr") is the words "id nr", and also the one
            // word "idnr" that a text in another letter case consists of
            if (words.Length > 1 && words[0].Joined is { } joined && Array.TrueForAll(words, w => ReferenceEquals(w.Joined, joined)))
            {
                entries.Add(new ContextEntry(entry, [ToWord(joined)]));
            }
        }

        return [.. entries];
    }

    private Word[] ToWords(string phrase)
    {
        var tokens = BuildTokens(phrase);
        var words = new Word[tokens.Count];
        for (var i = 0; i < tokens.Count; i++)
        {
            words[i] = tokens[i].Word;
        }

        return words;
    }

    private Word ToWord(string token) =>
        new(_normalizer.Fold(token), _normalizer.Normalize(token), !_normalizer.IsStopWord(token), Joined: null);

    private List<Token> BuildTokens(string text)
    {
        var raw = _normalizer.Tokenize(text);
        var tokens = new List<Token>(raw.Count);
        foreach (var (token, start, end) in raw)
        {
            tokens.Add(new Token(ToWord(token), start, end, start, end));
        }

        // words that touch ("Id" and "Nr" of "IdNr") were one written word, split at a change of
        // letter case. Each keeps the whole as well, so that a context entry can match either the
        // parts ("ssn" in "customerSsn") or the whole ("idnr" in "IdNr").
        for (var first = 0; first < tokens.Count;)
        {
            var last = first;
            while (last + 1 < tokens.Count && tokens[last + 1].Start == tokens[last].End)
            {
                last++;
            }

            if (last > first)
            {
                var runStart = tokens[first].Start;
                var runEnd = tokens[last].End;
                var joined = _normalizer.Fold(text[runStart..runEnd]);
                for (var i = first; i <= last; i++)
                {
                    tokens[i] = tokens[i] with { Word = tokens[i].Word with { Joined = joined }, RunStart = runStart, RunEnd = runEnd };
                }
            }

            first = last + 1;
        }

        return tokens;
    }

    private string? FindSupportiveWord(
        ContextEntry[] entries,
        string text,
        List<Token> tokens,
        int matchStart,
        int matchEnd,
        List<Word[]> external,
        List<Word> window)
    {
        // the words before the match, then (separately, so no phrase is read across the match) the
        // words after it. Only text outside the match counts: a detection must not vouch for itself.
        CollectBefore(text, tokens, matchStart, window);
        if (FindIn(entries, window) is { } before)
        {
            return before;
        }

        if (_contextSuffixCount > 0)
        {
            CollectAfter(text, tokens, matchEnd, window);
            if (FindIn(entries, window) is { } after)
            {
                return after;
            }
        }

        foreach (var words in external)
        {
            if (FindIn(entries, words) is { } found)
            {
                return found;
            }
        }

        return null;
    }

    // the last _contextPrefixCount keyword tokens that end at or before the match, with any stop
    // words between them, in text order
    private void CollectBefore(string text, List<Token> tokens, int matchStart, List<Word> window)
    {
        window.Clear();
        if (_contextPrefixCount == 0)
        {
            return;
        }

        // first token that reaches past the start of the match; tokens are in text order, so this is
        // a binary search - with thousands of detections a scan per result made the pass quadratic
        var index = FirstIndex(tokens, matchStart, static (token, value) => token.End > value);
        var remaining = _contextPrefixCount;

        // a token the match begins inside of ("ssn856456789") contributes the part before the match
        if (index < tokens.Count && tokens[index].Start < matchStart)
        {
            var head = ToWord(text[tokens[index].Start..matchStart]);
            window.Add(head);
            if (head.IsKeyword)
            {
                remaining--;
            }
        }

        for (var i = index - 1; i >= 0 && remaining > 0; i--)
        {
            // a written word that runs on into the match must not lend the match's own text
            window.Add(tokens[i].RunEnd <= matchStart ? tokens[i].Word : tokens[i].Word with { Joined = null });
            if (tokens[i].Word.IsKeyword)
            {
                remaining--;
            }
        }

        window.Reverse();
    }

    private void CollectAfter(string text, List<Token> tokens, int matchEnd, List<Word> window)
    {
        window.Clear();

        // first token that ends after the match
        var index = FirstIndex(tokens, matchEnd, static (token, value) => token.End > value);
        var remaining = _contextSuffixCount;

        if (index < tokens.Count && tokens[index].Start < matchEnd)
        {
            var tail = ToWord(text[matchEnd..tokens[index].End]);
            window.Add(tail);
            if (tail.IsKeyword)
            {
                remaining--;
            }

            index++;
        }

        for (var i = index; i < tokens.Count && remaining > 0; i++)
        {
            window.Add(tokens[i].RunStart >= matchEnd ? tokens[i].Word : tokens[i].Word with { Joined = null });
            if (tokens[i].Word.IsKeyword)
            {
                remaining--;
            }
        }
    }

    private string? FindIn(ContextEntry[] entries, IReadOnlyList<Word> words)
    {
        if (words.Count == 0)
        {
            return null;
        }

        foreach (var entry in entries)
        {
            if (Occurs(entry.Words, words))
            {
                return entry.Text;
            }
        }

        return null;
    }

    // does the entry's sequence of words occur as consecutive words?
    private bool Occurs(Word[] entry, IReadOnlyList<Word> words)
    {
        if (entry.Length == 1)
        {
            // a single stop word never anchors a match on its own ("no" from "passport no")
            foreach (var word in words)
            {
                if (word.IsKeyword && SameWord(entry[0], word))
                {
                    return true;
                }
            }

            return false;
        }

        for (var at = 0; at + entry.Length <= words.Count; at++)
        {
            var all = true;
            for (var k = 0; k < entry.Length && all; k++)
            {
                all = SameWord(entry[k], words[at + k]);
            }

            if (all)
            {
                return true;
            }
        }

        return false;
    }

    private bool SameWord(Word entry, Word word)
    {
        if (string.Equals(entry.Normalized, word.Normalized, StringComparison.Ordinal) ||
            string.Equals(entry.Folded, word.Folded, StringComparison.Ordinal))
        {
            return true;
        }

        // the written word this one is a part of ("idnr" for the "Id" of "IdNr")
        if (word.Joined is not null && string.Equals(entry.Folded, word.Joined, StringComparison.Ordinal))
        {
            return true;
        }

        // the unstemmed forms are compared here: a stem ("ident" for "identity") is both too short
        // to be safe inside other words and not reliably a substring of the compound's own stem
        return _contextMatchingMode == ContextMatchingMode.Compound &&
            entry.Folded.Length >= MinCompoundContextLength &&
            (word.Joined ?? word.Folded).Contains(entry.Folded, StringComparison.Ordinal);
    }

    // first index for which the monotone predicate holds, or tokens.Count
    private static int FirstIndex(List<Token> tokens, int value, Func<Token, int, bool> predicate)
    {
        var lo = 0;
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

    // Joined: the folded form of the whole written word when this is one part of it, otherwise null
    private readonly record struct Word(string Folded, string Normalized, bool IsKeyword, string? Joined);

    private readonly record struct Token(Word Word, int Start, int End, int RunStart, int RunEnd);

    private sealed record ContextEntry(string Text, Word[] Words);
}
