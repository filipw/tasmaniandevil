using System.Globalization;
using System.Text;

namespace TasmanianDevil.Analyzer.Context;

/// <summary>
/// Default offline <see cref="ITokenNormalizer"/>. Splits text into words, lowercases them, removes
/// diacritics and compatibility forms (so <c>Führerschein</c> matches however it is encoded and
/// <c>STRASSE</c> matches <c>straße</c>), Porter-stems them, and recognizes a built-in English
/// stop-word list. This is a dependency-free approximation of dictionary lemmatization, not a
/// bit-exact match for it.
/// </summary>
public sealed class EnglishTokenNormalizer : ITokenNormalizer
{
    /// <summary>A shared, immutable instance.</summary>
    public static readonly EnglishTokenNormalizer Instance = new();

    private static readonly HashSet<string> StopWords = new(StringComparer.Ordinal)
    {
        "a", "about", "above", "after", "again", "against", "all", "am", "an", "and", "any", "are",
        "aren't", "as", "at", "be", "because", "been", "before", "being", "below", "between", "both",
        "but", "by", "can", "can't", "cannot", "could", "couldn't", "did", "didn't", "do", "does",
        "doesn't", "doing", "don't", "down", "during", "each", "few", "for", "from", "further", "had",
        "hadn't", "has", "hasn't", "have", "haven't", "having", "he", "her", "here", "hers", "herself",
        "him", "himself", "his", "how", "i", "if", "in", "into", "is", "isn't", "it", "its", "itself",
        "let's", "me", "more", "most", "must", "my", "myself", "no", "nor", "not", "of", "off", "on",
        "once", "only", "or", "other", "ought", "our", "ours", "ourselves", "out", "over", "own",
        "same", "shall", "she", "should", "shouldn't", "so", "some", "such", "than", "that", "the",
        "their", "theirs", "them", "themselves", "then", "there", "these", "they", "this", "those",
        "through", "to", "too", "under", "until", "up", "very", "was", "wasn't", "we", "were",
        "weren't", "what", "when", "where", "which", "while", "who", "whom", "why", "will", "with",
        "won't", "would", "wouldn't", "you", "your", "yours", "yourself", "yourselves",
    };

    /// <summary>
    /// Splits <paramref name="text"/> into words: runs of letters, combining marks and digits. An
    /// apostrophe between two letters stays inside the word (<c>don't</c>); every other character,
    /// the underscore included, separates words, and so does a lowercase letter followed by an
    /// uppercase one - <c>customer_ssn</c>, <c>customerSsn</c> and <c>customer-ssn</c> all yield
    /// <c>customer</c> and <c>ssn</c>.
    /// </summary>
    public IReadOnlyList<(string Token, int Start, int End)> Tokenize(string text)
    {
        ArgumentNullException.ThrowIfNull(text);

        var tokens = new List<(string, int, int)>();
        var start = -1;
        var previousIsLower = false;

        var i = 0;
        while (i < text.Length)
        {
            var length = char.IsSurrogatePair(text, i) ? 2 : 1;
            var category = char.GetUnicodeCategory(text, i);

            var isWordChar = IsWordCategory(category) ||
                (start >= 0 && IsApostrophe(text[i]) && IsLetterAt(text, i - 1) && IsLetterAt(text, i + 1));

            if (!isWordChar)
            {
                Flush(text, tokens, ref start, i);
                previousIsLower = false;
            }
            else
            {
                // camelCase boundary
                if (start >= 0 && previousIsLower && category == UnicodeCategory.UppercaseLetter)
                {
                    Flush(text, tokens, ref start, i);
                }

                if (start < 0)
                {
                    start = i;
                }

                previousIsLower = category == UnicodeCategory.LowercaseLetter;
            }

            i += length;
        }

        Flush(text, tokens, ref start, text.Length);
        return tokens;
    }

    /// <inheritdoc />
    public string Normalize(string token)
    {
        var folded = Fold(token);
        if (folded.Length == 0 || !ContainsLetter(folded))
        {
            return folded;
        }

        return PorterStemmer.Stem(folded);
    }

    /// <inheritdoc />
    public bool IsStopWord(string token) => StopWords.Contains(token.ToLowerInvariant().Replace('’', '\''));

    private static void Flush(string text, List<(string, int, int)> tokens, ref int start, int end)
    {
        if (start >= 0)
        {
            tokens.Add((text[start..end], start, end));
            start = -1;
        }
    }

    private static bool IsWordCategory(UnicodeCategory category) => category is
        UnicodeCategory.UppercaseLetter or UnicodeCategory.LowercaseLetter or UnicodeCategory.TitlecaseLetter or
        UnicodeCategory.ModifierLetter or UnicodeCategory.OtherLetter or
        UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark or
        UnicodeCategory.DecimalDigitNumber;

    private static bool IsApostrophe(char c) => c is '\'' or '’';

    private static bool IsLetterAt(string text, int index) =>
        index >= 0 && index < text.Length && char.IsLetter(text[index]);

    /// <summary>
    /// Lowercases <paramref name="token"/> and removes diacritics and compatibility forms.
    /// Decomposition splits a precomposed letter into base and combining mark (so NFC and NFD input
    /// agree) and maps fullwidth and ligature forms to their plain letters; the marks are then
    /// dropped, and <c>ß</c> becomes <c>ss</c>.
    /// </summary>
    public string Fold(string token)
    {
        ArgumentNullException.ThrowIfNull(token);

        var lowered = token.ToLowerInvariant();
        if (Ascii.IsValid(lowered))
        {
            return lowered;
        }

        var decomposed = lowered.Normalize(NormalizationForm.FormKD);
        var builder = new StringBuilder(decomposed.Length + 2);
        foreach (var c in decomposed)
        {
            switch (char.GetUnicodeCategory(c))
            {
                case UnicodeCategory.NonSpacingMark:
                case UnicodeCategory.SpacingCombiningMark:
                case UnicodeCategory.EnclosingMark:
                    break;
                default:
                    if (c == 'ß')
                    {
                        builder.Append("ss");
                    }
                    else
                    {
                        builder.Append(c == '’' ? '\'' : c);
                    }

                    break;
            }
        }

        // decomposition can surface capitals of its own (compatibility forms of uppercase letters)
        return builder.ToString().ToLowerInvariant();
    }

    private static bool ContainsLetter(string token)
    {
        foreach (var c in token)
        {
            if (char.IsLetter(c))
            {
                return true;
            }
        }

        return false;
    }
}
