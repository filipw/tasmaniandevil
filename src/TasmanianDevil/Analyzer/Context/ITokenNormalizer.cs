namespace TasmanianDevil.Analyzer.Context;

/// <summary>
/// Splits text into words and produces the normalized (lowercased, folded, stemmed) forms that
/// <see cref="LemmaContextAwareEnhancer"/> compares context words by. The same normalizer is applied
/// to the analyzed text, to the recognizers' context entries and to caller-supplied context, so the
/// three always agree on what a word is. Implementations are offline and dependency-free so the
/// analyzer never reaches out for a model.
/// </summary>
public interface ITokenNormalizer
{
    /// <summary>
    /// Splits <paramref name="text"/> into its words, in text order, returning each word's surface
    /// form and its start (inclusive) and end (exclusive) offsets in <paramref name="text"/>.
    /// Whitespace and punctuation separate words and are not returned.
    /// </summary>
    IReadOnlyList<(string Token, int Start, int End)> Tokenize(string text);

    /// <summary>
    /// Returns the word lowercased and stripped of what does not distinguish it (diacritics,
    /// compatibility forms), but not stemmed. Used to find a context word inside a longer compound
    /// word, where a stem would not line up.
    /// </summary>
    string Fold(string token);

    /// <summary>
    /// Returns the normalized form two inflections of a word share (a stem or lemma of the folded
    /// word). Two words are the same context word when their normalized forms are equal.
    /// </summary>
    string Normalize(string token);

    /// <summary>
    /// Returns <c>true</c> if the word is a stop word: it does not count towards the number of words
    /// inspected around a match, though it can still be part of a multi-word context entry.
    /// </summary>
    bool IsStopWord(string token);
}
