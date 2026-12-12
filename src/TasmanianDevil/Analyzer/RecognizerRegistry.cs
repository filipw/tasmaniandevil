namespace TasmanianDevil.Analyzer;

/// <summary>
/// Holds the set of <see cref="EntityRecognizer"/>s available to an <see cref="AnalyzerEngine"/> and
/// selects the relevant ones per request.
/// </summary>
public sealed class RecognizerRegistry
{
    private readonly List<EntityRecognizer> _recognizers;

    /// <summary>Initializes a new instance of the <see cref="RecognizerRegistry"/> class.</summary>
    /// <exception cref="ArgumentException">A recognizer in <paramref name="recognizers"/> is null.</exception>
    public RecognizerRegistry(IEnumerable<EntityRecognizer>? recognizers = null)
    {
        _recognizers = recognizers?.ToList() ?? [];
        if (_recognizers.Contains(null!))
        {
            throw new ArgumentException("A recognizer must not be null.", nameof(recognizers));
        }
    }

    /// <summary>All registered recognizers.</summary>
    public IReadOnlyList<EntityRecognizer> Recognizers => _recognizers;

    /// <summary>Changes whenever a recognizer is added, so a selection computed earlier can be told stale.</summary>
    internal int Version { get; private set; }

    /// <summary>
    /// Adds a recognizer to the registry. Not thread-safe: build the registry before the engine that
    /// uses it starts analyzing.
    /// </summary>
    public void AddRecognizer(EntityRecognizer recognizer)
    {
        ArgumentNullException.ThrowIfNull(recognizer);
        _recognizers.Add(recognizer);
        Version++;
    }

    /// <summary>
    /// Returns the recognizers that serve <paramref name="language"/> and, when
    /// <paramref name="entities"/> is provided, detect at least one requested entity.
    /// <para>
    /// A recognizer serves a language when it is registered for it, for its primary language
    /// (<c>en</c> serves <c>en-US</c>) or for <see cref="EntityRecognizer.AnyLanguage"/>; codes are
    /// compared without regard to case. Entity types are compared exactly.
    /// </para>
    /// </summary>
    public IReadOnlyList<EntityRecognizer> GetRecognizers(string language, IReadOnlyList<string>? entities = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(language);

        var byLanguage = _recognizers.Where(r => Serves(r.SupportedLanguage, language));
        if (entities is null || entities.Count == 0)
        {
            return byLanguage.ToList();
        }

        var requested = new HashSet<string>(entities, StringComparer.Ordinal);
        return byLanguage.Where(r => r.SupportedEntities.Any(requested.Contains)).ToList();
    }

    /// <summary>Returns the distinct entity types supported across all recognizers for a language.</summary>
    public IReadOnlyList<string> GetSupportedEntities(string language) =>
        GetRecognizers(language).SelectMany(r => r.SupportedEntities).Distinct(StringComparer.Ordinal).ToList();

    /// <summary>Whether a recognizer registered for <paramref name="recognizerLanguage"/> runs when <paramref name="language"/> is analyzed.</summary>
    internal static bool Serves(string recognizerLanguage, string language) =>
        recognizerLanguage == EntityRecognizer.AnyLanguage ||
        string.Equals(recognizerLanguage, language, StringComparison.OrdinalIgnoreCase) ||
        (language.Length > recognizerLanguage.Length &&
         language[recognizerLanguage.Length] == '-' &&
         language.StartsWith(recognizerLanguage, StringComparison.OrdinalIgnoreCase));
}
