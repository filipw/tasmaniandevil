namespace TasmanianDevil.Anonymizer;

/// <summary>
/// The result of a de-identification that may be reversed later: the anonymized text plus the
/// per-span <see cref="OperatorResult"/> items. Both are needed to reverse it, and the type
/// round-trips through System.Text.Json so it can be stored as it is and handed to
/// <see cref="DeanonymizerEngine.Deanonymize"/> in another process.
/// </summary>
public sealed class PiiDeidentificationResult
{
    /// <summary>Initializes a new instance of the <see cref="PiiDeidentificationResult"/> class.</summary>
    public PiiDeidentificationResult(string anonymizedText, IReadOnlyList<OperatorResult> items)
    {
        ArgumentNullException.ThrowIfNull(anonymizedText);
        ArgumentNullException.ThrowIfNull(items);
        AnonymizedText = anonymizedText;
        Items = items;
    }

    /// <summary>The anonymized (de-identified) text.</summary>
    public string AnonymizedText { get; }

    /// <summary>The per-span operations applied, in start order; the inputs needed to reverse.</summary>
    public IReadOnlyList<OperatorResult> Items { get; }

    /// <summary>
    /// <c>true</c> when the original can be restored in full with the decryption key alone: every span
    /// was either encrypted or kept unchanged. <c>false</c> if any span used an operator the engine
    /// cannot undo (see <see cref="DeanonymizerEngine.IsReversible"/>); the encrypted spans of such a
    /// result can still be restored, the others stay as they are.
    /// </summary>
    public bool IsReversible => Items.All(i => DeanonymizerEngine.IsReversible(i.Operator));

    /// <summary>Wraps an <see cref="EngineResult"/> from <see cref="AnonymizerEngine.Anonymize"/>.</summary>
    public static PiiDeidentificationResult FromEngineResult(EngineResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return new PiiDeidentificationResult(result.Text, result.Items);
    }
}
