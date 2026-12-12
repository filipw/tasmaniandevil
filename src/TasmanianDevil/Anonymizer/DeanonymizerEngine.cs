using System.Text;
using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Anonymizer;

/// <summary>
/// Reverses a prior anonymization: applies reverse operators (<c>decrypt</c>, <c>custom</c>, or one
/// you register) over the <see cref="OperatorResult"/> spans an <see cref="AnonymizerEngine"/>
/// emitted. Spans that can be reversed are restored; the others are left as they are and reported,
/// so a result produced with mixed operators can be reversed in part.
/// <para>
/// An engine keeps no per-call state and can be shared across threads, including while operators are
/// being registered.
/// </para>
/// </summary>
public sealed class DeanonymizerEngine
{
    private const string EncryptOperatorName = "encrypt";
    private const string DecryptOperatorName = "decrypt";
    private const string KeepOperatorName = "keep";

    private readonly OperatorsFactory _operatorsFactory = new();

    /// <summary>Registers or replaces a reverse operator on this engine.</summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="op"/> is an anonymize operator (<see cref="OperatorType.Anonymize"/>); register
    /// it on an <see cref="AnonymizerEngine"/>.
    /// </exception>
    public void AddOperator(IOperator op)
    {
        ArgumentNullException.ThrowIfNull(op);
        if (op.Type != OperatorType.Deanonymize)
        {
            throw new ArgumentException(
                $"Operator '{op.Name}' is of type '{op.Type}' and cannot be used to reverse an anonymization. Register it on an {nameof(AnonymizerEngine)}.",
                nameof(op));
        }

        _operatorsFactory.AddOperator(op);
    }

    /// <summary>Returns the names of available reverse operators.</summary>
    public IReadOnlyCollection<string> GetDeanonymizers() => _operatorsFactory.GetDeanonymizers();

    /// <summary>
    /// Returns <c>true</c> if the engine itself can undo <paramref name="anonymizeOperatorName"/>,
    /// given the key: <c>encrypt</c> (by <c>decrypt</c>) and <c>keep</c> (the text was never changed).
    /// Everything else is <c>false</c>: <c>replace</c>, <c>redact</c>, <c>mask</c> and <c>hash</c>
    /// destroy the value, and for <c>custom</c> or an operator you registered the engine cannot know -
    /// such a span is reversed only if you supply a reverse operator for its entity type.
    /// </summary>
    public static bool IsReversible(string anonymizeOperatorName) =>
        anonymizeOperatorName is EncryptOperatorName or KeepOperatorName;

    /// <summary>
    /// Restores what can be restored of the original text from <paramref name="anonymizedText"/>,
    /// using the per-span <paramref name="items"/> produced by anonymization and the reverse
    /// <paramref name="operators"/> (keyed by entity type, with an optional
    /// <see cref="OperatorConfig.DefaultKey"/> entry).
    /// <para>For each span, in this order:</para>
    /// <list type="number">
    /// <item><description>A span anonymized with <c>keep</c> already holds the original and is left alone.</description></item>
    /// <item><description>
    /// A span is <em>not restored</em> - it stays in the text exactly as it is - when no reverse
    /// operator is configured for its entity type, when that operator is <c>keep</c>, or when it is
    /// <c>decrypt</c> and the span was not produced by <c>encrypt</c> (a <c>replace</c>, <c>mask</c>
    /// or <c>hash</c> span has nothing to decrypt).
    /// </description></item>
    /// <item><description>Otherwise the configured reverse operator is applied to the span.</description></item>
    /// </list>
    /// <para>
    /// The result tells the two apart: <see cref="EngineResult.Items"/> are the spans that hold
    /// original text again, <see cref="EngineResult.Unrestored"/> the spans left as they were (pass
    /// those to a later call to reverse them with another key). The original is restored in full
    /// exactly when <see cref="EngineResult.Unrestored"/> is empty.
    /// </para>
    /// </summary>
    /// <param name="anonymizedText">The full anonymized text.</param>
    /// <param name="items">The per-span operator results emitted by <see cref="AnonymizerEngine.Anonymize"/>.</param>
    /// <param name="operators">Reverse operator configs by entity type (e.g. <c>decrypt</c> with the key). Every entry is validated up front.</param>
    /// <exception cref="ArgumentException">
    /// A reverse operator is unknown or misconfigured, or <paramref name="items"/> do not fit
    /// <paramref name="anonymizedText"/>: an item overlaps another, has negative or inverted offsets,
    /// runs past the end of the text or cuts a surrogate pair in half.
    /// </exception>
    /// <exception cref="InvalidOperationException">
    /// A reverse operator failed on a span it applies to - for <c>decrypt</c>: wrong key, altered
    /// token, or a token moved to another entity type.
    /// </exception>
    public EngineResult Deanonymize(
        string anonymizedText,
        IReadOnlyList<OperatorResult> items,
        IReadOnlyDictionary<string, OperatorConfig> operators)
    {
        ArgumentNullException.ThrowIfNull(anonymizedText);
        ArgumentNullException.ThrowIfNull(items);
        ArgumentNullException.ThrowIfNull(operators);

        // no implicit default here: a reverse operator needs a key or a function only the caller has
        var operatorMap = new OperatorMap(operators, _operatorsFactory, OperatorType.Deanonymize, implicitDefault: null, nameof(operators));

        // spans come from a prior anonymization of this exact text; if they do not fit it, the text
        // was changed in between and reversing would splice the wrong characters. Check them all
        // before any operator runs.
        var sorted = new List<OperatorResult>(items.Count);
        foreach (var item in items)
        {
            ArgumentNullException.ThrowIfNull(item, nameof(items));

            // an empty item is legitimate: it is what redact leaves behind
            SpanGuard.Validate(anonymizedText, item.Start, item.End, allowEmpty: true, nameof(items));
            sorted.Add(item);
        }

        sorted.Sort(static (a, b) =>
        {
            var byStart = a.Start.CompareTo(b.Start);
            return byStart != 0 ? byStart : a.End.CompareTo(b.End);
        });

        for (var i = 1; i < sorted.Count; i++)
        {
            if (sorted[i].Start < sorted[i - 1].End)
            {
                throw new ArgumentException(
                    $"Invalid item, start: {sorted[i].Start}, end: {sorted[i].End}: it overlaps the item ending at {sorted[i - 1].End}. " +
                    "The items must be the non-overlapping spans produced when this text was anonymized.",
                    nameof(items));
            }
        }

        // one forward pass over the spans in text order
        var output = new StringBuilder(anonymizedText.Length);
        var result = new EngineResult();
        var cursor = 0;

        foreach (var item in sorted)
        {
            output.Append(anonymizedText, cursor, item.Start - cursor);
            cursor = item.End;

            var start = output.Length;
            var current = anonymizedText[item.Start..item.End];
            // a kept span was never changed, so it is already the original
            var kept = string.Equals(item.Operator, KeepOperatorName, StringComparison.Ordinal);
            var reverse = kept ? null : operatorMap.Find(item.EntityType);

            if (!Applies(reverse, item))
            {
                output.Append(current);
                var unchanged = new OperatorResult(start, output.Length, item.EntityType, current, item.Operator);
                if (kept)
                {
                    result.AddItem(unchanged);
                }
                else
                {
                    result.AddUnrestored(unchanged);
                }

                continue;
            }

            var op = reverse!.Operator;
            var restored = op.Operate(current, reverse.Parameters)
                ?? throw new InvalidOperationException(
                    $"Operator '{op.Name}' returned null for entity '{item.EntityType}'.");

            output.Append(restored);
            result.AddItem(new OperatorResult(start, output.Length, item.EntityType, restored, op.Name));
        }

        output.Append(anonymizedText, cursor, anonymizedText.Length - cursor);
        result.SetText(output.ToString());
        return result;
    }

    // whether the configured reverse operator has anything to work on in this span
    private static bool Applies(ResolvedOperator? reverse, OperatorResult item)
    {
        if (reverse is null)
        {
            return false;
        }

        return reverse.Operator.Name switch
        {
            KeepOperatorName => false,

            // only an encrypted span can be decrypted; anything else is a lossy span, not a failure
            DecryptOperatorName => string.Equals(item.Operator, EncryptOperatorName, StringComparison.Ordinal),
            _ => true,
        };
    }
}
