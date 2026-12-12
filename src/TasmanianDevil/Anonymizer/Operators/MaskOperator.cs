namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Masks part of a PII span with a fixed character, from the start or the end. Only
/// <c>chars_to_mask</c> is required; <c>masking_char</c> defaults to <c>*</c> and <c>from_end</c> to
/// <c>false</c>.
/// <para>
/// <c>chars_to_mask</c> may be any integer type (or a JSON number) and <c>masking_char</c> a
/// <see cref="char"/> or a one-character string, so a configuration read from JSON works as written.
/// </para>
/// </summary>
public sealed class MaskOperator : IOperator
{
    /// <inheritdoc />
    public string Name => "mask";

    /// <inheritdoc />
    public OperatorType Type => OperatorType.Anonymize;

    /// <inheritdoc />
    public string Operate(string text, IReadOnlyDictionary<string, object> parameters)
    {
        var (maskingChar, charsToMask, fromEnd) = Read(parameters);
        var effective = Math.Min(text.Length, charsToMask);

        if (!fromEnd)
        {
            // never cut between the halves of a surrogate pair - that would emit a lone surrogate
            var cut = SnapForward(text, effective);
            return string.Concat(new string(maskingChar, cut), text.AsSpan(cut));
        }

        var fromIndex = SnapBack(text, text.Length - effective);
        return string.Concat(text.AsSpan(0, fromIndex), new string(maskingChar, text.Length - fromIndex));
    }

    /// <inheritdoc />
    public void Validate(IReadOnlyDictionary<string, object> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        OperatorParams.RejectUnknownKeys(
            parameters, Name, OperatorParams.MaskingChar, OperatorParams.CharsToMask, OperatorParams.FromEnd);
        Read(parameters);
    }

    // one reader for Validate and Operate, so Operate can never run on settings Validate would reject
    private static (char MaskingChar, int CharsToMask, bool FromEnd) Read(IReadOnlyDictionary<string, object> parameters)
    {
        var maskingChar = '*';
        if (parameters.TryGetValue(OperatorParams.MaskingChar, out var rawChar))
        {
            maskingChar = OperatorParams.Unwrap(rawChar) switch
            {
                char c => c,
                string { Length: 1 } s => s[0],
                _ => throw new ArgumentException($"Invalid parameter: '{OperatorParams.MaskingChar}' must be a single character."),
            };

            // half of a surrogate pair would make every masked value invalid UTF-16
            if (char.IsSurrogate(maskingChar))
            {
                throw new ArgumentException($"Invalid parameter: '{OperatorParams.MaskingChar}' must not be a surrogate.");
            }
        }

        if (!OperatorParams.TryGetInteger(parameters, OperatorParams.CharsToMask, out var charsToMask))
        {
            throw new ArgumentException($"Invalid parameter: '{OperatorParams.CharsToMask}' is required.");
        }

        // a non-positive count would mask nothing and silently return the PII in the clear
        if (charsToMask <= 0)
        {
            throw new ArgumentException($"Invalid parameter: '{OperatorParams.CharsToMask}' must be greater than zero.");
        }

        var fromEnd = OperatorParams.Get<bool>(parameters, OperatorParams.FromEnd);

        // a count beyond any string length means "all of it"
        return (maskingChar, (int)Math.Min(charsToMask, int.MaxValue), fromEnd);
    }

    // moves the boundary right off a low surrogate, so a masked prefix never ends mid-character
    private static int SnapForward(string text, int index) =>
        index > 0 && index < text.Length && char.IsLowSurrogate(text[index]) ? index + 1 : index;

    // moves the boundary left off a low surrogate, so a kept prefix never ends mid-character
    private static int SnapBack(string text, int index) =>
        index > 0 && index < text.Length && char.IsLowSurrogate(text[index]) ? index - 1 : index;
}
