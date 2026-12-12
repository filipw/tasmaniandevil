using System.Text.Json;

namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Well-known parameter keys shared across operators. Keys are case-sensitive: <c>Key</c> is not
/// <c>key</c>, and a built-in operator rejects any key it does not know instead of ignoring it.
/// </summary>
public static class OperatorParams
{
    /// <summary>
    /// The entity type of the span being operated on. Reserved: the engine adds it to the parameters
    /// it hands to <see cref="IOperator.Operate"/>, and rejects a configuration that sets it.
    /// </summary>
    public const string EntityType = "entity_type";

    /// <summary>
    /// Replacement text for the <c>replace</c> operator. An explicit empty string removes the value;
    /// leave the key out to get <c>&lt;ENTITY_TYPE&gt;</c>.
    /// </summary>
    public const string NewValue = "new_value";

    /// <summary>Masking character for the <c>mask</c> operator: a <see cref="char"/> or a one-character string.</summary>
    public const string MaskingChar = "masking_char";

    /// <summary>Number of characters to mask for the <c>mask</c> operator: any integer type, greater than zero.</summary>
    public const string CharsToMask = "chars_to_mask";

    /// <summary>Whether the <c>mask</c> operator masks from the end of the value.</summary>
    public const string FromEnd = "from_end";

    /// <summary>
    /// Digest for the <c>hash</c> operator: <c>sha256</c> or <c>sha512</c> (the numbers 256 and 512
    /// are accepted too).
    /// </summary>
    public const string HashType = "hash_type";

    /// <summary>
    /// The secret key: the AES key of the <c>encrypt</c>/<c>decrypt</c> operators, or the HMAC key of
    /// the <c>hash</c> operator. A <see cref="byte"/> array, or a string taken as its UTF-8 bytes.
    /// </summary>
    public const string Key = "key";

    /// <summary>
    /// Reads a typed parameter, returning <paramref name="fallback"/> when the key is absent.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The key is present with a value of another type. (A wrong type used to be read as "absent",
    /// which silently replaced the caller's setting with the default.)
    /// </exception>
    public static T? Get<T>(IReadOnlyDictionary<string, object> parameters, string key, T? fallback = default)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        if (!parameters.TryGetValue(key, out var value))
        {
            return fallback;
        }

        return Unwrap(value) is T typed
            ? typed
            : throw new ArgumentException($"Invalid parameter: '{key}' must be of type {typeof(T).Name}.");
    }

    // a parameter map read from JSON carries JsonElement values; treat them as the value they hold
    internal static object? Unwrap(object? value)
    {
        if (value is not JsonElement element)
        {
            return value;
        }

        return element.ValueKind switch
        {
            JsonValueKind.String => element.GetString(),
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.Number when element.TryGetInt64(out var number) => number,
            JsonValueKind.Null => null,
            _ => value,
        };
    }

    // reads an integer given as any integral CLR type or a JSON number; false when the key is absent
    internal static bool TryGetInteger(IReadOnlyDictionary<string, object> parameters, string key, out long value)
    {
        value = 0;
        if (!parameters.TryGetValue(key, out var raw))
        {
            return false;
        }

        switch (Unwrap(raw))
        {
            case int i: value = i; return true;
            case long l: value = l; return true;
            case short s: value = s; return true;
            case byte b: value = b; return true;
            case sbyte sb: value = sb; return true;
            case ushort us: value = us; return true;
            case uint ui: value = ui; return true;
            case ulong ul when ul <= long.MaxValue: value = (long)ul; return true;
            default: throw new ArgumentException($"Invalid parameter: '{key}' must be an integer.");
        }
    }

    // an unknown key is almost always a misspelt one ('Salt', 'chars-to-mask'); ignoring it would run
    // the operator with a default the caller did not ask for
    internal static void RejectUnknownKeys(
        IReadOnlyDictionary<string, object> parameters, string operatorName, params ReadOnlySpan<string> known)
    {
        foreach (var key in parameters.Keys)
        {
            // the engine adds the entity type to what it passes to Operate
            if (string.Equals(key, EntityType, StringComparison.Ordinal))
            {
                continue;
            }

            var found = false;
            foreach (var candidate in known)
            {
                if (string.Equals(key, candidate, StringComparison.Ordinal))
                {
                    found = true;
                    break;
                }
            }

            if (!found)
            {
                var expected = known.Length == 0
                    ? "it takes no parameters"
                    : $"expected one of: {string.Join(", ", known.ToArray())}";
                throw new ArgumentException(
                    $"Invalid parameter: the '{operatorName}' operator does not know '{key}' ({expected}). Parameter keys are case-sensitive.");
            }
        }
    }
}
