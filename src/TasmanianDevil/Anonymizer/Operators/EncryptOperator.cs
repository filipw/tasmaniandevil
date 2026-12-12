using System.Text;

namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Encrypts a PII span with AES-GCM so it can later be restored via <see cref="DecryptOperator"/>.
/// <para>
/// The <c>key</c> parameter is a <see cref="byte"/> array of 16, 24 or 32 bytes, or a string taken as
/// its raw UTF-8 bytes. No key derivation is applied: the key must be random bytes (from
/// <see cref="System.Security.Cryptography.RandomNumberGenerator"/> or a key vault), not a passphrase.
/// </para>
/// <para>
/// Each token is bound to the entity type it was produced for, so a stored token cannot be moved to a
/// span of another type and still decrypt. See <see cref="AesCipher"/> for the wire format and for
/// what encryption does not hide.
/// </para>
/// </summary>
public sealed class EncryptOperator : IOperator
{
    /// <inheritdoc />
    public string Name => "encrypt";

    /// <inheritdoc />
    public OperatorType Type => OperatorType.Anonymize;

    /// <inheritdoc />
    public string Operate(string text, IReadOnlyDictionary<string, object> parameters) =>
        AesCipher.Encrypt(GetKey(parameters), text, GetBoundEntityType(parameters));

    /// <inheritdoc />
    public void Validate(IReadOnlyDictionary<string, object> parameters) => ValidateKeyOnly(parameters, Name);

    internal static void ValidateKeyOnly(IReadOnlyDictionary<string, object> parameters, string operatorName)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        OperatorParams.RejectUnknownKeys(parameters, operatorName, OperatorParams.Key);
        GetKey(parameters);
    }

    internal static byte[] GetKey(IReadOnlyDictionary<string, object> parameters)
    {
        if (!parameters.TryGetValue(OperatorParams.Key, out var keyValue))
        {
            throw new ArgumentException($"Invalid parameter: '{OperatorParams.Key}' is required.");
        }

        var key = OperatorParams.Unwrap(keyValue) switch
        {
            byte[] bytes => bytes,
            string s => Encoding.UTF8.GetBytes(s),
            _ => throw new ArgumentException($"Invalid parameter: '{OperatorParams.Key}' must be a string or byte array."),
        };

        return AesCipher.IsValidKeySize(key)
            ? key
            : throw new ArgumentException($"Invalid parameter: '{OperatorParams.Key}' must be 16, 24 or 32 bytes (128, 192 or 256 bits).");
    }

    // the entity type the engine is operating on; absent when the operator is called on its own
    internal static string? GetBoundEntityType(IReadOnlyDictionary<string, object> parameters) =>
        OperatorParams.Get<string>(parameters, OperatorParams.EntityType);
}
