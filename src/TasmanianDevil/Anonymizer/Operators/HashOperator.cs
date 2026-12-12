using System.Security.Cryptography;
using System.Text;

namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Replaces a PII span with a keyed hash: <c>HMAC-SHA-256</c> (default) or <c>HMAC-SHA-512</c> of the
/// value's UTF-8 bytes, as lower-case hex.
/// <para>
/// <b>The key is a secret.</b> Identifiers such as phone or social security numbers have so few
/// possible values that an unkeyed (or publicly salted) digest of one is reversed by simply hashing
/// every candidate. The digest is only as hard to reverse as the key is to guess, so the <c>key</c>
/// parameter must be random bytes from <see cref="RandomNumberGenerator"/> (32 recommended, at least
/// 16), stored like any other credential - not a passphrase, and not a value that ships with the data.
/// </para>
/// <para>
/// When no <c>key</c> is supplied, a random key is generated once per <see cref="HashOperator"/>
/// instance. That keeps hashing <em>referentially consistent</em> within one engine - the same value
/// always yields the same digest, which is what makes <c>hash</c> useful for linking records - but
/// the digests cannot be reproduced by another instance or process. Pass an explicit <c>key</c>
/// whenever digests must match across runs or machines.
/// </para>
/// </summary>
public sealed class HashOperator : IOperator
{
    private const string Sha256Type = "sha256";
    private const string Sha512Type = "sha512";

    private const int MinKeyBytes = 16;

    // generated once per instance, not per span: a per-span key would make every occurrence of the
    // same value hash differently, which silently destroys the point of hashing over replace.
    private readonly byte[] _instanceKey = RandomNumberGenerator.GetBytes(32);

    /// <inheritdoc />
    public string Name => "hash";

    /// <inheritdoc />
    public OperatorType Type => OperatorType.Anonymize;

    /// <inheritdoc />
    public string Operate(string text, IReadOnlyDictionary<string, object> parameters)
    {
        var (sha512, key) = Read(parameters);
        var textBytes = Encoding.UTF8.GetBytes(text);

        // keyed, so that knowing the algorithm is not enough to test a guess
        var digest = sha512
            ? HMACSHA512.HashData(key ?? _instanceKey, textBytes)
            : HMACSHA256.HashData(key ?? _instanceKey, textBytes);
        return Convert.ToHexStringLower(digest);
    }

    /// <inheritdoc />
    public void Validate(IReadOnlyDictionary<string, object> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        // earlier versions took a 'salt' that was appended to the value before a plain SHA-2
        if (parameters.ContainsKey("salt"))
        {
            throw new ArgumentException(
                $"Invalid parameter: 'salt' is no longer supported by the '{Name}' operator. Pass a secret '{OperatorParams.Key}' " +
                "instead; note that the digests differ from those of earlier versions.");
        }

        OperatorParams.RejectUnknownKeys(parameters, Name, OperatorParams.HashType, OperatorParams.Key);
        Read(parameters);
    }

    // one reader for Validate and Operate, so Operate can never run on settings Validate would reject
    private static (bool Sha512, byte[]? Key) Read(IReadOnlyDictionary<string, object> parameters)
    {
        var sha512 = false;
        if (parameters.TryGetValue(OperatorParams.HashType, out var rawType))
        {
            sha512 = OperatorParams.Unwrap(rawType) switch
            {
                Sha256Type or 256 or 256L => false,
                Sha512Type or 512 or 512L => true,
                _ => throw new ArgumentException(
                    $"Invalid parameter: '{OperatorParams.HashType}' must be '{Sha256Type}' or '{Sha512Type}'."),
            };
        }

        if (!parameters.TryGetValue(OperatorParams.Key, out var rawKey))
        {
            return (sha512, null);
        }

        var key = OperatorParams.Unwrap(rawKey) switch
        {
            byte[] bytes => bytes,
            string s => Encoding.UTF8.GetBytes(s),
            _ => throw new ArgumentException($"Invalid parameter: '{OperatorParams.Key}' must be a string or byte array."),
        };

        if (key.Length < MinKeyBytes)
        {
            throw new ArgumentException(
                $"Invalid parameter: '{OperatorParams.Key}' must be at least {MinKeyBytes} bytes (128 bits) of random data, " +
                "or omitted to generate one per operator instance.");
        }

        return (sha512, key);
    }
}
