using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace TasmanianDevil.Anonymizer.Operators;

/// <summary>
/// Authenticated AES-GCM encryption helper, base64url-encoded.
/// <para>
/// <b>Wire format.</b> <c>base64url(version ‖ nonce ‖ tag ‖ ciphertext)</c> without padding - a
/// one-byte version marker, a 12-byte random nonce, the 16-byte authentication tag, then the
/// ciphertext of the value's UTF-8 bytes. Two versions are read:
/// </para>
/// <list type="bullet">
/// <item><description>
/// <c>0x02</c> (written today): the associated data is the version byte followed by the UTF-8 bytes
/// of the <em>context</em> the token was encrypted for. The <c>encrypt</c> operator passes the entity
/// type, so a token cannot be moved to a span of another entity type and still decrypt.
/// </description></item>
/// <item><description>
/// <c>0x01</c> (written before the context binding existed): the associated data is the version
/// byte alone. These tokens still decrypt, with any context, but are bound to nothing; re-encrypt
/// them to gain the binding.
/// </description></item>
/// </list>
/// <para>
/// In both, the version byte is authenticated, so changing it fails authentication rather than
/// changing how the payload is read.
/// </para>
/// <para>
/// <b>What is protected.</b> GCM is authenticated encryption: a token that was altered, produced
/// under another key or (version <c>0x02</c>) for another context is rejected with a
/// <see cref="CryptographicException"/> instead of yielding altered plaintext. A fresh nonce is drawn
/// per call, so encrypting the same value twice produces different tokens - do not rely on token
/// equality to link records, use the <c>hash</c> operator for that.
/// </para>
/// <para>
/// <b>What is not protected.</b>
/// </para>
/// <list type="bullet">
/// <item><description>
/// <em>Length.</em> The ciphertext is exactly as long as the value's UTF-8 encoding, so a token
/// reveals the length of what it hides (which alone can tell a short name from a long one).
/// </description></item>
/// <item><description>
/// <em>Position.</em> A token is bound to its context, not to its place in a text: two tokens of the
/// same entity type can be swapped, and a token can be copied into another document, and both still
/// decrypt. Protect the stored text as a whole if that matters.
/// </description></item>
/// <item><description>
/// <em>Weak keys.</em> The key is used verbatim - no key derivation is applied. A key passed as a
/// <see cref="string"/> is its raw UTF-8 bytes, so a passphrase makes a key with only as much entropy
/// as the passphrase. Use random bytes from <see cref="RandomNumberGenerator"/> or a key vault.
/// </description></item>
/// <item><description>
/// <em>Unlimited use of one key.</em> Nonces are random 96-bit values; two values encrypted under the
/// same key with the same nonce lose confidentiality and authenticity. Keep the chance of that
/// negligible by encrypting no more than 2^32 (about four billion) values under one key, the bound of
/// NIST SP 800-38D; rotate the key before that.
/// </description></item>
/// </list>
/// <para>
/// <b>Migrating from 0.2.1 and earlier</b>, which used unauthenticated AES-CBC: ciphertexts produced
/// by those versions are not readable by <see cref="Decrypt"/>. Read them once with
/// <see cref="DecryptLegacyCbc"/> and re-encrypt with <see cref="Encrypt"/>.
/// </para>
/// </summary>
public static class AesCipher
{
    /// <summary>AES-GCM, associated data = version byte. Read, no longer written.</summary>
    private const byte VersionUnbound = 0x01;

    /// <summary>AES-GCM, associated data = version byte followed by the context. Current format.</summary>
    private const byte VersionContextBound = 0x02;

    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int LegacyCbcIvSize = 16;

    // a lone surrogate has no UTF-8 form; the lenient encoder would turn it into U+FFFD and the
    // decrypted value would silently differ from the original
    private static readonly UTF8Encoding _strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Encrypts <paramref name="text"/> with <paramref name="key"/>, returning
    /// <c>base64url(version ‖ nonce ‖ tag ‖ ciphertext)</c>.
    /// </summary>
    /// <param name="key">The AES key: 16, 24 or 32 random bytes.</param>
    /// <param name="text">The value to encrypt.</param>
    /// <param name="context">
    /// What the token is bound to (the <c>encrypt</c> operator passes the entity type). The same value
    /// must be given to <see cref="Decrypt"/>. <c>null</c> and the empty string are the same context.
    /// </param>
    /// <exception cref="ArgumentException">
    /// <paramref name="text"/> contains an unpaired surrogate, which cannot be encrypted and restored
    /// exactly.
    /// </exception>
    public static string Encrypt(byte[] key, string text, string? context = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(text);

        byte[] plaintext;
        try
        {
            plaintext = _strictUtf8.GetBytes(text);
        }
        catch (EncoderFallbackException)
        {
            // not chained: the encoder's message quotes the offending character
            throw new ArgumentException(
                "The value contains an unpaired surrogate and cannot be encrypted reversibly.", nameof(text));
        }

        var combined = new byte[1 + NonceSize + TagSize + plaintext.Length];
        combined[0] = VersionContextBound;

        var nonce = combined.AsSpan(1, NonceSize);
        RandomNumberGenerator.Fill(nonce);

        var tag = combined.AsSpan(1 + NonceSize, TagSize);
        var ciphertext = combined.AsSpan(1 + NonceSize + TagSize);

        using var aesGcm = new AesGcm(key, TagSize);
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, AssociatedData(VersionContextBound, context));

        return Base64Url.EncodeToString(combined);
    }

    /// <summary>
    /// Decrypts a value produced by <see cref="Encrypt"/>.
    /// </summary>
    /// <param name="key">The key the value was encrypted with.</param>
    /// <param name="text">The token.</param>
    /// <param name="context">The context given to <see cref="Encrypt"/> (ignored for version <c>0x01</c> tokens, which have none).</param>
    /// <exception cref="CryptographicException">
    /// The key is wrong, the value was tampered with, or it was encrypted for another
    /// <paramref name="context"/>. For a value written by 0.2.1 or earlier, use
    /// <see cref="DecryptLegacyCbc"/>.
    /// </exception>
    /// <exception cref="FormatException">
    /// The value is not base64url, or not in the one canonical spelling <see cref="Encrypt"/> writes
    /// (no padding, no whitespace, no stray bits), so two different strings never name the same token.
    /// </exception>
    public static string Decrypt(byte[] key, string text, string? context = null)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(text);

        var combined = Base64Url.DecodeFromChars(text);
        if (!string.Equals(Base64Url.EncodeToString(combined), text, StringComparison.Ordinal))
        {
            throw new FormatException("The value is not canonical base64url.");
        }

        if (combined.Length < 1 + NonceSize + TagSize || combined[0] is not (VersionUnbound or VersionContextBound))
        {
            throw new CryptographicException(
                "Unrecognized ciphertext format. Values written by TasmanianDevil 0.2.1 or earlier use " +
                $"AES-CBC; read them with {nameof(DecryptLegacyCbc)} and re-encrypt with {nameof(Encrypt)}.");
        }

        var nonce = combined.AsSpan(1, NonceSize);
        var tag = combined.AsSpan(1 + NonceSize, TagSize);
        var ciphertext = combined.AsSpan(1 + NonceSize + TagSize);
        var plaintext = new byte[ciphertext.Length];

        // the associated data is rebuilt from the version this token claims, so a token whose marker
        // was changed is authenticated against data it was not sealed with, and fails
        var associatedData = combined[0] == VersionUnbound
            ? combined.AsSpan(0, 1)
            : AssociatedData(VersionContextBound, context);

        using var aesGcm = new AesGcm(key, TagSize);
        aesGcm.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);

        return Encoding.UTF8.GetString(plaintext);
    }

    /// <summary>
    /// Decrypts a value written by TasmanianDevil 0.2.1 or earlier, which used unauthenticated
    /// AES-CBC with a prepended IV. Provided only to migrate stored data: the plaintext it returns is
    /// <b>not authenticated</b>, so a tampered value decrypts to altered text without error. Re-encrypt
    /// with <see cref="Encrypt"/> and stop using this method.
    /// </summary>
    public static string DecryptLegacyCbc(byte[] key, string text)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(text);

        var combined = Base64Url.DecodeFromChars(text);
        if (combined.Length <= LegacyCbcIvSize)
        {
            throw new CryptographicException("Value is too short to contain a legacy AES-CBC IV and ciphertext.");
        }

        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        return Encoding.UTF8.GetString(
            aes.DecryptCbc(combined.AsSpan(LegacyCbcIvSize), combined.AsSpan(0, LegacyCbcIvSize)));
    }

    /// <summary>Returns <c>true</c> if the key length is a valid AES key size (128/192/256 bits).</summary>
    public static bool IsValidKeySize(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return key.Length is 16 or 24 or 32;
    }

    private static byte[] AssociatedData(byte version, string? context)
    {
        context ??= string.Empty;
        var associatedData = new byte[1 + Encoding.UTF8.GetByteCount(context)];
        associatedData[0] = version;
        Encoding.UTF8.GetBytes(context, associatedData.AsSpan(1));
        return associatedData;
    }
}
