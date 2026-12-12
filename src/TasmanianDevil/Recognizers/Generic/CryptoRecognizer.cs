using System.Numerics;
using System.Security.Cryptography;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes Bitcoin addresses, mainnet and testnet: legacy Base58Check addresses (P2PKH and P2SH,
/// checked by version byte, length and double-SHA256 checksum) and segregated-witness addresses
/// (Bech32 per BIP-173 for witness version 0, Bech32m per BIP-350 for versions 1-16).
/// </summary>
public sealed class CryptoRecognizer : PatternRecognizer
{
    private const string Base58Digits = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private const string Bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    private const uint Bech32Const = 1;
    private const uint Bech32MConst = 0x2BC830A3;

    private static readonly uint[] Bech32Generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3];

    // a version byte, a 20-byte hash and a 4-byte checksum
    private const int Base58DecodedLength = 25;

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // an address is a whole token: it is not looked for inside a longer run of letters and
        // digits. The character classes are only a first filter (the engine matches case-insensitively);
        // ValidateResult decides.
        new Pattern(
            "Crypto (Medium)",
            "(?<![a-zA-Z0-9])(?:(?:bc|tb)1[ac-hj-np-z02-9]{11,71}|[123mn][a-km-zA-HJ-NP-Z1-9]{25,34})(?![a-zA-Z0-9])",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext = ["wallet", "btc", "bitcoin", "crypto"];

    /// <summary>Initializes a new instance of the <see cref="CryptoRecognizer"/> class.</summary>
    public CryptoRecognizer(string supportedEntity = "CRYPTO", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage)
    {
    }

    /// <inheritdoc />
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        // no Base58 address starts with these: its first character is 1, 2, 3, m or n
        var isSegwit = patternText.StartsWith("bc1", StringComparison.OrdinalIgnoreCase) ||
            patternText.StartsWith("tb1", StringComparison.OrdinalIgnoreCase);
        return isSegwit ? IsSegwitAddress(patternText) : IsBase58Address(patternText);
    }

    private static bool IsBase58Address(string address)
    {
        if (!TryDecodeBase58(address, out var decoded) || decoded.Length != Base58DecodedLength)
        {
            return false;
        }

        // P2PKH and P2SH, on mainnet (addresses starting 1 and 3) and testnet (m or n, and 2)
        if (decoded[0] is not (0x00 or 0x05 or 0x6F or 0xC4))
        {
            return false;
        }

        var payload = decoded.AsSpan(0, Base58DecodedLength - 4);
        Span<byte> hash = stackalloc byte[SHA256.HashSizeInBytes];
        SHA256.HashData(payload, hash);
        SHA256.HashData(hash, hash);
        return decoded.AsSpan(Base58DecodedLength - 4).SequenceEqual(hash[..4]);
    }

    private static bool TryDecodeBase58(string address, out byte[] decoded)
    {
        decoded = [];

        // leading '1's map to leading zero bytes
        var leadingZeros = 0;
        while (leadingZeros < address.Length && address[leadingZeros] == '1')
        {
            leadingZeros++;
        }

        BigInteger number = 0;
        for (var i = leadingZeros; i < address.Length; i++)
        {
            var digit = Base58Digits.IndexOf(address[i], StringComparison.Ordinal);
            if (digit < 0)
            {
                return false;
            }

            number = (number * 58) + digit;
        }

        var tail = number.IsZero ? [] : number.ToByteArray(isUnsigned: true, isBigEndian: true);
        decoded = new byte[leadingZeros + tail.Length];
        tail.CopyTo(decoded, leadingZeros);
        return true;
    }

    // BIP-173 and BIP-350
    private static bool IsSegwitAddress(string address)
    {
        // all lower case or all upper case, never mixed
        var hasLower = address.AsSpan().ContainsAnyInRange('a', 'z');
        var hasUpper = address.AsSpan().ContainsAnyInRange('A', 'Z');
        if ((hasLower && hasUpper) || address.Length > 90)
        {
            return false;
        }

        // "bc" (mainnet) or "tb" (testnet), then the separator
        var lowered = address.ToLowerInvariant();

        // the witness version, the program in 5-bit groups and six checksum characters
        var data = new int[lowered.Length - 3];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = Bech32Charset.IndexOf(lowered[i + 3], StringComparison.Ordinal);
            if (data[i] < 0)
            {
                return false;
            }
        }

        if (data.Length < 7)
        {
            return false;
        }

        // version 0 is encoded with the Bech32 checksum, every later version with Bech32m
        var version = data[0];
        var expected = version == 0 ? Bech32Const : Bech32MConst;
        if (version > 16 || Bech32Polymod(lowered.AsSpan(0, 2), data) != expected)
        {
            return false;
        }

        var programLength = ProgramLength(data.AsSpan(1, data.Length - 7));
        return version == 0 ? programLength is 20 or 32 : programLength is >= 2 and <= 40;
    }

    // the number of bytes the 5-bit groups regroup into, or -1 when they do not: the bits left over
    // must be fewer than five and all zero
    private static int ProgramLength(ReadOnlySpan<int> groups)
    {
        var accumulator = 0;
        var bits = 0;
        var bytes = 0;
        foreach (var group in groups)
        {
            accumulator = ((accumulator << 5) | group) & 0xFFF;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                bytes++;
            }
        }

        var padding = accumulator & ((1 << bits) - 1);
        return bits >= 5 || padding != 0 ? -1 : bytes;
    }

    private static uint Bech32Polymod(ReadOnlySpan<char> prefix, ReadOnlySpan<int> data)
    {
        // the prefix is expanded into its high bits, a zero, then its low bits
        uint checksum = 1;
        foreach (var c in prefix)
        {
            checksum = Bech32Step(checksum, c >> 5);
        }

        checksum = Bech32Step(checksum, 0);
        foreach (var c in prefix)
        {
            checksum = Bech32Step(checksum, c & 31);
        }

        foreach (var value in data)
        {
            checksum = Bech32Step(checksum, value);
        }

        return checksum;
    }

    private static uint Bech32Step(uint checksum, int value)
    {
        var top = checksum >> 25;
        checksum = ((checksum & 0x1FFFFFF) << 5) ^ (uint)value;
        for (var i = 0; i < Bech32Generator.Length; i++)
        {
            if (((top >> i) & 1) != 0)
            {
                checksum ^= Bech32Generator[i];
            }
        }

        return checksum;
    }
}
