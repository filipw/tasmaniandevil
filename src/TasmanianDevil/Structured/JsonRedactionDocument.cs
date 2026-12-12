using System.Buffers;
using System.Globalization;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace TasmanianDevil.Structured;

/// <summary>
/// One analyzable piece of a JSON document: a string value, the raw text of a number, or a property
/// name, together with the names it is stored under (its detection context).
/// </summary>
/// <param name="Token">Index of the token this text was read from.</param>
/// <param name="Object">For a property name, the index of its object's opening token; otherwise -1.</param>
/// <param name="Text">The text to analyze.</param>
/// <param name="Nearest">The closest enclosing property name, if any.</param>
/// <param name="Outer">The property name enclosing <paramref name="Nearest"/>, if any.</param>
internal readonly record struct JsonCandidate(int Token, int Object, string Text, string? Nearest, string? Outer)
{
    /// <summary>True when the text is a property name rather than a value.</summary>
    public bool IsName => Object >= 0;
}

/// <summary>
/// A JSON document kept as its original UTF-8 text plus the position of every token. Redaction
/// replaces individual tokens; every other token is copied to the output byte for byte, so number
/// formats and the escaping of untouched strings and names survive exactly as they were written.
/// </summary>
internal sealed class JsonRedactionDocument
{
    // a lone surrogate must fail rather than be silently turned into U+FFFD
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    // the reader's default limit, stated so that the writer can size its per-depth state from it
    private const int MaxDepth = 64;

    private readonly byte[] _utf8;
    private readonly JsonPathList _include;
    private readonly JsonPathList _exclude;
    private readonly bool _redactNames;
    private readonly List<Token> _tokens = [];
    private readonly List<JsonCandidate> _candidates = [];
    private readonly List<string> _path = [];
    private readonly Dictionary<int, Replacement> _replacements = [];
    private readonly HashSet<int> _renamedObjects = [];

    private JsonRedactionDocument(byte[] utf8, JsonRedactionScope scope)
    {
        _utf8 = utf8;
        _include = scope.MatchIncludePaths();
        _exclude = scope.MatchExcludePaths();
        _redactNames = scope.RedactPropertyNames;
    }

    /// <summary>Everything in scope that should be analyzed, in document order.</summary>
    public IReadOnlyList<JsonCandidate> Candidates => _candidates;

    /// <summary>Reads and validates <paramref name="json"/> and collects what <paramref name="scope"/> selects.</summary>
    /// <exception cref="JsonException">
    /// The text is not valid JSON, is nested deeper than 64 levels, repeats a property name within
    /// one object, or contains an unpaired UTF-16 surrogate. The message never contains document content.
    /// </exception>
    /// <exception cref="ArgumentException">An allowlist path names nothing in the document, but would if letter case were ignored.</exception>
    public static JsonRedactionDocument Parse(string json, JsonRedactionScope scope)
    {
        ArgumentNullException.ThrowIfNull(json);

        byte[] utf8;
        try
        {
            utf8 = StrictUtf8.GetBytes(json);
        }
        catch (EncoderFallbackException)
        {
            throw new JsonException("The JSON text contains an unpaired UTF-16 surrogate.");
        }

        var document = new JsonRedactionDocument(utf8, scope);

        // the reader enforces the grammar, the depth limit, and that nothing follows the document
        var reader = new Utf8JsonReader(utf8, new JsonReaderOptions { MaxDepth = MaxDepth });
        Read(ref reader);
        document.ReadValue(ref reader, new Position(null, null, document._include.Names(document._path), document._exclude.Names(document._path)));
        Read(ref reader);

        // only the allowlist: a mistyped allowlist path leaves PII in clear, whereas a mistyped
        // exclusion merely means the property is analyzed after all, which is the safe direction
        document._include.ThrowIfMistyped();

        return document;
    }

    /// <summary>
    /// Replaces the token <paramref name="candidate"/> was read from with <paramref name="text"/>,
    /// written as a JSON string (for a number, that changes the value's type) or property name.
    /// </summary>
    public void Replace(JsonCandidate candidate, string text)
    {
        // an operator that returns the text as it was (keep) leaves the token alone: a number stays a number
        if (string.Equals(text, candidate.Text, StringComparison.Ordinal))
        {
            return;
        }

        var token = _tokens[candidate.Token];

        // when escaping the original text the minimal way reproduces the token as it was written,
        // the minimal way is how this document escapes, and writing the redacted text the same way
        // keeps every untouched character byte-identical. Otherwise the producer escaped more than
        // it had to (for HTML or ASCII-only transports), and the redacted text is written with the
        // strictest escaping so that nothing it had escaped comes out in clear.
        var minimal = token.Type == JsonTokenType.Number ||
            Encoding.UTF8.GetString(_utf8, token.Start + 1, token.Length - 2) == EscapeMinimal(candidate.Text);

        _replacements[candidate.Token] = new Replacement(text, minimal);
        if (candidate.IsName)
        {
            _renamedObjects.Add(candidate.Object);
        }
    }

    /// <summary>Writes the document with its replacements applied.</summary>
    public string Write(bool indented)
    {
        foreach (var objectToken in _renamedObjects)
        {
            MakeNamesUnique(objectToken);
        }

        var output = new ArrayBufferWriter<byte>(_utf8.Length + 16);
        var newLine = Encoding.UTF8.GetBytes(Environment.NewLine);

        // hasItems[d] tells whether the container open at depth d has had a member written
        var hasItems = new bool[MaxDepth + 2];
        var depth = 0;
        var afterName = false;

        for (var i = 0; i < _tokens.Count; i++)
        {
            var token = _tokens[i];
            if (token.Type is JsonTokenType.EndObject or JsonTokenType.EndArray)
            {
                var hadItems = hasItems[depth];
                depth--;
                if (indented && hadItems)
                {
                    WriteNewLine(output, newLine, depth);
                }

                output.Write(_utf8.AsSpan(token.Start, token.Length));
                continue;
            }

            // a value directly after its name continues that member; anything else starts a new one
            if (afterName)
            {
                afterName = false;
            }
            else if (depth > 0)
            {
                if (hasItems[depth])
                {
                    output.Write(","u8);
                }

                hasItems[depth] = true;
                if (indented)
                {
                    WriteNewLine(output, newLine, depth);
                }
            }

            if (_replacements.TryGetValue(i, out var replacement))
            {
                var escaped = replacement.Minimal ? EscapeMinimal(replacement.Text) : JavaScriptEncoder.Default.Encode(replacement.Text);
                output.Write("\""u8);
                Encoding.UTF8.GetBytes(escaped, output);
                output.Write("\""u8);
            }
            else
            {
                output.Write(_utf8.AsSpan(token.Start, token.Length));
            }

            switch (token.Type)
            {
                case JsonTokenType.PropertyName:
                    output.Write(indented ? ": "u8 : ":"u8);
                    afterName = true;
                    break;

                case JsonTokenType.StartObject:
                case JsonTokenType.StartArray:
                    depth++;
                    hasItems[depth] = false;
                    break;
            }
        }

        return Encoding.UTF8.GetString(output.WrittenSpan);
    }

    private static void WriteNewLine(ArrayBufferWriter<byte> output, byte[] newLine, int depth)
    {
        output.Write(newLine);
        var indentation = output.GetSpan(depth * 2)[..(depth * 2)];
        indentation.Fill((byte)' ');
        output.Advance(indentation.Length);
    }

    // reader is on the first token of a value; returns with it on that value's last token
    private void ReadValue(ref Utf8JsonReader reader, Position position)
    {
        switch (reader.TokenType)
        {
            case JsonTokenType.StartObject:
                var objectToken = AddToken(ref reader);
                var names = new HashSet<string>(StringComparer.Ordinal);
                while (Read(ref reader) && reader.TokenType == JsonTokenType.PropertyName)
                {
                    var name = ReadString(ref reader, needed: true)!;
                    if (!names.Add(name))
                    {
                        // two members with one name make the document ambiguous: which value a
                        // consumer sees depends on the parser, so it cannot be redacted reliably
                        throw new JsonException("The JSON document contains an object with duplicate property names.");
                    }

                    _path.Add(name);
                    var member = new Position(
                        name,
                        position.Nearest,
                        position.Included || _include.Names(_path),
                        position.Excluded || _exclude.Names(_path));

                    var nameToken = AddToken(ref reader);
                    if (_redactNames && InScope(member) && !string.IsNullOrWhiteSpace(name))
                    {
                        // the name is not context for itself; what the object is stored under is
                        _candidates.Add(new JsonCandidate(nameToken, objectToken, name, position.Nearest, position.Outer));
                    }

                    Read(ref reader);
                    ReadValue(ref reader, member);
                    _path.RemoveAt(_path.Count - 1);
                }

                AddToken(ref reader);
                break;

            case JsonTokenType.StartArray:
                // array elements share the path and the names the array is stored under
                AddToken(ref reader);
                while (Read(ref reader) && reader.TokenType != JsonTokenType.EndArray)
                {
                    ReadValue(ref reader, position);
                }

                AddToken(ref reader);
                break;

            case JsonTokenType.String:
                var text = ReadString(ref reader, needed: InScope(position));
                var stringToken = AddToken(ref reader);
                if (InScope(position) && !string.IsNullOrWhiteSpace(text))
                {
                    _candidates.Add(new JsonCandidate(stringToken, -1, text, position.Nearest, position.Outer));
                }

                break;

            case JsonTokenType.Number:
                // the digits exactly as written: a reformatted double would lose precision, leading
                // zeros of the fraction and trailing digits
                var numberToken = AddToken(ref reader);
                if (InScope(position))
                {
                    _candidates.Add(new JsonCandidate(numberToken, -1, Encoding.ASCII.GetString(reader.ValueSpan), position.Nearest, position.Outer));
                }

                break;

            default:
                // true, false and null carry nothing to analyze
                AddToken(ref reader);
                break;
        }
    }

    // the reader's own message can quote the characters it stopped at; say only where it stopped
    private static bool Read(ref Utf8JsonReader reader)
    {
        try
        {
            return reader.Read();
        }
        catch (JsonException e)
        {
            throw new JsonException(
                $"The text is not valid JSON, or is nested deeper than {MaxDepth} levels (line {e.LineNumber}, byte {e.BytePositionInLine}).",
                path: null,
                e.LineNumber,
                e.BytePositionInLine);
        }
    }

    private bool InScope(Position position) =>
        !position.Excluded && (position.Included || _include.IsEmpty);

    private int AddToken(ref Utf8JsonReader reader)
    {
        // strings and names are recorded with their quotes
        var quotes = reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName ? 2 : 0;
        _tokens.Add(new Token(reader.TokenType, (int)reader.TokenStartIndex, reader.ValueSpan.Length + quotes));
        return _tokens.Count - 1;
    }

    // decodes the string or name the reader is on. Every escaped string is decoded even when its text
    // is not needed, so an unpaired surrogate escape is rejected wherever it is
    private static string? ReadString(ref Utf8JsonReader reader, bool needed)
    {
        if (!needed && !reader.ValueIsEscaped)
        {
            return null;
        }

        try
        {
            return reader.GetString();
        }
        catch (InvalidOperationException)
        {
            throw new JsonException("The JSON document contains a string with an unpaired UTF-16 surrogate escape.");
        }
    }

    // redaction can make two names of one object equal (two e-mail keys both become the same tag).
    // Later ones get a numeric suffix so that no member is lost or shadowed; a suffixed name never
    // collides with another member either.
    private void MakeNamesUnique(int objectToken)
    {
        var taken = new HashSet<string>(StringComparer.Ordinal);
        var renamed = new List<int>();
        var nested = 0;
        for (var i = objectToken + 1; ; i++)
        {
            var token = _tokens[i];
            if (token.Type is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                nested++;
            }
            else if (token.Type is JsonTokenType.EndObject or JsonTokenType.EndArray)
            {
                if (nested == 0)
                {
                    break;
                }

                nested--;
            }
            else if (token.Type == JsonTokenType.PropertyName && nested == 0)
            {
                if (_replacements.ContainsKey(i))
                {
                    renamed.Add(i);
                }
                else
                {
                    taken.Add(DecodeName(token));
                }
            }
        }

        // remembering the last suffix used per name keeps a map of many same-typed keys linear
        var lastSuffix = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var i in renamed)
        {
            var replacement = _replacements[i];
            if (taken.Add(replacement.Text))
            {
                continue;
            }

            var suffix = lastSuffix.GetValueOrDefault(replacement.Text, 1);
            string unique;
            do
            {
                suffix++;
                unique = replacement.Text + "_" + suffix.ToString(CultureInfo.InvariantCulture);
            }
            while (!taken.Add(unique));

            lastSuffix[replacement.Text] = suffix;
            _replacements[i] = replacement with { Text = unique };
        }
    }

    private string DecodeName(Token token)
    {
        // a name on its own is a JSON string
        var reader = new Utf8JsonReader(_utf8.AsSpan(token.Start, token.Length));
        reader.Read();
        return reader.GetString()!;
    }

    // escapes only what JSON requires - the quote, the backslash and control characters - leaving
    // everything else, including non-ASCII text and the redaction tags' angle brackets, as it is
    private static string EscapeMinimal(string text)
    {
        StringBuilder? escaped = null;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            string? replacement = c switch
            {
                '"' => "\\\"",
                '\\' => "\\\\",
                '\b' => "\\b",
                '\f' => "\\f",
                '\n' => "\\n",
                '\r' => "\\r",
                '\t' => "\\t",
                < ' ' => "\\u" + ((int)c).ToString("x4", CultureInfo.InvariantCulture),
                _ => null,
            };

            if (char.IsSurrogate(c))
            {
                if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    escaped?.Append(c).Append(text[i + 1]);
                    i++;
                    continue;
                }

                // an operator returned half a surrogate pair; it cannot be written as UTF-8
                replacement = "\\ufffd";
            }

            if (replacement is null)
            {
                escaped?.Append(c);
                continue;
            }

            escaped ??= new StringBuilder(text.Length + 8).Append(text, 0, i);
            escaped.Append(replacement);
        }

        return escaped?.ToString() ?? text;
    }

    private readonly record struct Token(JsonTokenType Type, int Start, int Length);

    private readonly record struct Position(string? Nearest, string? Outer, bool Included, bool Excluded);

    private readonly record struct Replacement(string Text, bool Minimal);
}
