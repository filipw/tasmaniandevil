using System.Text;

namespace TasmanianDevil.Structured;

/// <summary>
/// Selects which parts of a JSON document <see cref="StructuredEngine"/> analyzes: which paths, and
/// whether property names are analyzed as well as values.
/// <para>
/// <b>Path grammar.</b> A path is the chain of property names leading from the document root to a
/// property, joined by <c>.</c> - for example <c>user.address.city</c>.
/// </para>
/// <list type="bullet">
/// <item><description>
/// The root is written <c>$</c>. On its own it addresses the whole document, including a document
/// that is a bare string, number or array. A path may also start with <c>$.</c>, so
/// <c>$.user.email</c> and <c>user.email</c> are the same path.
/// </description></item>
/// <item><description>
/// Array elements add no segment: every element of the array stored under <c>users</c> is addressed
/// by <c>users</c>, and the <c>email</c> of every element by <c>users.email</c>. Indexes and
/// wildcards (<c>users[0]</c>, <c>users[*]</c>, <c>users.*</c>) are not supported and are rejected.
/// </description></item>
/// <item><description>
/// A path covers the property it names <em>and everything beneath it</em>: <c>user</c> covers
/// <c>user.email</c> and <c>user.address.city</c>, but not <c>username</c>.
/// </description></item>
/// <item><description>
/// Names are compared exactly: case-sensitively, character by character, and nothing is trimmed. A
/// path that names nothing in a document - an optional field that is absent - simply selects nothing
/// there. The one exception is an <see cref="IncludePaths"/> entry that names nothing while the
/// document has a property differing from it only in letter case, and no other entry names that
/// property (<c>User.Email</c> for <c>user.email</c>): that is a mistyped allowlist path which would
/// silently leave the property unanalyzed, and processing the document throws
/// <see cref="ArgumentException"/>. A mistyped <see cref="ExcludePaths"/> entry excludes nothing, so
/// the property is analyzed.
/// </description></item>
/// <item><description>
/// A backslash makes the next character literal. It is required before <c>.</c> <c>\</c> <c>[</c>
/// <c>]</c> <c>*</c> when they are part of a property name, before white space at the start or end
/// of a name, and before a <c>$</c> that is the whole first name: the property <c>"user.email"</c>
/// is <c>user\.email</c>, <c>"a[0]"</c> is <c>a\[0\]</c>, and a top-level property named
/// <c>"$"</c> is <c>\$</c>. No other escape exists.
/// </description></item>
/// <item><description>
/// A segment cannot be empty, so a property whose name is the empty string cannot be named in a
/// path. It still counts as a level of its own (<c>{"": {"b": 1}}</c> is not addressed by
/// <c>b</c>) and is covered by any path that covers its parent.
/// </description></item>
/// </list>
/// <para>
/// Paths always refer to the property names of the input document, whether or not those names are
/// themselves redacted. Paths are validated when they are assigned; an entry that breaks the grammar
/// throws <see cref="ArgumentException"/> naming the list and the entry's index.
/// </para>
/// </summary>
public sealed class JsonRedactionScope
{
    private const char Separator = '.';
    private const char Escape = '\\';
    private const char Root = '$';

    private readonly string[]? _includePaths;
    private readonly string[]? _excludePaths;
    private readonly string[][] _include = [];
    private readonly string[][] _exclude = [];

    /// <summary>
    /// When set and not empty, only what these paths cover is analyzed (an allowlist). When null or
    /// empty, everything is analyzed except what <see cref="ExcludePaths"/> covers.
    /// </summary>
    /// <exception cref="ArgumentException">An entry is null or is not a valid path.</exception>
    public IReadOnlyList<string>? IncludePaths
    {
        get => _includePaths;
        init
        {
            _include = ParseAll(value, nameof(IncludePaths));
            _includePaths = value is null ? null : [.. value];
        }
    }

    /// <summary>
    /// What these paths cover is left exactly as it is (a denylist). Takes precedence over
    /// <see cref="IncludePaths"/>.
    /// </summary>
    /// <exception cref="ArgumentException">An entry is null or is not a valid path.</exception>
    public IReadOnlyList<string>? ExcludePaths
    {
        get => _excludePaths;
        init
        {
            _exclude = ParseAll(value, nameof(ExcludePaths));
            _excludePaths = value is null ? null : [.. value];
        }
    }

    /// <summary>
    /// When true (the default), the name of every property in scope is analyzed like a value, so a
    /// map keyed by e-mail address or ID does not keep its keys in clear. A name in which something
    /// is detected is replaced by the operator output; if that makes two names of one object equal,
    /// the later ones get a numeric suffix (<c>_2</c>, <c>_3</c>, ...) so no property is lost or
    /// shadowed. Set to false to leave every property name as it is - only do that when the names
    /// are a fixed schema.
    /// </summary>
    public bool RedactPropertyNames { get; init; } = true;

    /// <summary>Starts matching the include paths against one document.</summary>
    internal JsonPathList MatchIncludePaths() => new(_include, nameof(IncludePaths));

    /// <summary>Starts matching the exclude paths against one document.</summary>
    internal JsonPathList MatchExcludePaths() => new(_exclude, nameof(ExcludePaths));

    private static string[][] ParseAll(IReadOnlyList<string>? paths, string listName)
    {
        if (paths is null)
        {
            return [];
        }

        var parsed = new string[paths.Count][];
        for (var i = 0; i < parsed.Length; i++)
        {
            if (paths[i] is null)
            {
                throw new ArgumentException($"{listName}[{i}] is null.", listName);
            }

            parsed[i] = Parse(paths[i], listName, i);
        }

        return parsed;
    }

    // splits a path into its unescaped property names; the root is the empty array
    private static string[] Parse(string path, string listName, int index)
    {
        if (path.Length == 0)
        {
            throw Invalid(listName, index, 0, "the path is empty. Use \"$\" to address the document root");
        }

        var position = 0;
        if (path[0] == Root && (path.Length == 1 || path[1] == Separator))
        {
            if (path.Length == 1)
            {
                return [];
            }

            position = 2;
        }

        var segments = new List<string>();
        var segment = new StringBuilder();
        var segmentStart = position;
        var startsWithSpace = false;
        var endsWithSpace = false;

        for (; position <= path.Length; position++)
        {
            if (position == path.Length || path[position] == Separator)
            {
                if (segment.Length == 0)
                {
                    throw Invalid(listName, index, segmentStart,
                        "a property name is missing (a leading, trailing or doubled '.'). Recursive descent ('..') is not supported, " +
                        "and a property whose name is empty cannot be named in a path");
                }

                if (startsWithSpace || endsWithSpace)
                {
                    throw Invalid(listName, index, segmentStart,
                        "a property name starts or ends with white space, which is never trimmed. Remove it, or put a backslash " +
                        "before it if the property name really contains it");
                }

                segments.Add(segment.ToString());
                segment.Clear();
                segmentStart = position + 1;
                continue;
            }

            var c = path[position];
            var literal = false;
            if (c == Escape)
            {
                position++;
                if (position == path.Length || !IsEscapable(path[position]))
                {
                    throw Invalid(listName, index, position - 1,
                        "a backslash must be followed by one of \\ . [ ] * $ or a white-space character");
                }

                c = path[position];
                literal = true;
            }
            else if (c is '[' or ']' or '*')
            {
                throw Invalid(listName, index, position,
                    "array indexes and wildcards are not supported. Array elements add no path segment: write \"users.email\" for the " +
                    "\"email\" of every element of \"users\". If the character is part of a property name, put a backslash before it");
            }

            var space = !literal && char.IsWhiteSpace(c);
            if (segment.Length == 0)
            {
                startsWithSpace = space;
            }

            endsWithSpace = space;
            segment.Append(c);
        }

        return [.. segments];
    }

    private static bool IsEscapable(char c) =>
        c is Escape or Separator or '[' or ']' or '*' or Root || char.IsWhiteSpace(c);

    // the message describes the problem and where it is, but does not repeat the configured path
    private static ArgumentException Invalid(string listName, int index, int position, string problem) =>
        new($"{listName}[{index}] is not a valid path (at character {position}): {problem}.", listName);
}

/// <summary>
/// One of a scope's path lists while it is matched against a single document. Remembers which paths
/// named a property exactly and which only would have with letter case ignored, so that a mistyped
/// path can be told from an optional field that is merely absent.
/// </summary>
internal sealed class JsonPathList
{
    private readonly string[][] _paths;
    private readonly string _listName;
    private readonly bool[] _matched;
    private readonly bool[] _nearMissed;

    public JsonPathList(string[][] paths, string listName)
    {
        _paths = paths;
        _listName = listName;
        _matched = new bool[paths.Length];
        _nearMissed = new bool[paths.Length];
    }

    /// <summary>True when the list has no paths.</summary>
    public bool IsEmpty => _paths.Length == 0;

    /// <summary>
    /// Returns <c>true</c> if a path names exactly the property reached by <paramref name="segments"/>
    /// (the root when empty).
    /// </summary>
    public bool Names(List<string> segments)
    {
        var named = false;
        for (var i = 0; i < _paths.Length; i++)
        {
            if (_paths[i].Length == segments.Count && Same(_paths[i], segments, StringComparison.Ordinal))
            {
                _matched[i] = true;
                named = true;
            }
        }

        if (named)
        {
            return true;
        }

        // a property no path names exactly, but one would with case ignored
        for (var i = 0; i < _paths.Length; i++)
        {
            if (!_nearMissed[i] && _paths[i].Length == segments.Count && Same(_paths[i], segments, StringComparison.OrdinalIgnoreCase))
            {
                _nearMissed[i] = true;
            }
        }

        return false;
    }

    /// <summary>
    /// Throws when a path named nothing in the document while a property differing from it only in
    /// letter case was there: the path would silently select nothing although the caller plainly
    /// meant that property - for an allowlist, PII left in clear.
    /// </summary>
    public void ThrowIfMistyped()
    {
        for (var i = 0; i < _paths.Length; i++)
        {
            if (_nearMissed[i] && !_matched[i])
            {
                throw new ArgumentException(
                    $"{_listName}[{i}] names no property of this document, but the document has a property that differs " +
                    "from it only in letter case. Paths are case-sensitive: write the path exactly as the property names appear.",
                    _listName);
            }
        }
    }

    private static bool Same(string[] path, List<string> segments, StringComparison comparison)
    {
        for (var i = 0; i < path.Length; i++)
        {
            if (!string.Equals(path[i], segments[i], comparison))
            {
                return false;
            }
        }

        return true;
    }
}
