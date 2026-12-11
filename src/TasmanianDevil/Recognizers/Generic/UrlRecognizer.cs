using System.Diagnostics.CodeAnalysis;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes URLs. A URL with a scheme (<c>https://</c>, <c>ftp://</c>, <c>wss://</c>,
/// <c>mysql://</c> - any scheme) is matched in full - credentials, host, port, path, query string
/// and fragment - whatever its host is, so nothing after the host name (a token in the query string,
/// a password in the user-info part) is left behind. A bare host name without a scheme
/// (<c>www.example.org/page</c>) is matched when it ends in a known top-level domain.
/// </summary>
public sealed class UrlRecognizer : PatternRecognizer
{
    // a URL runs to the next whitespace or to a character that delimits it in prose and markup.
    // Characters such as '|', '{', '}' and '\' do occur in real query strings, so they do not end
    // the URL: cutting there would leave the rest of the query string behind.
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string UrlTail = @"[^\s<>""]";

    // one DNS label: letters/digits (and, in practice, underscores), with hyphens allowed inside
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string Label = @"[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?";

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // the scheme starts where the run of letters starts, so "_https://..." and "1https://..."
        // match from the 'h', and "Websitehttps://..." is covered from the 'W'
        new Pattern("Scheme URL", @"(?<![a-z])[a-z][a-z0-9+.-]{1,31}://" + UrlTail + "+", 0.6),

        // the lookbehind anchors the match at the start of a host name (and keeps it off the domain of
        // an email address); each label is scanned once from there, so the pattern is linear however
        // many dots the text has. The last label only has to look like a top-level domain here -
        // RefineMatchLength checks it against the real list.
        new Pattern(
            "Bare domain",
            @"(?<![\p{L}\p{N}_.@-])(?:" + Label + @"\.)+\p{L}{2,24}(?![\p{L}\p{N}_])(?::[0-9]{1,5})?(?:[/?#]" + UrlTail + "*)?",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext = ["url", "website", "link"];

    /// <summary>Initializes a new instance of the <see cref="UrlRecognizer"/> class.</summary>
    public UrlRecognizer(string supportedEntity = "URL", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage)
    {
    }

    /// <inheritdoc />
    protected override int RefineMatchLength(string matchText)
    {
        // a bare domain starts with its host, which cannot contain "://" before the first '/', '?'
        // or '#'; a scheme URL always has it there
        var schemeEnd = matchText.IndexOf("://", StringComparison.Ordinal);
        var pathStart = matchText.AsSpan().IndexOfAny('/', '?', '#');
        var hasScheme = schemeEnd > 0 && schemeEnd == pathStart - 1;

        if (!hasScheme)
        {
            var length = BareDomainLength(matchText);
            if (length <= 0)
            {
                return 0;
            }

            if (length < matchText.Length)
            {
                return length;
            }
        }

        var trimmed = TrimTrailingPunctuation(matchText);
        return hasScheme && trimmed <= schemeEnd + 3 ? 0 : trimmed;
    }

    // the host must end in a known top-level domain. When a later label is not one ("example.com.Then
    // the next sentence"), fall back to the longest leading part of the host that does.
    private static int BareDomainLength(string matchText)
    {
        var hostEnd = matchText.AsSpan().IndexOfAny(":/?#");
        if (hostEnd < 0)
        {
            hostEnd = matchText.Length;
        }

        var host = matchText.AsSpan(0, hostEnd);
        var labelEnd = host.Length;
        while (true)
        {
            var dot = host[..labelEnd].LastIndexOf('.');
            if (dot <= 0)
            {
                return 0;
            }

            var tld = host[(dot + 1)..labelEnd];

            // "sentence.No", "end.Call", "recognizer.Name": a capitalized word after a full stop is a
            // missing space or a member access, not a domain. Domains are written "example.com",
            // "Example.com" or "EXAMPLE.COM" - a top-level domain in Title case is not one of them.
            var isSentenceStart = char.IsUpper(tld[0]) && tld[1..].ContainsAnyInRange('a', 'z');
            if (!isSentenceStart && TopLevelDomains.Contains(tld))
            {
                return labelEnd == host.Length ? matchText.Length : labelEnd;
            }

            labelEnd = dot;
        }
    }

    // sentence punctuation, a closing quote and an unbalanced closing bracket right after a URL
    // belong to the surrounding prose or markup. One pass to count the brackets, one to trim.
    private static int TrimTrailingPunctuation(string matchText)
    {
        var span = matchText.AsSpan();
        var round = span.Count('(') - span.Count(')');
        var square = span.Count('[') - span.Count(']');
        var curly = span.Count('{') - span.Count('}');

        var end = matchText.Length;
        while (end > 0)
        {
            var c = matchText[end - 1];
            if (c is '.' or ',' or ';' or ':' or '!' or '?' or '*' or '\'' or '`')
            {
                end--;
            }
            else if (c == ')' && round < 0)
            {
                round++;
                end--;
            }
            else if (c == ']' && square < 0)
            {
                square++;
                end--;
            }
            else if (c == '}' && curly < 0)
            {
                curly++;
                end--;
            }
            else
            {
                break;
            }
        }

        return end;
    }
}
