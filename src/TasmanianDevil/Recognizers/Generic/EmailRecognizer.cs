using System.Diagnostics.CodeAnalysis;
using TasmanianDevil.Analyzer;

namespace TasmanianDevil.Recognizers.Generic;

/// <summary>
/// Recognizes email addresses using a regex, validating that the domain has a fully-qualified
/// name.
/// </summary>
public sealed class EmailRecognizer : PatternRecognizer
{
    // characters of the local part. The query-string delimiters '/', '=', '?' and '&' are legal there
    // too but all but unheard of in real addresses, and including them drags the text in front of an
    // address ("email=jane@...", a whole URL path) into the match.
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string LocalChar = @"[\w.!#$%'*+\-^`{|}~]";

    // the local-part characters that are not word characters
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string LocalPunctuation = @"[.!#$%'*+\-^`{|}~]";

    // underscores are not valid in host names but do occur in internal ones (db_server.corp.example)
    [StringSyntax(StringSyntaxAttribute.Regex)]
    private const string DomainLabel = @"[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?";

    private static readonly IReadOnlyList<Pattern> DefaultPatterns =
    [
        // The address starts at the first word character of its run of local-part characters (the
        // lookbehind skips leading punctuation such as an opening quote), however long that run is:
        // bounce and reply addresses routinely exceed the 64 characters the RFC allows. The run is
        // matched atomically - '@' is not one of its characters, so giving characters back can never
        // help - and only from its start, so each run is scanned once and the pattern stays linear.
        // The domain stops at its last all-letter (or punycode) label, so "jane@example.com-backup"
        // and "jane@example.com2024" are still found.
        new Pattern(
            "Email (Medium)",
            @"(?<=(?<!" + LocalChar + ")" + LocalPunctuation + @"*)\w(?>" + LocalChar + @"*)@(?:" + DomainLabel + @"\.)+(?:xn--[a-z0-9-]{1,59}|\p{L}{2,24})(?!\p{L})",
            0.5),
    ];

    private static readonly IReadOnlyList<string> DefaultContext = ["email"];

    /// <summary>Initializes a new instance of the <see cref="EmailRecognizer"/> class.</summary>
    public EmailRecognizer(string supportedEntity = "EMAIL_ADDRESS", string supportedLanguage = "en")
        : base(supportedEntity, patterns: DefaultPatterns, context: DefaultContext, supportedLanguage: supportedLanguage)
    {
    }

    /// <inheritdoc />
    public override bool? ValidateResult(string patternText)
    {
        ArgumentNullException.ThrowIfNull(patternText);

        var atIndex = patternText.LastIndexOf('@');
        if (atIndex <= 0 || atIndex == patternText.Length - 1)
        {
            return false;
        }

        var domain = patternText[(atIndex + 1)..];
        var dotIndex = domain.LastIndexOf('.');
        if (dotIndex <= 0 || dotIndex == domain.Length - 1)
        {
            return false;
        }

        var tld = domain[(dotIndex + 1)..];
        return tld.StartsWith("xn--", StringComparison.OrdinalIgnoreCase)
            ? tld.Length > 4
            : tld.Length >= 2 && tld.All(char.IsLetter);
    }
}
