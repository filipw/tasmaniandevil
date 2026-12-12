using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Text.RegularExpressions;

namespace TasmanianDevil.Analyzer;

/// <summary>
/// A named regular expression with an associated base confidence score. The expression is checked
/// when the pattern is created and compiled the first time it is used; the compiled
/// <see cref="Regex"/> is cached per set of options and timeout.
/// </summary>
public sealed class Pattern
{
    // keyed by (options, timeout): a recognizer scales its timeout with the input length, so one
    // pattern legitimately has a handful of compiled variants alive at once
    private readonly ConcurrentDictionary<(RegexOptions Options, TimeSpan Timeout), Regex> _compiled = new();

    /// <summary>Initializes a new instance of the <see cref="Pattern"/> class.</summary>
    /// <exception cref="ArgumentException">
    /// <paramref name="name"/> is empty, or <paramref name="regex"/> is not a valid regular expression.
    /// </exception>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="score"/> is not a number between 0 and 1.</exception>
    public Pattern(string name, [StringSyntax(StringSyntaxAttribute.Regex)] string regex, double score)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentException.ThrowIfNullOrEmpty(regex);

        // also rejects NaN, which would pass every later comparison and never reach a threshold
        if (!(score >= EntityRecognizer.MinScore && score <= EntityRecognizer.MaxScore))
        {
            throw new ArgumentOutOfRangeException(nameof(score), "A pattern score must be between 0 and 1.");
        }

        // a malformed pattern should fail where it is written, not on the first text analyzed.
        // Parsing is cheap; the compiled form is still built on first use.
        _ = new Regex(regex, RegexOptions.None, TimeSpan.FromSeconds(1));

        Name = name;
        Regex = regex;
        Score = score;
    }

    /// <summary>The pattern's name (used in explanations).</summary>
    public string Name { get; }

    /// <summary>The regular expression source.</summary>
    [StringSyntax(StringSyntaxAttribute.Regex)]
    public string Regex { get; }

    /// <summary>The base confidence score assigned to matches of this pattern.</summary>
    public double Score { get; }

    /// <summary>
    /// Returns a compiled <see cref="System.Text.RegularExpressions.Regex"/> for the given options
    /// and timeout, caching it. Safe to call concurrently; the timeout is part of the cache key, so
    /// two recognizers sharing a <see cref="Pattern"/> with different timeouts each get their own.
    /// </summary>
    public Regex GetCompiled(RegexOptions options, TimeSpan timeout) =>
        _compiled.GetOrAdd((options, timeout), static (key, source) => new Regex(source, key.Options, key.Timeout), Regex);
}
