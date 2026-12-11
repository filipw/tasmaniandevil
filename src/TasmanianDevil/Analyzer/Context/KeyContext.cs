using System.Text;

namespace TasmanianDevil.Analyzer.Context;

/// <summary>
/// Turns the name a value is stored under - a JSON property, a CSV header, a record key - into
/// context words for detection. In structured data the word that tells a passport number from any
/// other nine digits is the field name, not the text around the value.
/// </summary>
internal static class KeyContext
{
    /// <summary>
    /// Splits each name into its words (<c>customer_ssn</c>, <c>customerSsn</c>, <c>Customer SSN</c>
    /// all yield <c>customer</c> and <c>ssn</c>) and returns them lowercased, together with each
    /// multi-word name as a space-separated phrase so multi-word context entries can match too.
    /// Returns <c>null</c> when there is nothing usable.
    /// </summary>
    public static IReadOnlyList<string>? From(params string?[] names)
    {
        List<string>? context = null;
        var words = new List<string>();
        var word = new StringBuilder();

        foreach (var name in names)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                continue;
            }

            words.Clear();
            word.Clear();

            for (var i = 0; i < name.Length; i++)
            {
                var c = name[i];
                if (!char.IsLetter(c))
                {
                    // digits and punctuation separate words and carry no context themselves
                    Flush(word, words);
                    continue;
                }

                if (word.Length > 0 && char.IsUpper(c))
                {
                    var previous = name[i - 1];
                    var nextIsLower = i + 1 < name.Length && char.IsLower(name[i + 1]);

                    // camelCase boundary, or the last capital of an acronym run ("SSNNumber")
                    if (char.IsLower(previous) || (char.IsUpper(previous) && nextIsLower))
                    {
                        Flush(word, words);
                    }
                }

                word.Append(char.ToLowerInvariant(c));
            }

            Flush(word, words);
            if (words.Count == 0)
            {
                continue;
            }

            context ??= [];
            foreach (var w in words)
            {
                Add(context, w);
            }

            if (words.Count > 1)
            {
                Add(context, string.Join(' ', words));
            }
        }

        return context;
    }

    private static void Flush(StringBuilder word, List<string> words)
    {
        if (word.Length > 0)
        {
            words.Add(word.ToString());
            word.Clear();
        }
    }

    private static void Add(List<string> context, string value)
    {
        if (!context.Contains(value, StringComparer.Ordinal))
        {
            context.Add(value);
        }
    }
}
