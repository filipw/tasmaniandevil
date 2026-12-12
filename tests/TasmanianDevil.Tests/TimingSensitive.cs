using Xunit;

namespace TasmanianDevil.Tests;

/// <summary>
/// Test classes that measure how running time grows with input size. They compare two timings, so
/// they must not run while other tests are using the machine's cores: classes in this collection run
/// one after another, and never alongside the rest of the suite.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class TimingSensitive
{
    public const string Name = "Timing";
}
