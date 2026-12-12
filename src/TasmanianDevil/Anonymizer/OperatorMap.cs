using TasmanianDevil.Anonymizer.Operators;

namespace TasmanianDevil.Anonymizer;

/// <summary>
/// A caller's operator map, checked once and then resolved per entity type. Building it validates
/// every configured operator, so a bad entry fails the call even when no span of its entity type
/// is present.
/// </summary>
internal sealed class OperatorMap
{
    private readonly IReadOnlyDictionary<string, OperatorConfig>? _operators;
    private readonly OperatorsFactory _factory;
    private readonly OperatorType _type;
    private readonly ResolvedOperator? _default;
    private readonly Dictionary<string, ResolvedOperator?> _byEntityType = new(StringComparer.Ordinal);

    /// <param name="operators">The caller's map, or null.</param>
    /// <param name="factory">Where operator names are looked up.</param>
    /// <param name="type">The direction of the run.</param>
    /// <param name="implicitDefault">The operator used when the map has no default entry; null for none.</param>
    /// <param name="paramName">The caller's parameter name, for exceptions.</param>
    public OperatorMap(
        IReadOnlyDictionary<string, OperatorConfig>? operators,
        OperatorsFactory factory,
        OperatorType type,
        string? implicitDefault,
        string paramName)
    {
        _operators = operators;
        _factory = factory;
        _type = type;

        OperatorConfig? defaultConfig = null;
        if (operators is not null)
        {
            operators.TryGetValue(OperatorConfig.DefaultKey, out defaultConfig);

            foreach (var (key, config) in operators)
            {
                if (config is null)
                {
                    throw new ArgumentException($"The operator map has no configuration for '{key}'.", paramName);
                }

                // 'default' in a case-sensitive map would be an entity type that never occurs, and the
                // fallback the caller meant to set would silently not apply
                if (!ReferenceEquals(config, defaultConfig) &&
                    string.Equals(key, OperatorConfig.DefaultKey, StringComparison.OrdinalIgnoreCase))
                {
                    throw new ArgumentException(
                        $"The operator map key '{key}' is not the reserved fallback key '{OperatorConfig.DefaultKey}'. " +
                        "Keys are matched as the map compares them; spell the fallback key exactly or use a case-insensitive map.",
                        paramName);
                }

                Validate(key, config, paramName);
            }
        }

        if (defaultConfig is not null)
        {
            _default = Resolve(defaultConfig);
        }
        else if (implicitDefault is not null)
        {
            _default = Resolve(new OperatorConfig(implicitDefault));
        }
    }

    /// <summary>
    /// The operator for <paramref name="entityType"/>: its own entry, else the default, else null.
    /// The parameters carry the entity type.
    /// </summary>
    public ResolvedOperator? Find(string entityType)
    {
        if (_byEntityType.TryGetValue(entityType, out var resolved))
        {
            return resolved;
        }

        var source = _operators is not null && _operators.TryGetValue(entityType, out var config)
            ? Resolve(config)
            : _default;

        if (source is not null)
        {
            var parameters = new Dictionary<string, object>(source.Parameters, StringComparer.Ordinal)
            {
                [OperatorParams.EntityType] = entityType,
            };
            resolved = new ResolvedOperator(source.Operator, parameters);
        }

        _byEntityType[entityType] = resolved;
        return resolved;
    }

    private ResolvedOperator Resolve(OperatorConfig config) =>
        new(_factory.Create(config.OperatorName, _type), config.Parameters);

    private void Validate(string key, OperatorConfig config, string paramName)
    {
        try
        {
            var op = _factory.Create(config.OperatorName, _type);

            // the engine sets it for every span; a configured value would be silently overwritten
            if (config.Parameters.ContainsKey(OperatorParams.EntityType))
            {
                throw new ArgumentException($"'{OperatorParams.EntityType}' is set by the engine and cannot be configured.");
            }

            op.Validate(config.Parameters);
        }
        catch (ArgumentException ex)
        {
            // say which entry is wrong; operator messages name parameters, never their values
            throw new ArgumentException($"Invalid operator configuration for '{key}': {ex.Message}", paramName, ex);
        }
    }
}

/// <summary>An operator and the parameters to call it with.</summary>
internal sealed record ResolvedOperator(IOperator Operator, IReadOnlyDictionary<string, object> Parameters);
