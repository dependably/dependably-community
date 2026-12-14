using System.Text;
using Npgsql;
using Serilog;

namespace Dependably.Infrastructure;

/// <summary>
/// Resolves the Postgres connection string from configuration. <c>DB_CONNECTION_STRING</c> carries
/// the connection; <c>DB_PASSWORD</c> and <c>DB_USERNAME</c>, when set, override the credential
/// inside it. The split exists for orchestrators that inject a secret as its own environment
/// variable and cannot splice it into a larger string (ECS task-definition <c>secrets</c>, a
/// rotated RDS/Aurora managed credential, file-mounted secrets surfaced as variables).
///
/// <para>Every reader of <c>DB_CONNECTION_STRING</c> — the web host and the migration verbs —
/// goes through this type, so the app and the migration tooling cannot disagree about which
/// credential they connect with. The merged string holds the password: never log it.</para>
/// </summary>
public static class PostgresConnectionString
{
    /// <summary>Configuration key for the base connection string.</summary>
    public const string ConnectionStringKey = "DB_CONNECTION_STRING";

    /// <summary>Configuration key whose value, when set, replaces the connection string's password.</summary>
    public const string PasswordKey = "DB_PASSWORD";

    /// <summary>Configuration key whose value, when set, replaces the connection string's username.</summary>
    public const string UsernameKey = "DB_USERNAME";

    /// <summary>
    /// The configured connection string with the credential overrides applied, or null when
    /// <c>DB_CONNECTION_STRING</c> is unset or blank.
    /// </summary>
    public static string? FromConfiguration(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);

        string? baseConnectionString = configuration[ConnectionStringKey];
        return string.IsNullOrWhiteSpace(baseConnectionString)
            ? null
            : ApplyCredentialOverrides(RemoveObsoleteKeywords(baseConnectionString), configuration);
    }

    /// <summary>
    /// Drops the <c>Multiplexing</c> and <c>Write Coalescing Buffer Threshold Bytes</c> keywords,
    /// which Npgsql 11 removed and now rejects, so a connection string written for an older driver
    /// still boots. Matching is case-insensitive and ignores spaces and underscores in the key.
    /// The string is split on <c>;</c> outside quoted values and every other segment is kept
    /// byte for byte; it is never parsed through <see cref="NpgsqlConnectionStringBuilder"/>,
    /// which throws on the removed keywords. A string without them is returned as-is and logs
    /// nothing. Only the keyword names are logged, never the string, which holds the password.
    /// </summary>
    public static string RemoveObsoleteKeywords(string connectionString, Serilog.ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(connectionString);

        var kept = new List<string>();
        var removed = new List<string>();
        var segment = new StringBuilder();
        char quote = '\0';
        bool inValue = false;

        void Flush()
        {
            string text = segment.ToString();
            segment.Clear();
            string key = text.Contains('=', StringComparison.Ordinal) ? text[..text.IndexOf('=', StringComparison.Ordinal)] : text;
            string canonical = key.Replace(" ", string.Empty, StringComparison.Ordinal)
                .Replace("_", string.Empty, StringComparison.Ordinal).Trim();
            if (ObsoleteKeywords.Contains(canonical))
            {
                removed.Add(key.Trim());
            }
            else
            {
                kept.Add(text);
            }
        }

        for (int i = 0; i < connectionString.Length; i++)
        {
            char c = connectionString[i];
            if (quote != '\0')
            {
                if (c == quote && i + 1 < connectionString.Length && connectionString[i + 1] == quote)
                {
                    segment.Append(c).Append(c);
                    i++;
                    continue;
                }

                if (c == quote)
                {
                    quote = '\0';
                }

                segment.Append(c);
                continue;
            }

            if (c == ';')
            {
                Flush();
                inValue = false;
                continue;
            }

            if (c == '=' && !inValue)
            {
                inValue = true;
            }
            else if ((c == '"' || c == '\'') && inValue && IsValueStart(segment))
            {
                quote = c;
            }

            segment.Append(c);
        }

        Flush();

        if (removed.Count == 0)
        {
            return connectionString;
        }

        (logger ?? Log.Logger).Warning(
            "DB_CONNECTION_STRING sets {Keywords}, which Npgsql 11 removed; the keyword is ignored. Remove it from the connection string",
            string.Join(", ", removed));
        return string.Join(';', kept);
    }

    private static readonly HashSet<string> ObsoleteKeywords = new(StringComparer.OrdinalIgnoreCase)
    {
        "Multiplexing",
        "WriteCoalescingBufferThresholdBytes",
    };

    private static bool IsValueStart(StringBuilder segment)
    {
        for (int i = segment.Length - 1; i >= 0; i--)
        {
            if (segment[i] == '=')
            {
                return true;
            }

            if (!char.IsWhiteSpace(segment[i]))
            {
                return false;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns <paramref name="connectionString"/> with <c>DB_USERNAME</c> / <c>DB_PASSWORD</c>
    /// applied. Each override wins over the value embedded in the string; an unset or empty
    /// override leaves the string's own value in place. With neither override set the input is
    /// returned unchanged, not re-serialized.
    /// </summary>
    public static string ApplyCredentialOverrides(string connectionString, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(connectionString);
        ArgumentNullException.ThrowIfNull(configuration);

        string? password = configuration[PasswordKey];
        string? username = configuration[UsernameKey];
        if (string.IsNullOrEmpty(password) && string.IsNullOrEmpty(username))
        {
            return connectionString;
        }

        var builder = new NpgsqlConnectionStringBuilder(connectionString);
        if (!string.IsNullOrEmpty(username))
        {
            builder.Username = username;
        }

        if (!string.IsNullOrEmpty(password))
        {
            builder.Password = password;
        }

        return builder.ConnectionString;
    }
}
