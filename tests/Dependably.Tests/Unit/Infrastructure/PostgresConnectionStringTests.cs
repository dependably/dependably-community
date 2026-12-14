using Dependably.Infrastructure;
using Microsoft.Extensions.Configuration;
using Npgsql;
using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace Dependably.Tests.Unit.Infrastructure;

[Trait("Category", "Unit")]
public sealed class PostgresConnectionStringTests
{
    private const string BaseWithoutPassword = "Host=db.internal;Port=5432;Database=dependably;Username=app";
    private const string BaseWithPassword = BaseWithoutPassword + ";Password=embedded-secret";

    private static IConfiguration Config(params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)))
            .Build();

    [Fact]
    public void FromConfiguration_NoConnectionString_ReturnsNull()
    {
        Assert.Null(PostgresConnectionString.FromConfiguration(Config(("DB_PASSWORD", "pw"))));
        Assert.Null(PostgresConnectionString.FromConfiguration(Config(("DB_CONNECTION_STRING", "  "))));
    }

    [Fact]
    public void FromConfiguration_PasswordSuppliedSeparately_IsMergedIn()
    {
        string? merged = PostgresConnectionString.FromConfiguration(Config(
            ("DB_CONNECTION_STRING", BaseWithoutPassword),
            ("DB_PASSWORD", "rotated-secret")));

        var parsed = new NpgsqlConnectionStringBuilder(merged);
        Assert.Equal("rotated-secret", parsed.Password);
        Assert.Equal("db.internal", parsed.Host);
        Assert.Equal("dependably", parsed.Database);
        Assert.Equal("app", parsed.Username);
    }

    [Fact]
    public void FromConfiguration_PasswordOverride_WinsOverEmbeddedPassword()
    {
        string? merged = PostgresConnectionString.FromConfiguration(Config(
            ("DB_CONNECTION_STRING", BaseWithPassword),
            ("DB_PASSWORD", "rotated-secret")));

        var parsed = new NpgsqlConnectionStringBuilder(merged);
        Assert.Equal("rotated-secret", parsed.Password);
        Assert.DoesNotContain("embedded-secret", merged, StringComparison.Ordinal);
    }

    [Fact]
    public void FromConfiguration_UsernameOverride_WinsOverEmbeddedUsername()
    {
        string? merged = PostgresConnectionString.FromConfiguration(Config(
            ("DB_CONNECTION_STRING", BaseWithPassword),
            ("DB_USERNAME", "rotated_user")));

        var parsed = new NpgsqlConnectionStringBuilder(merged);
        Assert.Equal("rotated_user", parsed.Username);
        Assert.Equal("embedded-secret", parsed.Password);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void FromConfiguration_NoOverrides_ReturnsConnectionStringVerbatim(string? emptyOverride)
    {
        string? resolved = PostgresConnectionString.FromConfiguration(Config(
            ("DB_CONNECTION_STRING", BaseWithPassword),
            ("DB_PASSWORD", emptyOverride),
            ("DB_USERNAME", emptyOverride)));

        Assert.Equal(BaseWithPassword, resolved);
    }

    [Fact]
    public void FromConfiguration_PasswordWithConnectionStringMetacharacters_RoundTrips()
    {
        // A generated secret routinely carries ';', '=', and quotes; string concatenation would
        // split it into bogus keywords, the builder must quote it.
        const string password = "a;b=c'd\"e f";

        string? merged = PostgresConnectionString.FromConfiguration(Config(
            ("DB_CONNECTION_STRING", BaseWithoutPassword),
            ("DB_PASSWORD", password)));

        Assert.Equal(password, new NpgsqlConnectionStringBuilder(merged).Password);
    }

    private sealed class CaptureSink : ILogEventSink
    {
        public List<LogEvent> Events { get; } = [];

        public void Emit(LogEvent logEvent) => Events.Add(logEvent);
    }

    private static (string Result, List<LogEvent> Events) Strip(string input)
    {
        var sink = new CaptureSink();
        using var logger = new LoggerConfiguration().WriteTo.Sink(sink).CreateLogger();
        return (PostgresConnectionString.RemoveObsoleteKeywords(input, logger), sink.Events);
    }

    [Theory]
    [InlineData("Host=db;Multiplexing=true;Database=d", "Host=db;Database=d")]
    [InlineData("Multiplexing=true;Host=db;Database=d", "Host=db;Database=d")]
    [InlineData("Host=db;Database=d;Multiplexing=true", "Host=db;Database=d")]
    [InlineData("Host=db;Database=d;Multiplexing=true;", "Host=db;Database=d;")]
    [InlineData("Host=db;MULTIPLEXING=false;Database=d", "Host=db;Database=d")]
    [InlineData("Host=db; multiplexing = true ;Database=d", "Host=db;Database=d")]
    [InlineData("Host=db;Write Coalescing Buffer Threshold Bytes=1000;Database=d", "Host=db;Database=d")]
    [InlineData("Host=db;WriteCoalescingBufferThresholdBytes=1000;Database=d", "Host=db;Database=d")]
    [InlineData("Host=db;write_coalescing_buffer_threshold_bytes=1000;Database=d", "Host=db;Database=d")]
    [InlineData("Host=db;Multiplexing=true;Write Coalescing Buffer Threshold Bytes=5;Database=d", "Host=db;Database=d")]
    public void RemoveObsoleteKeywords_StripsKeywordAndKeepsTheRest(string input, string expected)
    {
        var (result, events) = Strip(input);

        Assert.Equal(expected, result);
        var warning = Assert.Single(events);
        Assert.Equal(LogEventLevel.Warning, warning.Level);
        Assert.DoesNotContain("Host=db", warning.RenderMessage(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Host=db;Password='a;Multiplexing=true;b';Database=d")]
    [InlineData("Host=db;Password=\"x;Multiplexing=true\";Database=d")]
    [InlineData("Host=db;Password='it''s;Multiplexing=true';Database=d")]
    [InlineData("Host=db;Application Name='Multiplexing=true';Database=d")]
    public void RemoveObsoleteKeywords_QuotedValuesAreLeftAlone(string input)
    {
        var (result, events) = Strip(input);

        Assert.Equal(input, result);
        Assert.Empty(events);
    }

    [Fact]
    public void RemoveObsoleteKeywords_QuotedValueBesideRealKeyword_StripsOnlyTheKeyword()
    {
        var (result, events) = Strip("Host=db;Password='a;Multiplexing=true';Multiplexing=true");

        Assert.Equal("Host=db;Password='a;Multiplexing=true'", result);
        Assert.Single(events);
    }

    [Fact]
    public void RemoveObsoleteKeywords_NoKeyword_ReturnsInputUnchangedWithoutWarning()
    {
        const string input = "Host=db;Port=5432;Database=d;Username=u;Timeout=15";
        var (result, events) = Strip(input);

        Assert.Same(input, result);
        Assert.Empty(events);
    }

    [Fact]
    public void FromConfiguration_StripsObsoleteKeywordSoNpgsqlAccepts()
    {
        string? resolved = PostgresConnectionString.FromConfiguration(Config(
            ("DB_CONNECTION_STRING", BaseWithPassword + ";Multiplexing=true"),
            ("DB_PASSWORD", "rotated")));

        var parsed = new NpgsqlConnectionStringBuilder(resolved);
        Assert.Equal("rotated", parsed.Password);
        Assert.Equal("db.internal", parsed.Host);
    }
}
