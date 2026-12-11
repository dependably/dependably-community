using System.Net;
using System.Net.Sockets;
using System.Text;
using Dependably.Infrastructure.Mail;
using Dependably.Protocol;
using Dependably.Security;
using MailKit.Security;
using Xunit;

namespace Dependably.Tests.Unit.Mail;

/// <summary>
/// Covers <see cref="SmtpMailSender.ToSecureSocketOptions"/> (the <c>starttls|ssl|none</c> →
/// MailKit <see cref="SecureSocketOptions"/> mapping), the guard-clause validation on
/// <see cref="SmtpMailSender.SendAsync"/>, and the connect-time SSRF guard every send now runs
/// before MailKit ever sees the host. One test drives a complete send against an in-process
/// loopback SMTP listener, which pins the call into MailKit's send API: that the message
/// Dependably builds reaches the relay's DATA stream with its envelope intact. TLS and
/// authentication against a real relay are not exercised here.
/// </summary>
[Trait("Category", "Unit")]
public sealed class SmtpMailSenderTests
{
    [Theory]
    [InlineData("starttls", SecureSocketOptions.StartTls)]
    [InlineData("STARTTLS", SecureSocketOptions.StartTls)]
    [InlineData("ssl", SecureSocketOptions.SslOnConnect)]
    [InlineData("SSL", SecureSocketOptions.SslOnConnect)]
    [InlineData("none", SecureSocketOptions.None)]
    [InlineData("None", SecureSocketOptions.None)]
    // Unrecognized values default to StartTls (the safer choice over an unencrypted connection).
    [InlineData("bogus", SecureSocketOptions.StartTls)]
    public void ToSecureSocketOptions_MapsSecurityVocabulary(string security, SecureSocketOptions expected)
    {
        Assert.Equal(expected, SmtpMailSender.ToSecureSocketOptions(security));
    }

    [Fact]
    public async Task SendAsync_NoRecipients_Throws()
    {
        var sut = new SmtpMailSender(new SsrfConnectCallback(SsrfGuard.IsBlockedIp));
        var transport = new SmtpTransportSettings("smtp.example.com", 587, "starttls", "u", "p", "from@example.com");

        await Assert.ThrowsAsync<ArgumentException>(
            () => sut.SendAsync(transport, [], "subject", "body"));
    }

    [Fact]
    public async Task SendAsync_MissingHost_Throws()
    {
        var sut = new SmtpMailSender(new SsrfConnectCallback(SsrfGuard.IsBlockedIp));
        var transport = new SmtpTransportSettings(null, 587, "starttls", "u", "p", "from@example.com");

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => sut.SendAsync(transport, ["to@example.com"], "subject", "body"));
    }

    [Fact]
    public async Task SendAsync_MissingFromAddress_Throws()
    {
        var sut = new SmtpMailSender(new SsrfConnectCallback(SsrfGuard.IsBlockedIp));
        var transport = new SmtpTransportSettings("smtp.example.com", 587, "starttls", "u", "p", null);

        await Assert.ThrowsAsync<InvalidOperationException>(
            () => sut.SendAsync(transport, ["to@example.com"], "subject", "body"));
    }

    // ── Connect-time SSRF guard ──────────────────────────────────────────────
    //
    // Regression coverage for the SMTP host having no SSRF check at connect time: before this
    // fix, SendAsync handed transport.Host straight to MailKit's SmtpClient.ConnectAsync, which
    // resolves and dials it with no vetting at all — an org admin (tenant:configure, not
    // system-admin) could point the SMTP relay at a cloud-metadata address or any internal
    // host:port and reach it via the test-send endpoint. A blocked host must now be rejected by
    // SmtpMailSender itself, before any DNS lookup or socket connect MailKit could perform.

    [Theory]
    [InlineData("169.254.169.254")]  // cloud metadata endpoint
    [InlineData("127.0.0.1")]        // loopback
    [InlineData("10.0.0.5")]         // RFC 1918 internal service
    public async Task SendAsync_BlockedHost_ThrowsSsrfBlockedException_BeforeAnyNetworkAttempt(string blockedHost)
    {
        var sut = new SmtpMailSender(new SsrfConnectCallback(SsrfGuard.IsBlockedIp));
        var transport = new SmtpTransportSettings(blockedHost, 587, "none", null, null, "from@example.com");

        var ex = await Assert.ThrowsAsync<SsrfBlockedException>(
            () => sut.SendAsync(transport, ["to@example.com"], "subject", "body"));

        Assert.Contains(blockedHost, ex.Message);
    }

    [Fact]
    public async Task SendAsync_HostLiteralBlockedOnlyByPrivatePredicate_RespectsInjectedGuard()
    {
        // The RFC 1918 range is only blocked when the caller wires up the full IsBlockedIp
        // predicate (WEBHOOK_ALLOW_PRIVATE=false, the default); a guard constructed with the
        // excluding-private predicate (WEBHOOK_ALLOW_PRIVATE=true) must let it dial instead of
        // rejecting up front — proving SmtpMailSender defers entirely to whichever predicate DI
        // wired up rather than hardcoding its own block list. A short external cancellation
        // bounds the test's runtime regardless of how the sandbox's network stack reacts to
        // dialing an address nothing is listening on.
        var permissiveGuard = new SsrfConnectCallback(SsrfGuard.IsBlockedIpExcludingPrivate);
        var sut = new SmtpMailSender(permissiveGuard);
        var transport = new SmtpTransportSettings("10.0.0.5", 58925, "none", null, null, "from@example.com");

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        var ex = await Assert.ThrowsAnyAsync<Exception>(
            () => sut.SendAsync(transport, ["to@example.com"], "subject", "body", cts.Token));

        // Allowed past the guard — whatever failure follows (unreachable/refused, or the
        // 500ms bound firing while still trying) is never the guard's own rejection.
        Assert.IsNotType<SsrfBlockedException>(ex);
    }

    [Fact]
    public async Task SendAsync_DeliversEnvelopeAndMessage_ToTheRelay()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var relay = RunSingleSessionRelayAsync(listener, cts.Token);

        var sut = new SmtpMailSender(new SsrfConnectCallback(_ => false));
        var transport = new SmtpTransportSettings("127.0.0.1", port, "none", null, null, "from@example.com");

        await sut.SendAsync(transport, ["to@example.com"], "Quarterly report", "The body line.", cts.Token);

        var received = await relay;
        Assert.Contains(received, l => l.StartsWith("MAIL FROM:<from@example.com>", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(received, l => l.StartsWith("RCPT TO:<to@example.com>", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("Subject: Quarterly report", received);
        Assert.Contains("The body line.", received);
        Assert.Contains("QUIT", received);
    }

    // Speaks just enough SMTP for one unauthenticated, unencrypted submission and returns every
    // line the client sent, DATA payload included.
    private static async Task<List<string>> RunSingleSessionRelayAsync(TcpListener listener, CancellationToken ct)
    {
        var lines = new List<string>();
        using var client = await listener.AcceptTcpClientAsync(ct);
        await using var stream = client.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII);
        await using var writer = new StreamWriter(stream, Encoding.ASCII) { NewLine = "\r\n", AutoFlush = true };

        await writer.WriteLineAsync("220 relay.test ESMTP");
        bool inData = false;
        while (await reader.ReadLineAsync(ct) is { } line)
        {
            lines.Add(line);
            if (inData)
            {
                if (line == ".")
                {
                    inData = false;
                    await writer.WriteLineAsync("250 queued");
                }

                continue;
            }

            string verb = line.Split(' ', ':')[0].ToUpperInvariant();
            switch (verb)
            {
                case "DATA":
                    inData = true;
                    await writer.WriteLineAsync("354 go ahead");
                    break;
                case "QUIT":
                    await writer.WriteLineAsync("221 bye");
                    return lines;
                default:
                    await writer.WriteLineAsync("250 ok");
                    break;
            }
        }

        return lines;
    }
}
