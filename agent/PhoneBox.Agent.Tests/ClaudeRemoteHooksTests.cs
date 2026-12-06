using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using PhoneBox.Agent;
using Xunit;

/// <summary>
/// Claude Code on another machine (Settings › AI approvals): its hooks reach the agent over the Wi-Fi port with a key
/// of their own, which opens only the three Claude Code hook endpoints, only in the Authorization header, and only while
/// the switch is on. The phone's key and the webhook key never open them.
/// </summary>
[Collection("Approval request expiry")] // shares the static PhoneLastSeen with ApprovalExpiryTests
public sealed class ClaudeRemoteHooksTests : IDisposable
{
    private static readonly LanConfig Keys = new() { Enabled = true, Port = 8766, Token = "phone-tok", WebhookToken = "webhook-tok", HookToken = "hook-tok" };
    private static readonly string[] HookPaths = [ClaudeHook.Endpoint, ClaudeHook.StopEndpoint, ClaudeHook.ContinuedEndpoint];

    private readonly long _phone = Interlocked.Read(ref ApprovalStore.PhoneLastSeen);
    private readonly string _dir = Directory.CreateTempSubdirectory("pb-claude-remote-").FullName;
    private readonly PushStore _events;
    private readonly ApprovalStore _store;

    public ClaudeRemoteHooksTests()
    {
        _events = new PushStore(NullLogger<PushStore>.Instance, Path.Combine(_dir, "events.json"));
        _store = new ApprovalStore(_events, NullLogger<ApprovalStore>.Instance);
        Interlocked.Exchange(ref ApprovalStore.PhoneLastSeen, long.MaxValue);
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref ApprovalStore.PhoneLastSeen, _phone);
        _events.Dispose();
        Directory.Delete(_dir, recursive: true);
    }

    private static Lan.LanAccess Access(LanConfig lan, string method, string path, string? header, string? query = null,
        bool on = true, string origin = "") =>
        Lan.AuthorizeRequest(lan, method, new PathString(path), origin, header, query, on);

    [Fact]
    public void TheHookKeyOpensTheThreeHookEndpointsAndNothingElse()
    {
        foreach (var path in HookPaths)
            Assert.Equal(Lan.LanAccess.Hook, Access(Keys, "POST", path, "Bearer hook-tok"));
        foreach (var path in new[] { "/api/state", "/api/push/ci", "/api/notify", "/api/settings", "/api/hooks/codex/permission",
            "/api/hooks/claude/permission/x", "/api/claude/remote", "/api/workbuddy/hook" })
            Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", path, "Bearer hook-tok"));
        Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "GET", "/api/state", "Bearer hook-tok"));
    }

    [Fact]
    public void ThePhoneAndWebhookKeysNeverOpenTheHookEndpoints()
    {
        foreach (var path in HookPaths)
        {
            Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", path, "Bearer phone-tok"));
            Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", path, "Bearer webhook-tok"));
            Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", path, null, "webhook-tok"));
            Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", path, null));
        }
        // and the other keys keep working as before
        Assert.Equal(Lan.LanAccess.Phone, Access(Keys, "GET", "/api/state", "Bearer phone-tok"));
        Assert.Equal(Lan.LanAccess.Webhook, Access(Keys, "POST", "/api/push/ci", "Bearer webhook-tok"));
    }

    [Fact]
    public void TheHookKeyIsRefusedOffTheSwitchInAUrlFromABrowserOrWithAnotherMethod()
    {
        Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", ClaudeHook.Endpoint, "Bearer hook-tok", on: false));
        Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", ClaudeHook.Endpoint, null, "hook-tok")); // URLs end up in logs
        Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", ClaudeHook.Endpoint, "Bearer hook-tok", origin: "https://evil.example"));
        Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "GET", ClaudeHook.Endpoint, "Bearer hook-tok"));
        Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", ClaudeHook.Endpoint, "hook-tok")); // not a Bearer header
        Assert.Equal(Lan.LanAccess.Denied, Access(Keys, "POST", ClaudeHook.Endpoint, "Bearer hook-to"));
        var off = new LanConfig { Enabled = false, Port = 8766, Token = "phone-tok", WebhookToken = "webhook-tok", HookToken = "hook-tok" };
        Assert.Equal(Lan.LanAccess.Denied, Access(off, "POST", ClaudeHook.Endpoint, "Bearer hook-tok"));
        var none = new LanConfig { Enabled = true, Port = 8766, Token = "phone-tok", WebhookToken = "webhook-tok", HookToken = "" };
        Assert.Equal(Lan.LanAccess.Denied, Access(none, "POST", ClaudeHook.Endpoint, "Bearer "));
    }

    // a hand-edited config with one value for two keys: the hook key then opens nothing, and the page cannot save it
    [Theory]
    [InlineData("phone-tok", "webhook-tok", "phone-tok")]
    [InlineData("phone-tok", "webhook-tok", "webhook-tok")]
    public void AHookKeySharedWithAnotherKeyOpensNothing(string phone, string webhook, string hook)
    {
        var shared = new LanConfig { Enabled = true, Port = 8766, Token = phone, WebhookToken = webhook, HookToken = hook };
        Assert.Equal(Lan.LanAccess.Denied, Access(shared, "POST", ClaudeHook.Endpoint, $"Bearer {hook}"));
        Assert.True(Program.LanKeysShared($$$"""{"lan":{"token":"{{{phone}}}","webhookToken":"{{{webhook}}}","hookToken":"{{{hook}}}"}}"""));
    }

    [Fact]
    public void TheSettingsPageSavesThreeDifferentKeys()
    {
        Assert.False(Program.LanKeysShared("""{"lan":{"token":"a","webhookToken":"b","hookToken":"c"}}"""));
        Assert.False(Program.LanKeysShared("""{"lan":{"token":"a","webhookToken":"b","hookToken":""}}""")); // a new one is made
    }

    [Fact]
    public void ANewConfigHasItsOwnHookKeyAndTheSwitchOff()
    {
        var store = new ConfigStore(Path.Combine(_dir, "config.json"));
        var c = store.Get();
        Assert.False(c.Claude.RemoteHooks);
        Assert.False(string.IsNullOrWhiteSpace(c.Lan.HookToken));
        Assert.NotEqual(c.Lan.Token, c.Lan.HookToken);
        Assert.NotEqual(c.Lan.WebhookToken, c.Lan.HookToken);
    }

    [Fact]
    public void TheHookKeyIsASecretOfTheSettings()
    {
        var settings = JsonNode.Parse("""{"lan":{"token":"p","webhookToken":"w","hookToken":"h","port":8766}}""")!.AsObject();
        SettingsSecrets.Redact(settings);
        Assert.Null(settings["lan"]!["hookToken"]);
        Assert.Equal(8766, (int)settings["lan"]!["port"]!);

        // a save without it keeps the stored one
        var stored = new AgentConfig { Lan = new LanConfig { Token = "p", WebhookToken = "w", HookToken = "h" } };
        var proposed = new AgentConfig { Lan = new LanConfig { Token = "p", WebhookToken = "w" } };
        Assert.True(SettingsSecrets.Keep(proposed, stored, "{}"));
        Assert.Equal("h", proposed.Lan.HookToken);
    }

    [Theory]
    [InlineData("truenas", "truenas")]
    [InlineData("  nas-01.lan  ", "nas-01.lan")]
    [InlineData("", "another machine")]
    [InlineData(null, "another machine")]
    [InlineData("<script>alert(1)</script>", "scriptalert1script")]
    [InlineData("Claude Code · PC", "ClaudeCodePC")]
    [InlineData("---", "another machine")]
    [InlineData("a-very-long-host-name-that-goes-on-and-on-forever", "a-very-long-host-name-that-goes")]
    public void TheMachineNameIsCleanedToAHostName(string? sent, string label) =>
        Assert.Equal(label, ClaudeHook.MachineLabel(sent));

    [Fact]
    public void ACardFromAnotherMachineSaysWhichMachine()
    {
        Assert.Equal("Claude Code", ClaudeHook.SourceFor(null));
        Assert.Equal("Claude Code · truenas", ClaudeHook.SourceFor("truenas"));
    }

    private Task<string?> Ask(string id, string source, string session, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        return _store.AskAsync(new Approval(id, source, session, "p", "/work/p", "Run a command", "ls", null, now, now + 60_000), ct);
    }

    private static JsonElement Event(string json) => JsonDocument.Parse(json).RootElement.Clone();

    [Fact]
    public async Task AMachineWithdrawsOnlyItsOwnCards()
    {
        using var abort = new CancellationTokenSource();
        // the same session id on this computer and on the other machine
        var local = Ask("local", "Claude Code", "s1", abort.Token);
        var remote = Ask("remote", ClaudeHook.SourceFor("truenas"), "s1", abort.Token);
        var stop = Event("""{"hook_event_name":"UserPromptSubmit","session_id":"s1"}""");

        Assert.Equal(0, ClaudeHook.Continued(stop, _store, ClaudeHook.SourceFor("other-box"))); // nothing of its own
        Assert.Equal(1, ClaudeHook.Continued(stop, _store, ClaudeHook.SourceFor("truenas")));
        Assert.Null(await remote.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(["local"], _store.Snapshot().Select(a => a.Id));
        abort.Cancel();
        await local.WaitAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void TheHooksToCopyHoldThePinButNoKey()
    {
        using var rsa = RSA.Create(2048);
        using var cert = new CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var pin = ClaudeHook.PublicKeyPin(cert);
        Assert.StartsWith("sha256//", pin);
        Assert.Equal(Convert.ToBase64String(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo())), pin["sha256//".Length..]);

        var snippet = ClaudeHook.RemoteHooksSnippet("192.168.1.121", 8766, pin, 120);
        var text = snippet.ToJsonString();
        Assert.DoesNotContain("Bearer", text);
        var hooks = snippet["hooks"]!.AsObject();
        Assert.Equal(["PermissionRequest", "PostToolUse", "UserPromptSubmit", "Stop"], hooks.Select(p => p.Key));
        var commands = hooks.SelectMany(p => p.Value!.AsArray()).SelectMany(g => g!["hooks"]!.AsArray())
            .Select(h => (string)h!["command"]!).ToList();
        Assert.Equal(5, commands.Count);
        foreach (var cmd in commands)
        {
            Assert.Contains($"--pinnedpubkey '{pin}'", cmd);
            Assert.Contains("-H @\"$HOME/.claude/phonebox-hook.key\"", cmd);
            Assert.Contains("X-PhoneBox-Machine: $(hostname)", cmd);
            Assert.StartsWith("curl -s --noproxy '*'", cmd);
            Assert.EndsWith(" || exit 0", cmd);
            Assert.Contains("https://192.168.1.121:8766/api/hooks/claude/", cmd);
        }
        var permission = hooks["PermissionRequest"]![0]!;
        Assert.Equal("*", (string)permission["matcher"]!);
        Assert.Equal(135, (int)permission["hooks"]![0]!["timeout"]!);
        Assert.Contains(ClaudeHook.Endpoint, (string)permission["hooks"]![0]!["command"]!);
        Assert.Equal(10, (int)hooks["PostToolUse"]![0]!["hooks"]![0]!["timeout"]!);

        Assert.Contains("https://[fd7a::1]:8766/", ClaudeHook.RemoteHookCommand("fd7a::1", 8766, pin, ClaudeHook.Endpoint, 3));
    }
}
