# System Locker Bedrock — .NET

Official C#/.NET 8+ client for **[System Locker Bedrock](https://systemlocker.net/documentation/bedrock)**, the
license-verification protocol for software distributed to **untrusted
machines**. Every server response is Ed25519-signed and verified against a
pinned public key before parsing, sessions rotate tokens on every heartbeat,
and each request carries a fresh cryptographic challenge — replay attacks
and forged responses are infeasible even for an attacker who fully controls
the network.

If your code runs on a machine you control, look at the [System Locker Simple](https://systemlocker.net/documentation/simple-auth)
clients instead. For an overview of .NET packaging, device binding, and
payload delivery, see the [C# and .NET Software Licensing guide](https://systemlocker.net/solutions/csharp-dotnet-licensing).

## Install

```sh
dotnet add package SystemLocker.Bedrock
```

**Zero NuGet dependencies** — Ed25519 verification is vendored under
`ThirdParty/Ed25519/` (see its README for design and validation notes).

## Quickstart

```csharp
using SystemLocker.Bedrock;

var client = new BedrockClient(new BedrockConfig
{
    SystemId = "abcdefghijklmnopqrst",             // from the dashboard
    SigningPublicKey = "…base64url Ed25519 key…",  // from the dashboard
    Version = "1.0.0",
});

client.OnHeartbeatFailure(failure =>
{
    Console.WriteLine("session ended: " + failure.Error.Message);
    Environment.Exit(1); // save state and exit — the license is no longer live
});

var result = await client.AuthenticateWithKeyAsync("SL-XXXX-XXXX-XXXX",
    new InitializationOptions { RequestInvisibleFolderToken = true });
if (!result.SessionStarted) return;

// …your protected application logic; heartbeats run on a PeriodicTimer…
await client.ShutdownAsync();
```

## What the client enforces for you

- **Signed responses only.** The Ed25519 signature is verified against the
  pinned key _before_ any parsing; tampered payloads never reach your code.
- **Challenge echoes.** Every init/beat carries a fresh 86-character CSPRNG
  challenge (`RandomNumberGenerator`) that the server must echo exactly.
- **Freshness.** `server_time` must be within `MaxServerClockSkew`
  (default 120 s) of the local clock.
- **Identity binding.** The response's `license_key_hash`/`username_hash`
  must equal the locally computed SHA-256 of the submitted credential.
- **Token rotation.** Init tokens start with `BRK_`, every heartbeat rotates
  to a `BRF_` token; a lost heartbeat response is retried once, idempotently.
- **Denial-only unsigned responses.** Exactly one unsigned response is ever
  accepted: a `SIGNING_KEY_REVOKED` termination, which only ends the session.

Failures throw `BedrockError` whose `Kind` (`ErrorKind.InvalidSignature`,
`ErrorKind.FreshnessViolation`, …) distinguishes infrastructure problems
from attacks from legitimate denials.

## Heartbeats

With `AutomaticHeartbeats = true` (the default) a background `Task` driven
by a `PeriodicTimer` beats every `BeatRate` (25–3600 s). When it fails,
your `OnHeartbeatFailure` hook fires once and the session is dead. Disable
it and `await client.HeartbeatNowAsync()` yourself for manual control.

## Invisible Folder file delivery

```csharp
var folder = client.InvisibleFolder;
var result = await folder.DownloadIfNewAsync("app-assets-v1", lastRevision, "assets.zip");
if (result.Downloaded) lastRevision = result.Revision; // persist this
```

`DownloadAsync` (bytes), `DownloadToFileAsync` (disk, unencrypted),
`GetMetadataAsync`, and `DownloadIfNewAsync` (revision-checked) are
available. Tokens live in memory only and clear on `ShutdownAsync`. See
[Distribute Software and Updates](https://systemlocker.net/solutions/software-distribution-and-updates)
for how Invisible Folder integrates with licensed sessions.

## Google SSO (account authentication)

Accounts created through Google sign-in have no local password on the
server. A `username`/`password` authentication for such an account is
answered with a signed `GOOGLE_SSO_REQUIRED` denial whose payload carries
`sso_url` — the portal where the user completes Google sign-in and receives
a system-specific password (valid 180 days) to use as their account
password. There is no callback; the user transcribes the generated password
into your login form and then attempts to login again.

```csharp
var result = await client.AuthenticateWithPasswordAsync(username, password);
if (result.Response.Code == ResponseCode.GoogleSsoRequired)
{
    // The denial's URL is authoritative; open it in the default browser.
    var portal = result.Response.SsoUrl ?? client.GoogleSsoUrl();
    if (!GoogleSso.OpenUrl(portal))
    {
        Console.WriteLine($"Finish Google sign-in at: {portal}"); // headless fallback
    }
}
```

You can also start the flow before any denial: `client.BeginGoogleSso(out
var opened)` (or `GoogleSso.Begin(systemId, out opened)`) opens the portal
and returns its URL.

## Device identifiers (HWID)

The library derives a hardware ID by default; set `config.Hwid = "1"` only to
explicitly disable device locking.

```csharp
using SystemLocker.Bedrock.Hwid;

config.Hwid = HwidCollector.DeviceHwid();
```

Derives a stable identifier from the machine GUID, hardware UUID, CPU id,
and MAC (Windows and Linux). Passing your own stable value works just as
well — and avoids hardware-enumeration quirks entirely.

### Fault-tolerant HWID (SL-HWID)

SL-HWID is the default device identifier since 1.0.0 — a change from
pre-1.0 versions. It is fault tolerant, cross platform (Windows, macOS,
Linux), and combines **14 hardware factors** by default: any two can fail
or change without changing the HWID, and drifted factors are quietly
re-absorbed after each successful authentication. The point is to prevent
over-fitting to any single machine detail while avoiding over-dependence
on the exact hardware configuration.

Existing pre-v2 HWIDs remain recoverable with their stored schema and
threshold; they migrate to the current schema after a successful commit.

Keep the pre-1.0 behavior with `HwidMode = "legacy"`. A custom `Hwid` value (or "1" to
disable device locking entirely) still wins over both modes.

Default storage is shared by all Bedrock applications for the current user,
so they report the same HWID on the same device. A short-lived interprocess
lock serializes enrollment and refresh; a crashed process's marker is
recovered automatically. Configure a different `SLHwidStore` only when you
deliberately need separate device state. Re-enrolling changes the HWID for
every application sharing that storage.

The HWID determination is deliberately best-effort, but it is expected to
match runs of the same application, and, in most cases, across any
application run on the same device and operating system.

A hard lock chosen when the shared device state is enrolled cannot be
weakened by another application. See the [SL-HWID Integration Guide](https://systemlocker.net/documentation/sl-hwid)
for details on factor recovery and storage layout.

## Documentation

- [Bedrock API Reference](https://systemlocker.net/documentation/bedrock): protocol flow, signing-key verification, and response codes
- [C# and .NET Software Licensing](https://systemlocker.net/solutions/csharp-dotnet-licensing): integrating Bedrock, Nightflyer, and SL-HWID in .NET 8+ apps
- [Protect Against Key Sharing](https://systemlocker.net/solutions/protect-against-key-sharing): combining SL-HWID, verified sessions, and payload gating
- [SL-HWID Integration Guide](https://systemlocker.net/documentation/sl-hwid): fault-tolerant hardware binding across Windows, macOS, and Linux
- [Distribute Software and Updates](https://systemlocker.net/solutions/software-distribution-and-updates): gated downloads and updates via Invisible Folder
- [Server-side Variables Reference](https://systemlocker.net/documentation/variables): retrieving protected configuration values during initialization

## Security

> [!WARNING]
> Watch this repository (Watch → Custom → Releases) and update your
> dependency when a release ships: releases regularly add security
> enhancements.

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately through the
System Locker support channels, not via public issues.
