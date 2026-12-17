<p align="center">
  <img src="https://raw.githubusercontent.com/XSiddhSaraf/signalmoat/main/assets/signalmoat-icon-256.png" alt="SignalMoat logo" width="112" height="112">
</p>

<h1 align="center">SignalMoat.AspNetCore</h1>

SignalMoat middleware for **ASP.NET Core** (.NET 8 and .NET 10).
Know which AI agent is calling your app, decide what each one may do, and get
an alert within seconds when someone probes your app or brute-forces logins.

This package is a thin client with no dependencies beyond ASP.NET Core. The
detection engine runs next to your app as a small service (the "decision
API"), so every language gets exactly the same behaviour.

> Status: alpha (0.5). Start with `mode: monitor` in your policy.

## What it detects

The engine in the decision API does the detecting; this package asks it about
every request. All of it is configured in the same `signalmoat.yaml` as the
other integrations ([full reference](https://github.com/XSiddhSaraf/signalmoat#what-it-detects)):

- **Who is calling:** cryptographically verified AI agents (Web Bot Auth),
  declared bots, scripts and browsers; `Googlebot` or `ChatGPT-User` claims
  checked against the agent's published networks.
- **Per-agent rules and rate limits:** for example "unverified bots may not
  submit forms", "20 sign-ups a minute per network", "the Internet Archive's
  network may read but not POST". Blocks answer 403 or 429.
- **Probing:** honeypot paths and bursts of not-found paths (scanners and AI
  attack agents).
- **Sign-in attacks:** brute force per IP, credential stuffing site-wide,
  password spraying per account, and a successful login right after a burst
  of failures.
- **Hijacked sessions:** a session cookie reused from another device, TLS
  client or country.
- **Sensitive actions:** an MFA device added, a device-code login approved, a
  password reset, and similar.

## 1. Start the decision API

```bash
export SIGNALMOAT_API_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(32))")

# with Docker (from the repository root)
docker compose -f deploy/docker-compose.sidecar.yml up --build

# or with Python
pip install "signalmoat[server]"
signalmoat sidecar --config signalmoat.yaml        # listens on 127.0.0.1:8787
```

Keep it on localhost or a private network: it must never be reachable from
the internet.

## 2. Add the middleware

```csharp
using SignalMoat.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddSignalMoat(options =>
{
    options.Url = new Uri("http://127.0.0.1:8787");
    options.Token = builder.Configuration["SignalMoat:Token"];   // keep it in secrets, not in code
});

var app = builder.Build();

app.UseSignalMoat();   // early: before routing, authentication and your endpoints

app.MapGet("/", (HttpContext context) =>
    $"Hello {context.GetSignalMoatAgent()?.Label}");   // e.g. "declared:GPTBot"

app.Run();
```

Sign-in monitoring uses the response status on the login paths in your
policy (`login.paths`, `failure_statuses`, `success_statuses`). This package
does not forward the `X-SignalMoat-Auth` outcome header yet; use the Node
middleware or the reverse proxy if you need per-account counting.

## Options

| Option | Default | Meaning |
|---|---|---|
| `Url` | required | Base URL of the decision API |
| `Token` | required | The `SIGNALMOAT_API_TOKEN` the decision API was started with |
| `Timeout` | 500 ms | How long to wait for a decision |
| `FailOpen` | `true` | If the decision API is down: `true` lets requests through, `false` answers 503 |

Options are validated when the app starts, so a missing URL or token fails
fast instead of silently disabling protection.

## Behind a load balancer

SignalMoat needs the real client address for IP bans and per-IP login
counting. Pick one:

- Leave ASP.NET Core's forwarded-headers handling off and set
  `trusted_proxy_hops` in the SignalMoat policy to the number of proxies in
  front of your app; or
- call `app.UseForwardedHeaders()` **before** `app.UseSignalMoat()` and keep
  `trusted_proxy_hops: 0`.

Do not do both.

## Development

The test runner starts the real decision API and needs no test-framework
packages:

```bash
pip install -e "../..[server]"
dotnet run -c Release --project tests/SignalMoat.AspNetCore.Tests
```

Licensed under Apache-2.0. See the [main repository](https://github.com/XSiddhSaraf/signalmoat).
