# Security Policy

MirageGate is defensive security tooling. We take the security of this repository —
and of the systems it is deployed to protect — seriously. Thank you for helping keep
it and its users safe.

## Supported versions

| Version | Supported          |
|---------|--------------------|
| 1.x     | ✅ best effort     |
| < 1.0   | ❌ pre-release     |

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Use GitHub's private vulnerability reporting instead:

1. Go to the **Security** tab of this repository.
2. Click **"Report a vulnerability"** (private vulnerability reporting).
3. Provide:
   - a description of the issue and its impact,
   - reproduction steps (PoC requests, configs, or code are welcome),
   - the affected component (`core-engine`, `honeypot`, `scripts`, compose/docs),
   - any suggested fix or mitigation, if you have one.

If private reporting is unavailable to you, email the maintainers at
**security@miragegate.example** (placeholder — replace with your monitored address
before publishing) with the subject line `[MIRAGEGATE SECURITY]`.

### What counts as a security issue

- Authentication/authorization bypass on the core API (including the
  `X-Mirage-Secret` canary endpoint or webhook signature scheme).
- Evidence-integrity breaks: ability to forge, rewrite, or replay forensic
  bundles without invalidating their SHA-256.
- Honeypot isolation escapes: anything that lets decoy-surface traffic or
  attacker-controlled content reach the core, the host, or third parties.
- Injection flaws in log parsing (ingestor), settings handling, or exported
  maps/webhooks/STIX output.
- Path traversal, SSRF, or RCE in either container.
- Secrets leakage (webhook secret, canary token, DB contents) via API,
  dashboard, exports, or logs.

### Out of scope

- Findings against deployments the reporter does not own or operate.
- Attacks that require an attacker to already control the host running
  MirageGate with root.
- "Deception works" reports against the honeypot's *intended* behavior: the
  honeypot is deliberately deceptive to attackers (fake secrets, tarpit context,
  canary traps). Report cases where that deception escapes its container or
  affects third parties — not the deception itself.
- The synthetic attacker in `scripts/simulate_artex.py` is a local demo tool;
  it does not touch real systems.

## Response timeline

- **Acknowledgment:** within 72 hours.
- **Triage + severity assessment:** within 7 days.
- **Fix or mitigation target:** within 30 days for high/critical issues;
  best effort otherwise.
- **Credit:** reporters are credited in the release notes and SECURITY
  advisories unless they prefer anonymity.

## Disclosure policy

We practice coordinated disclosure: please give us a reasonable window (90 days
maximum) to ship a fix before any public disclosure. We will keep you informed
of progress and will not take legal action against good-faith security research
that complies with this policy.

## Security-relevant design notes

- The core engine ships **zero CGO** and runs as a **distroless nonroot**
  container; the honeypot runs **read-only rootfs, `cap_drop: ALL`,
  `no-new-privileges`** (see `docs/HONEYPOT_PLAYBOOK.md`).
- Webhook deliveries are **HMAC-SHA256 signed** (`X-MirageGate-Signature`).
- The honeypot callback requires the shared `X-Mirage-Secret` token.
- Evidence bundles are **SHA-256 sealed and append-only**.