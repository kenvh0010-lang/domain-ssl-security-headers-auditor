# Domain SSL, DNS & Security Headers Auditor

**Domain SSL, DNS & Security Headers Auditor** (`domain-ssl-security-headers-auditor`) is a fast, proxy-free security posture inspection Actor built on **Node.js 22 ESM** and **Apify SDK v3**. It evaluates public domains and public IPv4/IPv6 endpoints across three critical security layers—**TLS/SSL certificates**, **DNS email & CA records**, and **HTTP response security headers**—and produces a deterministic **0–100 Security Score** with an **A–F Grade** (or `null` / `N/A` when checks are disabled) and actionable remediation findings.

---

## Why Use This Actor?

Modern security, compliance, and DevOps teams need continuous visibility into external domain hygiene without launching intrusive vulnerability scanners or paying for expensive proxy networks. Because this Actor uses direct, lightweight Node.js 22 `tls`, `dns/promises`, and IP-pinned `http`/`https` socket connections with strict Server-Side Request Forgery (SSRF) and DNS rebinding guards, it audits dozens of domains in seconds.

### Key Capabilities

- **Direct TLS/SSL Handshake Inspection (`port 443`)**:
  - Verifies certificate chain validity (`valid`), hostname identity (`tls.checkServerIdentity`), expiration state (`expired`), and exact `daysRemaining`.
  - Extracts certificate `issuer`, `subjectCN`, `validFrom`, `validTo` (ISO 8601), and negotiated TLS `protocol` (`TLSv1.3`, `TLSv1.2`).
  - Automatically falls back across all validated public IP addresses for multi-homed hosts within the configured timeout deadline if an initial IP fails to connect.
- **DNS & Email Authentication Posture**:
  - Resolves `A` (IPv4), `AAAA` (IPv6), and prioritized `MX` records.
  - Detects **SPF** (`v=spf1` in TXT), **DMARC** (`v=DMARC1` in `_dmarc.<domain>` TXT), and **CAA** records restricting certificate authorities (`issue` / `issuewild`), including **RFC 8659 parent domain climbing** and flagging `iodef`-only CAA configurations.
  - Distinguishes authoritative `NXDOMAIN`/`ENODATA` responses from transient `SERVFAIL`/timeout resolver errors (reporting errors in `dns.errors` without falsely penalizing unverified records).
- **HTTP Security Headers & Genuine HTTPS Redirection**:
  - Follows the full `http://` redirect chain (up to 5 hops) to verify whether plain HTTP genuinely redirects to a working `https://` endpoint without downgrading back to HTTP or failing mid-chain.
  - Inspects **and validates directive syntax/effectiveness** for `Strict-Transport-Security` (HSTS `max-age > 0`), `Content-Security-Policy` (CSP enforcement directives and wildcard checks), `X-Frame-Options` (`DENY` / `SAMEORIGIN`), `X-Content-Type-Options` (`nosniff`), `Referrer-Policy`, and `Permissions-Policy`.
  - Lists missing headers in `missingHeaders` and reports invalid or non-enforcing header directives in `issues`.
- **Proportional 0–100 Scoring, Reachability Separation & Nullable Disabled Scopes**:
  - Combines enabled layers—TLS health (35 pts), HTTP security headers & HTTPS redirect (47 pts), and DNS hardening (18 pts)—and normalizes the score across enabled checks only. Disabled checks return `null` in output fields (`tls`, `dns`, `securityHeaders`, `missingHeaders`, `httpsRedirect`, `reachable`, `tlsReachable`) rather than inflating scores or faking failures.
  - Separates HTTP/HTTPS reachability (`reachable`) from DNS resolution (`dnsResolvable`) and TLS handshake reachability (`tlsReachable`).
- **Hardened IP-Pinned SSRF & DNS Rebinding Protection**:
  - Blocks `localhost`, `.local`, `.internal`, `.localhost`, userinfo credentials (`user:pass@`), non-HTTP/HTTPS schemes, and all private, loopback, link-local, CGNAT, and cloud metadata IPv4/IPv6 ranges (`10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `0.0.0.0/8`, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:` mapped addresses, `64:ff9b::/96` NAT64).
  - Enforces a strict deadline timeout on every `dns.lookup(..., { all: true })` call and **pins the underlying HTTP/HTTPS/TLS socket directly to the validated public IP address** on the initial request and every redirect hop while preserving the original hostname for the `Host` header, TLS SNI, and certificate verification.

---

## MCP (Model Context Protocol) & DevOps Use Cases

This Actor is designed as a zero-friction tool for **AI Agents (via Apify MCP Server)**, **CI/CD pipelines**, and **SecOps workflows**:

1. **AI Agent & MCP Security Assistant**:
   - Connect this Actor to Claude Desktop, Cursor, or custom MCP clients via the Apify MCP Server. Ask your AI assistant: *"Audit our production domains and flag any certificates expiring within 30 days or missing HSTS/CSP headers."*
2. **CI/CD Post-Deployment Verification**:
   - Trigger the Actor automatically after infrastructure or CDN updates (Cloudflare, AWS CloudFront, Nginx, Vercel) to ensure security headers and HTTPS redirects were not accidentally stripped.
3. **B2B Vendor & Third-Party Risk Management (TPRM)**:
   - Screen vendor domains in bulk before onboarding to verify baseline TLS hygiene, SPF/DMARC anti-spoofing protection, and modern browser security policies.
4. **Domain Portfolio & Certificate Expiry Monitoring**:
   - Schedule daily or weekly runs across up to 100 domains per execution to catch expiring SSL certificates or misconfigured DNS records before outages occur.

---

## Pricing (Pay-Per-Event)

This Actor uses Apify's transparent **Pay-Per-Event (PPE)** pricing model via `Actor.pushData(record, 'audited-domain')`:

- **Event Name**: `audited-domain`
- **Suggested Price**: **$0.004 per audited domain** ($4.00 per 1,000 domains)
- Duplicate domains (e.g. `example.com` and `https://example.com/`) are deduplicated by canonical hostname before auditing. Restricted/SSRF-blocked inputs are rejected immediately and are not charged.

---

## Input Configuration

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `domains` | `string[]` | `["example.com", "github.com"]` | Non-empty list of domains, public IPv4/IPv6 literals, or HTTP/HTTPS URLs to audit. |
| `maxDomains` | `integer` | `25` | Maximum unique canonical domains to audit per run (`1`–`100`). |
| `timeoutMs` | `integer` | `10000` | Timeout in milliseconds per network/DNS check (`1000`–`60000`). |
| `checkDns` | `boolean` | `true` | Audit DNS `A`, `AAAA`, `MX`, `SPF`, `DMARC`, and `CAA` records. |
| `checkTls` | `boolean` | `true` | Audit TLS/SSL certificate validity, issuer, expiry, and protocol. |
| `checkHeaders` | `boolean` | `true` | Audit HTTP->HTTPS redirect and response security headers. |

### Example Input

```json
{
  "domains": [
    "example.com",
    "github.com"
  ],
  "maxDomains": 25,
  "timeoutMs": 10000,
  "checkDns": true,
  "checkTls": true,
  "checkHeaders": true
}
```

---

## Output Format

Each audited domain is pushed to the default Dataset via `Actor.pushData(record, 'audited-domain')`, and an aggregated `SUMMARY` object is written to the default Key-Value Store.

### Example Dataset Item

```json
{
  "domain": "github.com",
  "reachable": true,
  "dnsResolvable": true,
  "tlsReachable": true,
  "finalUrl": "https://github.com/",
  "statusCode": 200,
  "httpsRedirect": true,
  "tls": {
    "valid": true,
    "issuer": "Sectigo Limited",
    "subjectCN": "github.com",
    "validFrom": "2026-03-01T00:00:00.000Z",
    "validTo": "2027-03-01T23:59:59.000Z",
    "daysRemaining": 93,
    "protocol": "TLSv1.3",
    "expired": false
  },
  "dns": {
    "a": ["140.82.121.4"],
    "aaaa": [],
    "mx": [
      "aspmx.l.google.com",
      "alt1.aspmx.l.google.com"
    ],
    "spfPresent": true,
    "dmarcPresent": true,
    "caaPresent": true,
    "caaIodefOnly": false,
    "caaInheritedFrom": null,
    "errors": {}
  },
  "securityHeaders": {
    "hsts": "max-age=31536000; includeSubdomains; preload",
    "csp": "default-src 'none'; base-uri 'self'; connect-src 'self'",
    "xFrameOptions": "deny",
    "xContentTypeOptions": "nosniff",
    "referrerPolicy": "origin-when-cross-origin, strict-origin-when-cross-origin",
    "permissionsPolicy": null
  },
  "missingHeaders": [
    "permissions-policy"
  ],
  "securityScore": 95,
  "grade": "A",
  "issues": [
    "Missing Permissions-Policy header"
  ],
  "auditedAt": "2026-11-28T11:55:00.000Z"
}
```
