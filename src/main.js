import { Actor, log } from 'apify';
import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { fileURLToPath } from 'node:url';

const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'localhost.localdomain',
    'ip6-localhost',
    'ip6-loopback',
    'metadata.google.internal',
    'metadata',
    'instance-data',
]);

const BLOCKED_SUFFIXES = [
    '.local',
    '.internal',
    '.localhost',
    '.localdomain',
    '.home.arpa',
];

const SECURITY_HEADER_DEFS = [
    { key: 'hsts', header: 'strict-transport-security', label: 'Strict-Transport-Security' },
    { key: 'csp', header: 'content-security-policy', label: 'Content-Security-Policy' },
    { key: 'xFrameOptions', header: 'x-frame-options', label: 'X-Frame-Options' },
    { key: 'xContentTypeOptions', header: 'x-content-type-options', label: 'X-Content-Type-Options' },
    { key: 'referrerPolicy', header: 'referrer-policy', label: 'Referrer-Policy' },
    { key: 'permissionsPolicy', header: 'permissions-policy', label: 'Permissions-Policy' },
];

const VALID_REFERRER_POLICIES = new Set([
    'no-referrer',
    'no-referrer-when-downgrade',
    'origin',
    'origin-when-cross-origin',
    'same-origin',
    'strict-origin',
    'strict-origin-when-cross-origin',
    'unsafe-url',
]);

/**
 * Checks if an IPv4 address belongs to private, loopback, link-local, CGNAT, or reserved ranges.
 */
export function isBlockedIPv4(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return true;
    const octets = parts.map((p) => {
        if (!/^\d+$/.test(p)) return NaN;
        return Number(p);
    });
    if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;

    const [a, b, c] = octets;

    // 0.0.0.0/8 (Current network)
    if (a === 0) return true;
    // 10.0.0.0/8 (Private network)
    if (a === 10) return true;
    // 100.64.0.0/10 (Shared Address Space / CGNAT)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // 127.0.0.0/8 (Loopback)
    if (a === 127) return true;
    // 169.254.0.0/16 (Link-local / Cloud instance metadata 169.254.169.254)
    if (a === 169 && b === 254) return true;
    // 172.16.0.0/12 (Private network)
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if (a === 192 && b === 0 && c === 0) return true;
    // 192.0.2.0/24 (TEST-NET-1)
    if (a === 192 && b === 0 && c === 2) return true;
    // 192.168.0.0/16 (Private network)
    if (a === 192 && b === 168) return true;
    // 198.18.0.0/15 (Benchmark testing)
    if (a === 198 && (b === 18 || b === 19)) return true;
    // 198.51.100.0/24 (TEST-NET-2)
    if (a === 198 && b === 51 && c === 100) return true;
    // 203.0.113.0/24 (TEST-NET-3)
    if (a === 203 && b === 0 && c === 113) return true;
    // 224.0.0.0/4 (Multicast) & 240.0.0.0/4 (Reserved / Broadcast)
    if (a >= 224) return true;

    return false;
}

/**
 * Expands an IPv6 string into 8 16-bit integer groups, or returns null if invalid.
 */
function parseIPv6Groups(ip) {
    let addr = ip.toLowerCase().trim();
    const zoneIdx = addr.indexOf('%');
    if (zoneIdx !== -1) {
        addr = addr.slice(0, zoneIdx);
    }

    // Handle embedded IPv4 at the end (e.g., ::ffff:127.0.0.1 or ::192.168.1.1)
    const lastColon = addr.lastIndexOf(':');
    if (lastColon !== -1 && addr.slice(lastColon + 1).includes('.')) {
        const ipv4Part = addr.slice(lastColon + 1);
        const parts = ipv4Part.split('.').map(Number);
        if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
            return null;
        }
        const high = ((parts[0] << 8) | parts[1]).toString(16);
        const low = ((parts[2] << 8) | parts[3]).toString(16);
        addr = `${addr.slice(0, lastColon)}:${high}:${low}`;
    }

    const halves = addr.split('::');
    if (halves.length > 2) return null;

    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];

    if (halves.length === 1 && left.length !== 8) return null;
    if (halves.length === 2 && left.length + right.length > 7) return null;

    const missing = 8 - (left.length + right.length);
    const full = [...left, ...Array(missing).fill('0'), ...right];
    if (full.length !== 8) return null;

    const nums = [];
    for (const group of full) {
        if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
        nums.push(parseInt(group, 16));
    }
    return nums;
}

/**
 * Checks if an IPv6 address is loopback (::1), unspecified (::), ULA (fc00::/7),
 * link-local (fe80::/10), multicast (ff00::/8), or IPv4-mapped/compatible with a blocked IPv4.
 */
export function isBlockedIPv6(ip) {
    const raw = ip.toLowerCase().trim();
    if (raw === '::1' || raw === '::' || raw === '0:0:0:0:0:0:0:1' || raw === '0:0:0:0:0:0:0:0') {
        return true;
    }

    const groups = parseIPv6Groups(raw);
    if (!groups) return true;

    const isAllZeroPrefix = groups.slice(0, 5).every((g) => g === 0);

    // Unspecified ::/128 or Loopback ::1/128
    if (isAllZeroPrefix && groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
        return true;
    }

    // IPv4-mapped IPv6 (::ffff:0:0/96) or IPv4-compatible (::/96)
    if (isAllZeroPrefix && (groups[5] === 0xffff || groups[5] === 0)) {
        const a = (groups[6] >> 8) & 0xff;
        const b = groups[6] & 0xff;
        const c = (groups[7] >> 8) & 0xff;
        const d = groups[7] & 0xff;
        return isBlockedIPv4(`${a}.${b}.${c}.${d}`);
    }

    // NAT64 well-known prefix 64:ff9b::/96
    if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) {
        const a = (groups[6] >> 8) & 0xff;
        const b = groups[6] & 0xff;
        const c = (groups[7] >> 8) & 0xff;
        const d = groups[7] & 0xff;
        return isBlockedIPv4(`${a}.${b}.${c}.${d}`);
    }

    const first = groups[0];
    // fc00::/7 (Unique Local Address fc00:: - fdff::)
    if ((first & 0xfe00) === 0xfc00) return true;
    // fe80::/10 (Link-local fe80:: - febf::)
    if ((first & 0xffc0) === 0xfe80) return true;
    // ff00::/8 (Multicast)
    if ((first & 0xff00) === 0xff00) return true;
    // 2001:db8::/32 (Documentation)
    if (groups[0] === 0x2001 && groups[1] === 0x0db8) return true;

    return false;
}

/**
 * Checks if any IPv4 or IPv6 literal is private, loopback, link-local, or otherwise restricted.
 */
export function isBlockedIp(ip) {
    if (!ip || typeof ip !== 'string') return true;
    let cleaned = ip.trim();
    if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
        cleaned = cleaned.slice(1, -1);
    }
    const zoneIdx = cleaned.indexOf('%');
    const withoutZone = zoneIdx !== -1 ? cleaned.slice(0, zoneIdx) : cleaned;

    const version = net.isIP(withoutZone);
    if (version === 4) return isBlockedIPv4(withoutZone);
    if (version === 6) return isBlockedIPv6(withoutZone);

    if (withoutZone.toLowerCase().startsWith('::ffff:')) {
        const v4 = withoutZone.slice(7);
        if (net.isIP(v4) === 4) return isBlockedIPv4(v4);
    }
    if (parseIPv6Groups(withoutZone)) {
        return isBlockedIPv6(withoutZone);
    }
    return true;
}

/**
 * Formats a hostname or IP literal for safe inclusion in a URL host segment (wraps IPv6 in brackets).
 */
export function formatHostForUrl(host) {
    if (!host) return '';
    const clean = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
    if (net.isIP(clean) === 6 || clean.includes(':')) {
        return `[${clean}]`;
    }
    return clean;
}

/**
 * Masks userinfo credentials from a raw input string before logging or error reporting.
 */
export function maskSensitiveInput(rawInput) {
    if (typeof rawInput !== 'string') return String(rawInput);
    return rawInput.replace(/(\/\/|^)([^/@\s]+@)/, '$1[REDACTED]@');
}

/**
 * Normalizes a raw domain or URL input into a clean lowercase hostname (or public IP literal),
 * validating scheme, userinfo credentials, and hostname syntax across all branches.
 * Throws an Error with prefix SSRF_BLOCKED if invalid or restricted.
 */
export function normalizeAndValidateDomain(rawInput) {
    if (typeof rawInput !== 'string') {
        throw new Error('SSRF_BLOCKED: Domain input must be a non-empty string');
    }
    const trimmed = rawInput.trim();
    if (!trimmed) {
        throw new Error('SSRF_BLOCKED: Domain input cannot be empty');
    }

    // Reject any raw userinfo before URL parsing across schemeless or scheme-prefixed inputs
    const withoutScheme = trimmed.includes('://') ? trimmed.slice(trimmed.indexOf('://') + 3) : trimmed;
    const authorityPart = withoutScheme.split(/[/?#]/)[0];
    if (authorityPart.includes('@')) {
        throw new Error('SSRF_BLOCKED: Credentials in URL are not allowed');
    }

    // Handle bare unbracketed IPv6 literal inputs (e.g. "2606:4700:4700::1111" or "::ffff:93.184.215.14")
    const bareCandidate = trimmed.startsWith('[') && trimmed.endsWith(']') ? trimmed.slice(1, -1) : trimmed;
    if (!trimmed.includes('://') && !trimmed.includes('/') && (net.isIP(bareCandidate) === 6 || parseIPv6Groups(bareCandidate))) {
        if (isBlockedIp(bareCandidate)) {
            throw new Error(`SSRF_BLOCKED: IP address "${bareCandidate}" is private or restricted`);
        }
        return bareCandidate.toLowerCase();
    }

    let parsed;
    if (trimmed.includes('://')) {
        try {
            parsed = new URL(trimmed);
        } catch {
            throw new Error(`SSRF_BLOCKED: Invalid URL format "${maskSensitiveInput(trimmed)}"`);
        }
    } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !trimmed.includes('/')) {
        const colonIdx = trimmed.indexOf(':');
        const schemeCandidate = trimmed.slice(0, colonIdx).toLowerCase();
        const afterColon = trimmed.slice(colonIdx + 1);
        if (!/^\d+$/.test(afterColon) && schemeCandidate !== 'http' && schemeCandidate !== 'https') {
            throw new Error(`SSRF_BLOCKED: Disallowed scheme "${schemeCandidate}:"`);
        }
        try {
            parsed = new URL(`https://${trimmed}`);
        } catch {
            throw new Error(`SSRF_BLOCKED: Invalid domain "${maskSensitiveInput(trimmed)}"`);
        }
    } else {
        try {
            parsed = new URL(`https://${trimmed}`);
        } catch {
            throw new Error(`SSRF_BLOCKED: Invalid domain "${maskSensitiveInput(trimmed)}"`);
        }
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`SSRF_BLOCKED: Disallowed URL scheme "${parsed.protocol}" (only http/https allowed)`);
    }
    if (parsed.username || parsed.password) {
        throw new Error('SSRF_BLOCKED: Credentials in URL are not allowed');
    }

    let hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    if (hostname.startsWith('[') && hostname.endsWith(']')) {
        hostname = hostname.slice(1, -1);
    }

    if (!hostname) {
        throw new Error('SSRF_BLOCKED: Empty hostname');
    }

    if (BLOCKED_HOSTNAMES.has(hostname)) {
        throw new Error(`SSRF_BLOCKED: Hostname "${hostname}" is restricted`);
    }

    for (const suffix of BLOCKED_SUFFIXES) {
        if (hostname.endsWith(suffix)) {
            throw new Error(`SSRF_BLOCKED: Hostname "${hostname}" matches restricted suffix "${suffix}"`);
        }
    }

    // Check if hostname is an IPv4 or IPv6 literal
    const ipVersion = net.isIP(hostname);
    if (ipVersion !== 0 || hostname.includes(':') || parseIPv6Groups(hostname)) {
        if (isBlockedIp(hostname)) {
            throw new Error(`SSRF_BLOCKED: IP address "${hostname}" is private or restricted`);
        }
        return hostname;
    }

    // Block single-label numeric/hex IP tricks (e.g., 2130706433, 0x7f000001)
    if (/^\d+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname)) {
        throw new Error(`SSRF_BLOCKED: Numeric IP literal "${hostname}" is restricted`);
    }

    const labels = hostname.split('.');
    if (labels.length < 2) {
        throw new Error(`SSRF_BLOCKED: Single-label or internal hostname "${hostname}" is not permitted`);
    }

    const tld = labels[labels.length - 1];
    if (/^\d+$/.test(tld)) {
        if (net.isIP(hostname) !== 4 || isBlockedIPv4(hostname)) {
            throw new Error(`SSRF_BLOCKED: IPv4 address "${hostname}" is private or invalid`);
        }
        return hostname;
    }

    return hostname;
}

/**
 * Helper to wrap a promise with a strict deadline timeout.
 */
async function withTimeout(promise, timeoutMs, label = 'Operation', onTimeout = null) {
    let timer;
    try {
        return await Promise.race([
            promise,
            new Promise((_, reject) => {
                timer = setTimeout(() => {
                    if (typeof onTimeout === 'function') {
                        try {
                            onTimeout();
                        } catch {
                            // ignore cleanup errors
                        }
                    }
                    const err = new Error(`DNS_TIMEOUT: ${label} timed out after ${timeoutMs}ms`);
                    err.code = 'ETIMEOUT';
                    reject(err);
                }, timeoutMs);
            }),
        ]);
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Resolves a hostname using dns.lookup(..., { all: true }) with a strict timeout deadline,
 * and verifies that EVERY returned IP is a public, non-blocked address.
 */
export async function resolveAndValidateHostIps(hostname, lookupFn = dns.lookup, timeoutMs = 10000) {
    const cleanHost = normalizeAndValidateDomain(hostname);

    const ipVer = net.isIP(cleanHost);
    if (ipVer === 4 || ipVer === 6 || cleanHost.includes(':')) {
        if (isBlockedIp(cleanHost)) {
            throw new Error(`SSRF_BLOCKED: IP address "${cleanHost}" is private or restricted`);
        }
        return [{ address: cleanHost, family: ipVer === 4 ? 4 : 6 }];
    }

    const effectiveTimeout = Math.max(100, Number(timeoutMs) || 10000);
    const records = await withTimeout(
        Promise.resolve().then(() => lookupFn(cleanHost, { all: true, verbatim: true })),
        effectiveTimeout,
        `DNS lookup for "${cleanHost}"`,
    );

    if (!Array.isArray(records) || records.length === 0) {
        throw new Error(`DNS_LOOKUP_EMPTY: No IP addresses resolved for "${cleanHost}"`);
    }

    for (const rec of records) {
        const addr = rec?.address;
        if (!addr || isBlockedIp(addr)) {
            throw new Error(`SSRF_BLOCKED: Host "${cleanHost}" resolved to restricted IP "${addr}"`);
        }
    }

    return records;
}

/**
 * Classifies a DNS resolver error as either authoritative absence ('no_data') or transient/network failure ('error').
 */
function classifyDnsError(err) {
    const code = err?.code || '';
    const msg = err?.message || String(err);
    if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'ENOMSG') {
        return { status: 'no_data', error: null };
    }
    return { status: 'error', error: code ? `${code}: ${msg}` : msg };
}

/**
 * Evaluates whether a list of CAA records restricts certificate issuance via issue or issuewild tags.
 */
export function evaluateCaaRecords(records) {
    if (!Array.isArray(records) || records.length === 0) {
        return { hasAny: false, restrictsIssuance: false, iodefOnly: false };
    }
    let hasIssueOrWild = false;
    let hasIodef = false;
    for (const rec of records) {
        if (!rec || typeof rec !== 'object') continue;
        if (typeof rec.issue === 'string' || typeof rec.issuewild === 'string') {
            hasIssueOrWild = true;
        }
        if (typeof rec.iodef === 'string') {
            hasIodef = true;
        }
        if (typeof rec.tag === 'string') {
            const tag = rec.tag.toLowerCase();
            if (tag === 'issue' || tag === 'issuewild') hasIssueOrWild = true;
            if (tag === 'iodef') hasIodef = true;
        }
    }
    return {
        hasAny: records.length > 0,
        restrictsIssuance: hasIssueOrWild,
        iodefOnly: !hasIssueOrWild && hasIodef,
    };
}

/**
 * Performs DNS posture checks: A, AAAA, MX, TXT (SPF), _dmarc TXT (DMARC), and CAA records (including RFC 8659 parent climbing).
 * Distinguishes NXDOMAIN/no-data from SERVFAIL/timeout errors.
 * Automatically configures fallback public DNS servers if the default c-ares resolver points only to 127.0.0.1/::1 and refuses connections.
 */
function createFallbackDnsResolver() {
    try {
        const currentServers = typeof dns.getServers === 'function' ? dns.getServers() : [];
        const onlyLoopback =
            currentServers.length === 0 ||
            currentServers.every((s) => s === '127.0.0.1' || s === '::1' || s.startsWith('127.') || s === '[::1]');
        if (onlyLoopback && typeof dns.Resolver === 'function') {
            const custom = new dns.Resolver();
            custom.setServers(['1.1.1.1', '8.8.8.8', ...currentServers]);
            return custom;
        }
    } catch {
        // Fallback to default dns module
    }
    return dns;
}

export async function checkDomainDns(domain, timeoutMs = 10000, resolver = null) {
    const activeResolver = resolver || createFallbackDnsResolver();
    const cleanHost = normalizeAndValidateDomain(domain);
    const result = {
        a: [],
        aaaa: [],
        mx: [],
        spfPresent: false,
        dmarcPresent: false,
        caaPresent: false,
        caaIodefOnly: false,
        caaInheritedFrom: null,
        errors: {},
    };

    if (net.isIP(cleanHost) !== 0 || cleanHost.includes(':')) {
        if (net.isIP(cleanHost) === 4) {
            result.a = [cleanHost];
        } else {
            result.aaaa = [cleanHost];
        }
        return result;
    }

    const queryWithStatus = async (queryName, fn) => {
        try {
            const data = await withTimeout(
                Promise.resolve().then(() => fn()),
                timeoutMs,
                `DNS ${queryName} query`,
            );
            return { status: 'ok', data: data ?? [] };
        } catch (err) {
            const classified = classifyDnsError(err);
            if (classified.status === 'error') {
                result.errors[queryName] = classified.error;
            }
            return { status: classified.status, data: null };
        }
    };

    const [aRes, aaaaRes, mxRes, txtRes, dmarcRes] = await Promise.all([
        queryWithStatus('a', () => activeResolver.resolve4(cleanHost)),
        queryWithStatus('aaaa', () => activeResolver.resolve6(cleanHost)),
        queryWithStatus('mx', () => activeResolver.resolveMx(cleanHost)),
        queryWithStatus('spf', () => activeResolver.resolveTxt(cleanHost)),
        queryWithStatus('dmarc', () => activeResolver.resolveTxt(`_dmarc.${cleanHost}`)),
    ]);

    if (aRes.status === 'ok' && Array.isArray(aRes.data)) {
        result.a = aRes.data.filter((ip) => typeof ip === 'string');
    }
    if (aaaaRes.status === 'ok' && Array.isArray(aaaaRes.data)) {
        result.aaaa = aaaaRes.data.filter((ip) => typeof ip === 'string');
    }
    if (mxRes.status === 'ok' && Array.isArray(mxRes.data)) {
        result.mx = mxRes.data
            .sort((x, y) => (x.priority ?? 0) - (y.priority ?? 0))
            .map((m) => m.exchange)
            .filter(Boolean);
    }

    if (txtRes.status === 'error') {
        result.spfPresent = null;
    } else if (txtRes.status === 'ok' && Array.isArray(txtRes.data)) {
        const flatTxt = txtRes.data.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)));
        result.spfPresent = flatTxt.some((entry) => /^\s*v=spf1\b/i.test(entry));
    }

    if (dmarcRes.status === 'error') {
        result.dmarcPresent = null;
    } else if (dmarcRes.status === 'ok' && Array.isArray(dmarcRes.data)) {
        const flatDmarc = dmarcRes.data.map((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)));
        result.dmarcPresent = flatDmarc.some((entry) => /^\s*v=DMARC1\b/i.test(entry));
    }

    // RFC 8659 CAA check: climb parent domains if subdomain has no CAA record
    if (typeof activeResolver.resolveCaa === 'function') {
        const labels = cleanHost.split('.');
        let caaEncounteredError = false;
        let caaFound = false;

        for (let i = 0; i <= labels.length - 2; i++) {
            const candidate = labels.slice(i).join('.');
            const caaRes = await queryWithStatus('caa', () => activeResolver.resolveCaa(candidate));
            if (caaRes.status === 'error') {
                caaEncounteredError = true;
                break;
            }
            if (caaRes.status === 'ok' && Array.isArray(caaRes.data) && caaRes.data.length > 0) {
                const evalCaa = evaluateCaaRecords(caaRes.data);
                result.caaPresent = evalCaa.restrictsIssuance;
                result.caaIodefOnly = evalCaa.iodefOnly;
                if (i > 0 && evalCaa.restrictsIssuance) {
                    result.caaInheritedFrom = candidate;
                }
                caaFound = true;
                break;
            }
        }

        if (!caaFound && caaEncounteredError) {
            result.caaPresent = null;
        } else if (caaFound) {
            delete result.errors.caa;
        }
    }

    return result;
}

/**
 * Attempts a single TLS handshake to a validated target IP on port 443.
 */
function attemptTlsHandshake(targetIp, domain, timeoutMs) {
    return new Promise((resolve) => {
        let settled = false;
        const finish = (val) => {
            if (!settled) {
                settled = true;
                resolve(val);
            }
        };

        const isIpLiteral = net.isIP(domain) !== 0;
        const socket = tls.connect({
            host: targetIp,
            port: 443,
            ...(isIpLiteral ? {} : { servername: domain }),
            rejectUnauthorized: false,
            timeout: timeoutMs,
        });

        const timer = setTimeout(() => {
            socket.destroy();
            finish({ connected: false, error: `TLS handshake timed out after ${timeoutMs}ms` });
        }, timeoutMs);

        socket.once('secureConnect', () => {
            clearTimeout(timer);
            try {
                const cert = socket.getPeerCertificate(false);
                const protocol = socket.getProtocol() || null;
                const authorized = socket.authorized === true;
                const authError = socket.authorizationError || null;

                if (!cert || Object.keys(cert).length === 0) {
                    socket.end();
                    finish({
                        connected: true,
                        valid: false,
                        issuer: null,
                        subjectCN: null,
                        validFrom: null,
                        validTo: null,
                        daysRemaining: null,
                        protocol,
                        expired: false,
                        authError: authError ? String(authError) : 'No peer certificate presented',
                    });
                    return;
                }

                const issuerObj = cert.issuer || {};
                const subjectObj = cert.subject || {};
                const issuer = issuerObj.O || issuerObj.CN || null;
                const subjectCN = subjectObj.CN || null;

                let validFrom = null;
                let validTo = null;
                let daysRemaining = null;
                let expired = false;

                if (cert.valid_from) {
                    const fromDate = new Date(cert.valid_from);
                    if (!Number.isNaN(fromDate.getTime())) {
                        validFrom = fromDate.toISOString();
                    }
                }
                if (cert.valid_to) {
                    const toDate = new Date(cert.valid_to);
                    if (!Number.isNaN(toDate.getTime())) {
                        validTo = toDate.toISOString();
                        const diffMs = toDate.getTime() - Date.now();
                        daysRemaining = Math.floor(diffMs / (1000 * 60 * 60 * 24));
                        expired = diffMs < 0;
                    }
                }

                let hostnameMatches = true;
                if (!isIpLiteral) {
                    const verifyErr = tls.checkServerIdentity(domain, cert);
                    if (verifyErr) {
                        hostnameMatches = false;
                    }
                }

                const valid = Boolean(authorized && hostnameMatches && !expired && (daysRemaining === null || daysRemaining >= 0));
                socket.end();
                finish({
                    connected: true,
                    valid,
                    issuer,
                    subjectCN,
                    validFrom,
                    validTo,
                    daysRemaining,
                    protocol,
                    expired,
                    authError: !valid && authError ? String(authError) : null,
                });
            } catch (err) {
                socket.destroy();
                finish({ connected: false, error: err?.message || String(err) });
            }
        });

        socket.once('timeout', () => {
            clearTimeout(timer);
            socket.destroy();
            finish({ connected: false, error: `TLS socket timeout after ${timeoutMs}ms` });
        });

        socket.once('error', (err) => {
            clearTimeout(timer);
            socket.destroy();
            finish({ connected: false, error: err?.message || String(err) });
        });
    });
}

/**
 * Performs a direct TLS handshake to port 443 after validating resolved IPs against SSRF.
 * Tries multiple validated IPs sequentially within the deadline if an earlier IP fails.
 */
export async function checkDomainTls(domain, timeoutMs = 10000, lookupFn = dns.lookup, prevalidatedRecords = null) {
    const cleanDomain = normalizeAndValidateDomain(domain);
    const defaultTls = {
        valid: false,
        issuer: null,
        subjectCN: null,
        validFrom: null,
        validTo: null,
        daysRemaining: null,
        protocol: null,
        expired: false,
    };

    const records = prevalidatedRecords || (await resolveAndValidateHostIps(cleanDomain, lookupFn, timeoutMs));
    const deadline = Date.now() + timeoutMs;
    let bestHandshake = null;

    for (let i = 0; i < records.length; i++) {
        const remaining = deadline - Date.now();
        if (remaining <= 100) break;
        const perIpTimeout = Math.max(250, Math.min(remaining, Math.ceil(timeoutMs / Math.max(1, records.length - i))));
        const targetIp = records[i].address;

        const attempt = await attemptTlsHandshake(targetIp, cleanDomain, perIpTimeout);
        if (attempt.connected) {
            bestHandshake = attempt;
            if (attempt.valid) {
                break;
            }
        }
    }

    if (!bestHandshake) {
        return defaultTls;
    }

    return {
        valid: bestHandshake.valid,
        issuer: bestHandshake.issuer,
        subjectCN: bestHandshake.subjectCN,
        validFrom: bestHandshake.validFrom,
        validTo: bestHandshake.validTo,
        daysRemaining: bestHandshake.daysRemaining,
        protocol: bestHandshake.protocol,
        expired: bestHandshake.expired,
    };
}

/**
 * Performs an HTTP or HTTPS request pinned directly to a pre-validated IP address
 * using a custom lookup callback, while keeping the original hostname for the Host header,
 * TLS SNI servername, and certificate identity verification.
 */
export function pinnedHttpRequest(urlObj, validatedRecords, timeoutMs) {
    return new Promise((resolve, reject) => {
        const isHttps = urlObj.protocol === 'https:';
        const targetRecord = validatedRecords[0];
        const pinnedIp = targetRecord.address;
        const pinnedFamily = targetRecord.family || (net.isIP(pinnedIp) === 6 ? 6 : 4);

        let rawHostname = urlObj.hostname;
        if (rawHostname.startsWith('[') && rawHostname.endsWith(']')) {
            rawHostname = rawHostname.slice(1, -1);
        }
        const isIpLiteral = net.isIP(rawHostname) !== 0;
        const port = urlObj.port ? Number(urlObj.port) : isHttps ? 443 : 80;

        const pinnedLookup = (_hostname, options, cb) => {
            const callback = typeof options === 'function' ? options : cb;
            const opts = typeof options === 'object' && options !== null ? options : {};
            if (opts.all) {
                callback(null, [{ address: pinnedIp, family: pinnedFamily }]);
            } else {
                callback(null, pinnedIp, pinnedFamily);
            }
        };

        const agent = isHttps
            ? new https.Agent({ keepAlive: false, lookup: pinnedLookup })
            : new http.Agent({ keepAlive: false, lookup: pinnedLookup });

        const reqOptions = {
            protocol: urlObj.protocol,
            hostname: rawHostname,
            port,
            path: `${urlObj.pathname || '/'}${urlObj.search || ''}`,
            method: 'GET',
            agent,
            lookup: pinnedLookup,
            timeout: timeoutMs,
            headers: {
                Host: urlObj.host,
                'User-Agent': 'Apify-Domain-Security-Auditor/1.0 (+https://apify.com)',
                Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                Connection: 'close',
            },
            ...(isHttps
                ? {
                      servername: isIpLiteral ? undefined : rawHostname,
                      rejectUnauthorized: true,
                  }
                : {}),
        };

        let settled = false;
        const finishError = (err) => {
            if (!settled) {
                settled = true;
                agent.destroy();
                reject(err);
            }
        };

        const timer = setTimeout(() => {
            req.destroy();
            finishError(new Error(`HTTP request to ${urlObj.href} timed out after ${timeoutMs}ms`));
        }, timeoutMs);

        const transport = isHttps ? https : http;
        const req = transport.request(reqOptions, (res) => {
            const headersObj = new Headers();
            for (const [k, v] of Object.entries(res.headers)) {
                if (Array.isArray(v)) {
                    headersObj.set(k, v.join(', '));
                } else if (typeof v === 'string') {
                    headersObj.set(k, v);
                }
            }

            // Drain up to a small chunk and abort body download since we only inspect status and headers
            res.once('data', () => {
                res.destroy();
            });
            res.once('close', () => {
                clearTimeout(timer);
                if (!settled) {
                    settled = true;
                    agent.destroy();
                    resolve({
                        status: res.statusCode || 0,
                        headers: headersObj,
                        pinnedIp,
                    });
                }
            });
            res.once('end', () => {
                clearTimeout(timer);
                if (!settled) {
                    settled = true;
                    agent.destroy();
                    resolve({
                        status: res.statusCode || 0,
                        headers: headersObj,
                        pinnedIp,
                    });
                }
            });
            res.once('error', () => {
                clearTimeout(timer);
                if (!settled) {
                    settled = true;
                    agent.destroy();
                    resolve({
                        status: res.statusCode || 0,
                        headers: headersObj,
                        pinnedIp,
                    });
                }
            });
            res.resume();
        });

        req.once('timeout', () => {
            clearTimeout(timer);
            req.destroy();
            finishError(new Error(`HTTP socket timeout for ${urlObj.href} after ${timeoutMs}ms`));
        });

        req.once('error', (err) => {
            clearTimeout(timer);
            finishError(err);
        });

        req.end();
    });
}

/**
 * Executes a single hop request with IP pinning.
 * If a custom mock fetchFn is supplied (in unit tests), passes the validated pinnedIp in options
 * and uses an undici-compatible or custom dispatcher so no second unvalidated DNS lookup occurs.
 */
async function executePinnedHop(currentUrl, validatedRecords, timeoutMs, fetchFn) {
    const parsed = new URL(currentUrl);
    if (fetchFn && fetchFn !== globalThis.fetch) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            return await fetchFn(currentUrl, {
                method: 'GET',
                redirect: 'manual',
                signal: controller.signal,
                pinnedIp: validatedRecords[0].address,
                pinnedFamily: validatedRecords[0].family,
                validatedRecords,
                headers: {
                    Host: parsed.host,
                    'User-Agent': 'Apify-Domain-Security-Auditor/1.0 (+https://apify.com)',
                    Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                },
            });
        } finally {
            clearTimeout(timer);
        }
    }

    // When multiple IPs exist, try sequentially if connection fails
    let lastErr;
    for (let i = 0; i < validatedRecords.length; i++) {
        try {
            return await pinnedHttpRequest(parsed, [validatedRecords[i]], timeoutMs);
        } catch (err) {
            lastErr = err;
        }
    }
    throw lastErr || new Error(`Failed to connect to ${currentUrl}`);
}

/**
 * Fetches a URL with manual redirect following (max 5 hops), validating every hop's scheme,
 * userinfo credentials, hostname, and resolved DNS IP addresses BEFORE connecting,
 * and pinning the socket connection directly to the validated IP address.
 */
export async function safeFetchWithRedirects(initialUrl, timeoutMs, lookupFn = dns.lookup, fetchFn = null, maxRedirects = 5) {
    let currentUrl = initialUrl;
    const chain = [];

    for (let hop = 0; hop <= maxRedirects; hop++) {
        let parsed;
        try {
            parsed = new URL(currentUrl);
        } catch {
            throw new Error(`SSRF_BLOCKED: Invalid redirect URL "${maskSensitiveInput(currentUrl)}"`);
        }

        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
            throw new Error(`SSRF_BLOCKED: Disallowed redirect protocol "${parsed.protocol}"`);
        }
        if (parsed.username || parsed.password) {
            throw new Error('SSRF_BLOCKED: Credentials in URL are not allowed');
        }

        // Validate hostname and resolve + validate IPs with timeout BEFORE connecting
        const validatedRecords = await resolveAndValidateHostIps(parsed.hostname, lookupFn, timeoutMs);

        const response = await executePinnedHop(currentUrl, validatedRecords, timeoutMs, fetchFn);
        const status = response.status;
        chain.push({
            url: currentUrl,
            protocol: parsed.protocol,
            status,
            pinnedIp: validatedRecords[0].address,
        });

        if (status >= 300 && status < 400) {
            const location = response.headers.get('location');
            if (!location) {
                return { response, finalUrl: currentUrl, chain };
            }
            const nextParsed = new URL(location, currentUrl);
            if (nextParsed.protocol !== 'http:' && nextParsed.protocol !== 'https:') {
                throw new Error(`SSRF_BLOCKED: Disallowed redirect protocol "${nextParsed.protocol}"`);
            }
            if (nextParsed.username || nextParsed.password) {
                throw new Error('SSRF_BLOCKED: Credentials in redirect URL are not allowed');
            }
            currentUrl = nextParsed.toString();
            continue;
        }

        return { response, finalUrl: currentUrl, chain };
    }

    throw new Error(`Maximum redirect limit (${maxRedirects}) exceeded`);
}

/**
 * Validates the syntax and security effectiveness of each security response header.
 */
export function validateSecurityHeaderValue(key, rawValue) {
    if (!rawValue || typeof rawValue !== 'string' || !rawValue.trim()) {
        return { present: false, valid: false, reason: 'Missing header' };
    }
    const val = rawValue.trim();

    switch (key) {
        case 'hsts': {
            const match = val.match(/(?:^|;)\s*max-age\s*=\s*"?(\d+)"?/i);
            if (!match) {
                return { present: true, valid: false, reason: 'Strict-Transport-Security is missing a valid max-age directive' };
            }
            const maxAge = Number(match[1]);
            if (!Number.isFinite(maxAge) || maxAge <= 0) {
                return { present: true, valid: false, reason: `Strict-Transport-Security has non-enforcing max-age=${maxAge}` };
            }
            return { present: true, valid: true, maxAge };
        }
        case 'xContentTypeOptions': {
            if (val.toLowerCase() !== 'nosniff') {
                return { present: true, valid: false, reason: `Invalid X-Content-Type-Options value "${val}" (expected "nosniff")` };
            }
            return { present: true, valid: true };
        }
        case 'xFrameOptions': {
            const upper = val.toUpperCase();
            if (upper !== 'DENY' && upper !== 'SAMEORIGIN') {
                return { present: true, valid: false, reason: `Invalid or deprecated X-Frame-Options value "${val}" (expected DENY or SAMEORIGIN)` };
            }
            return { present: true, valid: true };
        }
        case 'referrerPolicy': {
            const tokens = val
                .split(',')
                .map((t) => t.trim().toLowerCase())
                .filter(Boolean);
            if (tokens.length === 0 || !tokens.every((t) => VALID_REFERRER_POLICIES.has(t))) {
                return { present: true, valid: false, reason: `Invalid Referrer-Policy value "${val}"` };
            }
            const effective = tokens[tokens.length - 1];
            if (effective === 'unsafe-url') {
                return { present: true, valid: false, reason: 'Referrer-Policy uses insecure "unsafe-url" policy' };
            }
            return { present: true, valid: true };
        }
        case 'csp': {
            const directives = val
                .split(';')
                .map((d) => d.trim())
                .filter(Boolean);
            if (directives.length === 0) {
                return { present: true, valid: false, reason: 'Empty Content-Security-Policy header' };
            }
            const hasRecognizedDirective = directives.some((d) =>
                /^(default-src|script-src|object-src|base-uri|frame-ancestors|img-src|style-src|connect-src|font-src|form-action|upgrade-insecure-requests|block-all-mixed-content)\b/i.test(d),
            );
            if (!hasRecognizedDirective) {
                return { present: true, valid: false, reason: 'Content-Security-Policy contains no recognized enforcement directives' };
            }
            // Check if default-src or script-src allows unrestricted wildcard '*' or both unsafe-inline and unsafe-eval without strict-dynamic/nonce
            const weakWildcard = directives.some((d) => /^(default-src|script-src)\s+\*(\s|$)/i.test(d));
            if (weakWildcard) {
                return { present: true, valid: false, weak: true, reason: 'Content-Security-Policy allows unrestricted wildcard (*) in default-src/script-src' };
            }
            return { present: true, valid: true };
        }
        case 'permissionsPolicy': {
            if (!/[a-z0-9-]+\s*=\s*\([^)]*\)/i.test(val)) {
                return { present: true, valid: false, reason: `Invalid Permissions-Policy syntax "${val}"` };
            }
            return { present: true, valid: true };
        }
        default:
            return { present: true, valid: true };
    }
}

/**
 * Extracts security headers, missing header names, and invalid/weak header diagnostics from a Fetch Headers object.
 */
export function extractSecurityHeaders(headers) {
    const securityHeaders = {
        hsts: null,
        csp: null,
        xFrameOptions: null,
        xContentTypeOptions: null,
        referrerPolicy: null,
        permissionsPolicy: null,
    };
    const missingHeaders = [];
    const headerValidation = {};

    for (const def of SECURITY_HEADER_DEFS) {
        const val = headers ? headers.get(def.header) : null;
        if (val && val.trim()) {
            securityHeaders[def.key] = val.trim();
            headerValidation[def.key] = validateSecurityHeaderValue(def.key, val.trim());
        } else {
            missingHeaders.push(def.header);
            headerValidation[def.key] = { present: false, valid: false, reason: `Missing ${def.label} header` };
        }
    }

    return { securityHeaders, missingHeaders, headerValidation };
}

/**
 * Checks HTTP -> HTTPS redirection and inspects HTTPS security headers.
 * Verifies the complete HTTP redirect chain to ensure it reaches a valid HTTPS destination
 * and does not downgrade back to HTTP or fail mid-chain.
 */
export async function checkDomainHttpAndHeaders(domain, timeoutMs = 10000, lookupFn = dns.lookup, fetchFn = null) {
    const cleanDomain = normalizeAndValidateDomain(domain);
    const urlHost = formatHostForUrl(cleanDomain);

    let reachable = false;
    let finalUrl = null;
    let statusCode = null;
    let httpsRedirect = false;
    let securityHeaders = {
        hsts: null,
        csp: null,
        xFrameOptions: null,
        xContentTypeOptions: null,
        referrerPolicy: null,
        permissionsPolicy: null,
    };
    let missingHeaders = SECURITY_HEADER_DEFS.map((d) => d.header);
    let headerValidation = {};

    // 1. Follow the full HTTP redirect chain from http://<host>/ to verify genuine HTTP -> HTTPS redirect
    let httpChainResult = null;
    try {
        httpChainResult = await safeFetchWithRedirects(
            `http://${urlHost}/`,
            Math.min(timeoutMs, 8000),
            lookupFn,
            fetchFn,
        );
        const firstHop = httpChainResult.chain?.[0];
        const sawRedirectOnHttp = Boolean(firstHop && firstHop.status >= 300 && firstHop.status < 400);
        const endedOnHttps = Boolean(httpChainResult.finalUrl && httpChainResult.finalUrl.startsWith('https://'));
        // Only mark httpsRedirect = true when HTTP actually redirected and the final completed hop is HTTPS
        if (sawRedirectOnHttp && endedOnHttps) {
            httpsRedirect = true;
        }
    } catch (err) {
        if (err?.message?.startsWith('SSRF_BLOCKED')) {
            throw err;
        }
        // If HTTP chain failed (e.g. redirect loop, port 80 closed, or unreachable target), httpsRedirect remains false
        httpsRedirect = false;
    }

    // 2. Fetch HTTPS directly (or reuse completed HTTPS result from HTTP redirect chain if identical)
    try {
        const { response, finalUrl: resolvedFinalUrl } = await safeFetchWithRedirects(
            `https://${urlHost}/`,
            timeoutMs,
            lookupFn,
            fetchFn,
        );
        reachable = true;
        finalUrl = resolvedFinalUrl;
        statusCode = response.status;
        const extracted = extractSecurityHeaders(response.headers);
        securityHeaders = extracted.securityHeaders;
        missingHeaders = extracted.missingHeaders;
        headerValidation = extracted.headerValidation;
    } catch (err) {
        if (err?.message?.startsWith('SSRF_BLOCKED')) {
            throw err;
        }
        // Fallback to HTTP result if port 80 succeeded earlier
        if (httpChainResult) {
            reachable = true;
            finalUrl = httpChainResult.finalUrl;
            statusCode = httpChainResult.response.status;
            httpsRedirect = Boolean(
                httpChainResult.chain?.[0]?.status >= 300 &&
                    httpChainResult.chain?.[0]?.status < 400 &&
                    httpChainResult.finalUrl.startsWith('https://'),
            );
            const extracted = extractSecurityHeaders(httpChainResult.response.headers);
            securityHeaders = extracted.securityHeaders;
            missingHeaders = extracted.missingHeaders;
            headerValidation = extracted.headerValidation;
        } else {
            reachable = false;
            httpsRedirect = false;
        }
    }

    return {
        reachable,
        finalUrl,
        statusCode,
        httpsRedirect,
        securityHeaders,
        missingHeaders,
        headerValidation,
    };
}

/**
 * Calculates a deterministic 0..100 security score (normalized over enabled checks only),
 * letter grade (A..F, or N/A if all checks are disabled), and actionable issues list.
 */
export function calculateScoreAndGrade({
    reachable,
    httpsRedirect,
    tls,
    dns: dnsInfo,
    securityHeaders,
    headerValidation,
    checkTls = true,
    checkHeaders = true,
    checkDns = true,
}) {
    const issues = [];

    if (!checkTls && !checkHeaders && !checkDns) {
        issues.push('All security checks (checkTls, checkHeaders, checkDns) were disabled');
        return { securityScore: null, grade: 'N/A', issues };
    }

    if (checkHeaders && reachable === false) {
        issues.push('Domain is unreachable over HTTP/HTTPS');
    }

    let earnedPoints = 0;
    let maxPossiblePoints = 0;

    // 1. TLS / SSL Score (up to 35 points when enabled)
    if (checkTls) {
        maxPossiblePoints += 35;
        if (tls?.valid && !tls?.expired) {
            earnedPoints += 25;
            if (typeof tls.daysRemaining === 'number') {
                if (tls.daysRemaining >= 30) {
                    earnedPoints += 5;
                } else if (tls.daysRemaining >= 14) {
                    earnedPoints += 2;
                    issues.push(`TLS certificate expires soon (${tls.daysRemaining} days remaining)`);
                } else {
                    issues.push(`TLS certificate critically close to expiration (${tls.daysRemaining} days remaining)`);
                }
            } else {
                earnedPoints += 5;
            }

            if (tls.protocol === 'TLSv1.3' || tls.protocol === 'TLSv1.2') {
                earnedPoints += 5;
            } else if (tls.protocol) {
                issues.push(`Outdated TLS protocol in use (${tls.protocol})`);
            }
        } else {
            if (tls?.expired) {
                issues.push('TLS certificate has expired');
            } else {
                issues.push('Invalid or missing TLS/SSL certificate');
            }
        }
    }

    // 2. HTTP Security Headers & HTTPS Redirect (up to 47 points when enabled)
    if (checkHeaders) {
        maxPossiblePoints += 47;
        if (httpsRedirect) {
            earnedPoints += 5;
        } else {
            issues.push('HTTP does not redirect to HTTPS');
        }

        const headerWeights = [
            { key: 'hsts', points: 10, missingMsg: 'Missing Strict-Transport-Security (HSTS) header' },
            { key: 'csp', points: 10, missingMsg: 'Missing Content-Security-Policy (CSP) header' },
            { key: 'xFrameOptions', points: 6, missingMsg: 'Missing X-Frame-Options header' },
            { key: 'xContentTypeOptions', points: 6, missingMsg: 'Missing X-Content-Type-Options header' },
            { key: 'referrerPolicy', points: 5, missingMsg: 'Missing Referrer-Policy header' },
            { key: 'permissionsPolicy', points: 5, missingMsg: 'Missing Permissions-Policy header' },
        ];

        for (const hw of headerWeights) {
            const rawVal = securityHeaders?.[hw.key];
            if (!rawVal) {
                issues.push(hw.missingMsg);
                continue;
            }
            const validation = headerValidation?.[hw.key] || validateSecurityHeaderValue(hw.key, rawVal);
            if (validation.valid) {
                earnedPoints += hw.points;
            } else {
                issues.push(validation.reason || `Invalid ${hw.key} header value`);
            }
        }
    }

    // 3. DNS Security Posture (up to 18 points when enabled)
    if (checkDns) {
        const dnsErrors = dnsInfo?.errors || {};

        // A / AAAA records (4 points)
        const hasAddress = (dnsInfo?.a?.length || 0) > 0 || (dnsInfo?.aaaa?.length || 0) > 0;
        if (hasAddress) {
            maxPossiblePoints += 4;
            earnedPoints += 4;
        } else if (dnsErrors.a || dnsErrors.aaaa) {
            issues.push(`DNS A/AAAA lookup error (${dnsErrors.a || dnsErrors.aaaa})`);
        } else {
            maxPossiblePoints += 4;
            issues.push('No DNS A or AAAA records found');
        }

        // SPF record (5 points)
        if (dnsInfo?.spfPresent === null && dnsErrors.spf) {
            issues.push(`Unable to verify SPF record due to DNS error (${dnsErrors.spf})`);
        } else {
            maxPossiblePoints += 5;
            if (dnsInfo?.spfPresent) {
                earnedPoints += 5;
            } else {
                issues.push('Missing SPF record in DNS TXT');
            }
        }

        // DMARC record (5 points)
        if (dnsInfo?.dmarcPresent === null && dnsErrors.dmarc) {
            issues.push(`Unable to verify DMARC record due to DNS error (${dnsErrors.dmarc})`);
        } else {
            maxPossiblePoints += 5;
            if (dnsInfo?.dmarcPresent) {
                earnedPoints += 5;
            } else {
                issues.push('Missing DMARC record (_dmarc TXT)');
            }
        }

        // CAA record (4 points)
        if (dnsInfo?.caaPresent === null && dnsErrors.caa) {
            issues.push(`Unable to verify DNS CAA record due to DNS error (${dnsErrors.caa})`);
        } else {
            maxPossiblePoints += 4;
            if (dnsInfo?.caaPresent) {
                earnedPoints += 4;
            } else if (dnsInfo?.caaIodefOnly) {
                issues.push('DNS CAA record only defines iodef reporting without issue/issuewild restriction');
            } else {
                issues.push('Missing DNS CAA record restricting certificate issuance');
            }
        }
    }

    if (maxPossiblePoints === 0) {
        return { securityScore: null, grade: 'N/A', issues };
    }

    let normalizedScore = (earnedPoints / maxPossiblePoints) * 100;
    if (checkHeaders && reachable === false && (!checkTls || !tls?.valid)) {
        normalizedScore = 0;
    }

    const securityScore = Math.max(0, Math.min(100, Math.round(normalizedScore)));
    const grade = scoreToGrade(securityScore);

    return { securityScore, grade, issues };
}

/**
 * Converts a numeric 0..100 score to a letter grade A..F (or N/A when score is null).
 */
export function scoreToGrade(score) {
    if (score === null || score === undefined || Number.isNaN(score)) return 'N/A';
    if (score >= 90) return 'A';
    if (score >= 80) return 'B';
    if (score >= 70) return 'C';
    if (score >= 60) return 'D';
    return 'F';
}

/**
 * Full single-domain audit entry point.
 */
export async function auditDomain(rawDomain, options = {}) {
    const {
        timeoutMs = 10000,
        checkDns = true,
        checkTls = true,
        checkHeaders = true,
        lookupFn = dns.lookup,
        resolver = null,
        fetchFn = null,
    } = options;

    const auditedAt = new Date().toISOString();
    const domain = normalizeAndValidateDomain(rawDomain);

    // Pre-connection SSRF & DNS validation with timeout
    const validatedRecords = await resolveAndValidateHostIps(domain, lookupFn, timeoutMs);

    const [dnsResult, tlsResult, httpResult] = await Promise.all([
        checkDns
            ? checkDomainDns(domain, timeoutMs, resolver)
            : Promise.resolve(null),
        checkTls
            ? checkDomainTls(domain, timeoutMs, lookupFn, validatedRecords)
            : Promise.resolve(null),
        checkHeaders
            ? checkDomainHttpAndHeaders(domain, timeoutMs, lookupFn, fetchFn)
            : Promise.resolve(null),
    ]);

    const dnsResolvable = checkDns
        ? Boolean((dnsResult?.a?.length || 0) > 0 || (dnsResult?.aaaa?.length || 0) > 0)
        : Boolean(validatedRecords && validatedRecords.length > 0);
    const tlsReachable = checkTls ? Boolean(tlsResult?.protocol) : null;
    const reachable = checkHeaders ? Boolean(httpResult?.reachable) : null;

    const { securityScore, grade, issues } = calculateScoreAndGrade({
        reachable,
        httpsRedirect: checkHeaders ? httpResult.httpsRedirect : null,
        tls: tlsResult,
        dns: dnsResult,
        securityHeaders: checkHeaders ? httpResult.securityHeaders : null,
        headerValidation: checkHeaders ? httpResult.headerValidation : null,
        checkTls,
        checkHeaders,
        checkDns,
    });

    return {
        domain,
        reachable,
        dnsResolvable,
        tlsReachable,
        finalUrl: checkHeaders ? httpResult.finalUrl : null,
        statusCode: checkHeaders ? httpResult.statusCode : null,
        httpsRedirect: checkHeaders ? httpResult.httpsRedirect : null,
        tls: tlsResult,
        dns: dnsResult,
        securityHeaders: checkHeaders ? httpResult.securityHeaders : null,
        missingHeaders: checkHeaders ? httpResult.missingHeaders : null,
        securityScore,
        grade,
        issues,
        auditedAt,
    };
}

/**
 * Main Apify Actor execution function.
 */
export async function runActor() {
    try {
        await Actor.init();
        const input = (await Actor.getInput()) || {};
        const {
            domains = ['example.com', 'github.com'],
            maxDomains = 25,
            timeoutMs = 10000,
            checkDns = true,
            checkTls = true,
            checkHeaders = true,
        } = input;

        if (!Array.isArray(domains) || domains.length === 0) {
            throw new Error('Input "domains" must be a non-empty array of domain strings.');
        }

        const effectiveMax = Math.max(1, Math.min(100, Number(maxDomains) || 25));
        const effectiveTimeout = Math.max(1000, Math.min(60000, Number(timeoutMs) || 10000));

        // Normalize, validate, and deduplicate by canonical hostname while tracking invalid/blocked inputs
        const seenHostnames = new Set();
        const targetList = [];
        const skippedBlocked = [];
        const skippedInvalidElements = [];

        for (const item of domains) {
            if (typeof item !== 'string' || !item.trim()) {
                skippedInvalidElements.push(item);
                continue;
            }
            const rawTrimmed = item.trim();
            try {
                const canonicalHost = normalizeAndValidateDomain(rawTrimmed);
                if (!seenHostnames.has(canonicalHost)) {
                    seenHostnames.add(canonicalHost);
                    targetList.push(canonicalHost);
                }
            } catch (err) {
                const msg = err?.message || String(err);
                const safeLabel = maskSensitiveInput(rawTrimmed);
                log.warning(`Blocked restricted domain/IP "${safeLabel}": ${msg}`);
                skippedBlocked.push({ input: safeLabel, reason: msg });
            }
            if (targetList.length >= effectiveMax) break;
        }

        if (skippedInvalidElements.length > 0) {
            log.warning(`Ignored ${skippedInvalidElements.length} empty or non-string element(s) in "domains".`);
        }

        if (targetList.length === 0 && skippedBlocked.length === 0) {
            throw new Error('Input "domains" contains no valid non-empty domain strings after filtering.');
        }

        log.info('Starting Domain SSL, DNS & Security Headers Auditor', {
            requestedCount: domains.length,
            processingCount: targetList.length,
            blockedPrecheckCount: skippedBlocked.length,
            ignoredEmptyCount: skippedInvalidElements.length,
            timeoutMs: effectiveTimeout,
            checkDns,
            checkTls,
            checkHeaders,
        });

        const results = [];

        for (const canonicalDomain of targetList) {
            let record;
            try {
                record = await auditDomain(canonicalDomain, {
                    timeoutMs: effectiveTimeout,
                    checkDns: Boolean(checkDns),
                    checkTls: Boolean(checkTls),
                    checkHeaders: Boolean(checkHeaders),
                });
            } catch (err) {
                const msg = err?.message || String(err);
                if (msg.startsWith('SSRF_BLOCKED')) {
                    log.warning(`Blocked restricted domain/IP "${canonicalDomain}": ${msg}`);
                    skippedBlocked.push({ input: canonicalDomain, reason: msg });
                    continue;
                }
                log.warning(`Audit failed for "${canonicalDomain}": ${msg}`);
                record = {
                    domain: canonicalDomain,
                    reachable: checkHeaders ? false : null,
                    dnsResolvable: false,
                    tlsReachable: checkTls ? false : null,
                    finalUrl: null,
                    statusCode: null,
                    httpsRedirect: checkHeaders ? false : null,
                    tls: checkTls
                        ? {
                              valid: false,
                              issuer: null,
                              subjectCN: null,
                              validFrom: null,
                              validTo: null,
                              daysRemaining: null,
                              protocol: null,
                              expired: false,
                          }
                        : null,
                    dns: checkDns
                        ? {
                              a: [],
                              aaaa: [],
                              mx: [],
                              spfPresent: false,
                              dmarcPresent: false,
                              caaPresent: false,
                              caaIodefOnly: false,
                              caaInheritedFrom: null,
                              errors: {},
                          }
                        : null,
                    securityHeaders: checkHeaders
                        ? {
                              hsts: null,
                              csp: null,
                              xFrameOptions: null,
                              xContentTypeOptions: null,
                              referrerPolicy: null,
                              permissionsPolicy: null,
                          }
                        : null,
                    missingHeaders: checkHeaders ? SECURITY_HEADER_DEFS.map((d) => d.header) : null,
                    securityScore: checkDns || checkTls || checkHeaders ? 0 : null,
                    grade: checkDns || checkTls || checkHeaders ? 'F' : 'N/A',
                    issues: [msg],
                    auditedAt: new Date().toISOString(),
                };
            }

            const cr = await Actor.pushData(record, 'audited-domain');
            const wasPushed = cr?.chargedCount === undefined || cr.chargedCount > 0 || !cr?.eventChargeLimitReached;
            if (wasPushed) {
                results.push(record);
                log.info(`Audited ${record.domain}`, {
                    grade: record.grade,
                    securityScore: record.securityScore,
                    daysRemaining: record.tls?.daysRemaining ?? null,
                    reachable: record.reachable,
                });
            }

            if (cr?.eventChargeLimitReached === true) {
                log.warning('Pay-Per-Event charge limit reached (eventChargeLimitReached === true). Stopping cleanly.');
                break;
            }
        }

        const scoredResults = results.filter((r) => typeof r.securityScore === 'number');
        const averageScore =
            scoredResults.length > 0
                ? Math.round(scoredResults.reduce((acc, r) => acc + r.securityScore, 0) / scoredResults.length)
                : 0;

        const gradeDistribution = { A: 0, B: 0, C: 0, D: 0, F: 0 };
        for (const r of results) {
            if (gradeDistribution[r.grade] !== undefined) {
                gradeDistribution[r.grade] += 1;
            }
        }

        const summary = {
            totalRequested: domains.length,
            totalAudited: results.length,
            totalBlockedSsrf: skippedBlocked.length,
            totalIgnoredEmpty: skippedInvalidElements.length,
            blockedInputs: skippedBlocked,
            averageSecurityScore: averageScore,
            gradeDistribution,
            completedAt: new Date().toISOString(),
        };

        const store = await Actor.openKeyValueStore();
        await store.setValue('SUMMARY', summary);

        log.info('Domain audit completed', summary);
        await Actor.exit();
    } catch (err) {
        log.error('Actor failed with unhandled error', { error: err?.message || String(err) });
        await Actor.fail(err?.message || String(err));
    }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
    await runActor();
}
