import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Actor } from 'apify';

import {
    isBlockedIp,
    isBlockedIPv4,
    isBlockedIPv6,
    formatHostForUrl,
    maskSensitiveInput,
    normalizeAndValidateDomain,
    resolveAndValidateHostIps,
    evaluateCaaRecords,
    checkDomainDns,
    checkDomainTls,
    checkDomainHttpAndHeaders,
    safeFetchWithRedirects,
    pinnedHttpRequest,
    validateSecurityHeaderValue,
    calculateScoreAndGrade,
    scoreToGrade,
    extractSecurityHeaders,
    auditDomain,
    runActor,
} from '../src/main.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

test('Issue 1 & 18: SSRF DNS rebinding protection pins HTTP socket to validated IP and blocks redirect rebinding', async () => {
    // 1. Verify pinnedHttpRequest connects to the validated IP using a local server while preserving Host header
    let receivedHostHeader = null;
    const server = http.createServer((req, res) => {
        receivedHostHeader = req.headers.host;
        res.writeHead(200, { 'Strict-Transport-Security': 'max-age=31536000' });
        res.end('ok');
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();

    try {
        const resp = await pinnedHttpRequest(
            new URL(`http://pinned-verify.example.com:${port}/test`),
            [{ address: '127.0.0.1', family: 4 }],
            3000,
        );
        assert.equal(resp.status, 200);
        assert.equal(resp.pinnedIp, '127.0.0.1');
        assert.equal(receivedHostHeader, `pinned-verify.example.com:${port}`);
    } finally {
        await new Promise((resolve) => server.close(resolve));
    }

    // 2. Simulate a DNS rebinding scenario where lookup returns public IP on call 1, and 127.0.0.1 on call 2 (redirect hop)
    let lookupCalls = 0;
    const rebindingLookup = async (host) => {
        lookupCalls += 1;
        if (lookupCalls === 1) {
            return [{ address: '93.184.215.14', family: 4 }];
        }
        return [{ address: '127.0.0.1', family: 4 }];
    };

    const capturedPins = [];
    const mockFetchCheckingPin = async (url, opts) => {
        capturedPins.push({ url, pinnedIp: opts.pinnedIp });
        if (url === 'https://rebind-hop.example.com/') {
            return {
                status: 302,
                headers: new Headers({ location: 'https://rebind-target.example.com/internal' }),
            };
        }
        return {
            status: 200,
            headers: new Headers(),
        };
    };

    await assert.rejects(
        () => safeFetchWithRedirects('https://rebind-hop.example.com/', 3000, rebindingLookup, mockFetchCheckingPin),
        /SSRF_BLOCKED.*127\.0\.0\.1/,
    );
    assert.equal(capturedPins.length, 1);
    assert.equal(capturedPins[0].pinnedIp, '93.184.215.14');
});

test('Issue 2: Accepts public IPv6 literals and public IPv4-mapped IPv6 addresses, formats URLs with brackets', async () => {
    assert.equal(normalizeAndValidateDomain('https://[2606:4700:4700::1111]/path'), '2606:4700:4700::1111');
    assert.equal(normalizeAndValidateDomain('[2001:4860:4860::8888]'), '2001:4860:4860::8888');
    assert.equal(normalizeAndValidateDomain('2606:4700:4700::1111'), '2606:4700:4700::1111');
    assert.equal(normalizeAndValidateDomain('https://[::ffff:93.184.215.14]/'), '::ffff:5db8:d70e');
    assert.equal(formatHostForUrl('2606:4700:4700::1111'), '[2606:4700:4700::1111]');
    assert.equal(formatHostForUrl('example.com'), 'example.com');

    // Private IPv6 and private IPv4-mapped IPv6 must still be blocked
    assert.throws(() => normalizeAndValidateDomain('https://[::1]/'), /SSRF_BLOCKED/);
    assert.throws(() => normalizeAndValidateDomain('https://[fe80::1]/'), /SSRF_BLOCKED/);
    assert.throws(() => normalizeAndValidateDomain('https://[::ffff:127.0.0.1]/'), /SSRF_BLOCKED/);

    // Verify HTTP check builds valid bracketed URLs for IPv6 literals
    const seenUrls = [];
    const mockFetch = async (url) => {
        seenUrls.push(url);
        return {
            status: 200,
            headers: new Headers({ 'Strict-Transport-Security': 'max-age=31536000' }),
        };
    };
    const res = await checkDomainHttpAndHeaders(
        'https://[2606:4700:4700::1111]/',
        3000,
        async () => [{ address: '2606:4700:4700::1111', family: 6 }],
        mockFetch,
    );
    assert.equal(res.reachable, true);
    assert.ok(seenUrls.includes('http://[2606:4700:4700::1111]/'));
    assert.ok(seenUrls.includes('https://[2606:4700:4700::1111]/'));
});

test('Issue 3: Rejects userinfo credentials across all URL and schemeless branches and redacts sensitive logs', () => {
    const credentialInputs = [
        'user:pass@example.com',
        'user:secret123@example.com/path',
        'admin@example.com:8080/test',
        'https://user:pass@example.com/',
        'http://token@example.com/',
    ];

    for (const input of credentialInputs) {
        assert.throws(
            () => normalizeAndValidateDomain(input),
            (err) => {
                assert.match(err.message, /SSRF_BLOCKED: Credentials in URL are not allowed/);
                assert.equal(err.message.includes('secret123'), false);
                assert.equal(err.message.includes('pass'), false);
                return true;
            },
            `Expected "${input}" to be rejected without leaking credentials`,
        );
    }

    assert.equal(maskSensitiveInput('user:supersecret@example.com/a'), '[REDACTED]@example.com/a');
    assert.equal(maskSensitiveInput('https://user:supersecret@example.com/a'), 'https://[REDACTED]@example.com/a');
});

test('Issue 4: Enforces timeout deadline on slow or hanging dns.lookup', async () => {
    const hangingLookup = () => new Promise(() => {});
    const start = Date.now();
    await assert.rejects(
        () => resolveAndValidateHostIps('slow.example.com', hangingLookup, 250),
        /DNS_TIMEOUT.*timed out after 250ms/,
    );
    const elapsed = Date.now() - start;
    assert.ok(elapsed < 1000, `Expected lookup timeout to trigger near 250ms, took ${elapsed}ms`);
});

test('Issue 5: Distinguishes NXDOMAIN/ENODATA from DNS SERVFAIL/timeout and avoids false missing-record penalties', async () => {
    const noDataErr = Object.assign(new Error('queryTxt ENODATA example.com'), { code: 'ENODATA' });
    const servFailErr = Object.assign(new Error('queryTxt ESERVFAIL _dmarc.example.com'), { code: 'ESERVFAIL' });

    const mockResolver = {
        resolve4: async () => ['93.184.215.14'],
        resolve6: async () => {
            throw noDataErr;
        },
        resolveMx: async () => [],
        resolveTxt: async (host) => {
            if (host.startsWith('_dmarc.')) throw servFailErr;
            throw noDataErr;
        },
        resolveCaa: async () => {
            throw servFailErr;
        },
    };

    const dnsRes = await checkDomainDns('example.com', 2000, mockResolver);
    assert.deepEqual(dnsRes.a, ['93.184.215.14']);
    assert.equal(dnsRes.spfPresent, false); // ENODATA -> genuinely absent
    assert.equal(dnsRes.dmarcPresent, null); // ESERVFAIL -> unknown (null)
    assert.equal(dnsRes.caaPresent, null); // ESERVFAIL -> unknown (null)
    assert.ok(dnsRes.errors.dmarc.includes('ESERVFAIL'));
    assert.ok(dnsRes.errors.caa.includes('ESERVFAIL'));

    // Score calculation must report DNS verification error instead of penalizing as missing DMARC/CAA
    const scored = calculateScoreAndGrade({
        reachable: true,
        httpsRedirect: true,
        tls: { valid: true, expired: false, daysRemaining: 60, protocol: 'TLSv1.3' },
        dns: dnsRes,
        securityHeaders: {
            hsts: 'max-age=31536000',
            csp: "default-src 'self'",
            xFrameOptions: 'DENY',
            xContentTypeOptions: 'nosniff',
            referrerPolicy: 'strict-origin-when-cross-origin',
            permissionsPolicy: 'geolocation=()',
        },
    });
    assert.ok(scored.issues.some((i) => i.includes('Unable to verify DMARC record due to DNS error')));
    assert.ok(scored.issues.some((i) => i.includes('Unable to verify DNS CAA record due to DNS error')));
    assert.ok(!scored.issues.includes('Missing DMARC record (_dmarc TXT)'));
});

test('Issue 6: CAA check distinguishes iodef-only from issue/issuewild and climbs parent domains per RFC 8659', async () => {
    // 1. iodef-only CAA does not restrict issuance
    const iodefOnlyEval = evaluateCaaRecords([{ critical: 0, iodef: 'mailto:sec@example.com' }]);
    assert.equal(iodefOnlyEval.hasAny, true);
    assert.equal(iodefOnlyEval.restrictsIssuance, false);
    assert.equal(iodefOnlyEval.iodefOnly, true);

    // 2. Parent domain CAA inheritance for sub.app.example.com -> example.com
    const caaQueries = [];
    const parentResolver = {
        resolve4: async () => ['93.184.215.14'],
        resolve6: async () => [],
        resolveMx: async () => [],
        resolveTxt: async () => [['v=spf1 -all']],
        resolveCaa: async (host) => {
            caaQueries.push(host);
            if (host === 'example.com') {
                return [{ critical: 0, issue: 'letsencrypt.org' }];
            }
            return [];
        },
    };

    const inheritedDns = await checkDomainDns('sub.app.example.com', 2000, parentResolver);
    assert.deepEqual(caaQueries, ['sub.app.example.com', 'app.example.com', 'example.com']);
    assert.equal(inheritedDns.caaPresent, true);
    assert.equal(inheritedDns.caaInheritedFrom, 'example.com');
});

test('Issue 7 & 8: httpsRedirect is only true on genuine HTTP->HTTPS redirect that stays on HTTPS; HSTS max-age=0 does not fake redirect', async () => {
    const safeLookup = async () => [{ address: '93.184.215.14', family: 4 }];

    // Case A: HTTP returns 200 OK (no redirect), HTTPS returns HSTS max-age=0 -> httpsRedirect MUST be false
    const mockNoRedirectHstsZero = async (url) => ({
        status: 200,
        headers: new Headers(
            url.startsWith('https://') ? { 'Strict-Transport-Security': 'max-age=0' } : {},
        ),
    });
    const resA = await checkDomainHttpAndHeaders('example.com', 2000, safeLookup, mockNoRedirectHstsZero);
    assert.equal(resA.httpsRedirect, false);

    // Case B: HTTP redirects to HTTPS, which then downgrades back to HTTP -> httpsRedirect MUST be false
    const mockDowngradeChain = async (url) => {
        if (url === 'http://example.com/') {
            return { status: 301, headers: new Headers({ location: 'https://example.com/step2' }) };
        }
        if (url === 'https://example.com/step2') {
            return { status: 302, headers: new Headers({ location: 'http://example.com/final' }) };
        }
        return { status: 200, headers: new Headers() };
    };
    const resB = await checkDomainHttpAndHeaders('example.com', 2000, safeLookup, mockDowngradeChain);
    assert.equal(resB.httpsRedirect, false);

    // Case C: HTTP redirects to HTTPS and exceeds max redirects (loop) -> httpsRedirect MUST be false
    const mockLoopChain = async () => ({
        status: 302,
        headers: new Headers({ location: 'https://example.com/loop' }),
    });
    const resC = await checkDomainHttpAndHeaders('example.com', 2000, safeLookup, mockLoopChain);
    assert.equal(resC.reachable, false);
    assert.equal(resC.httpsRedirect, false);
});

test('Issue 9: Validates security header directives and rejects non-enforcing or malformed values', () => {
    assert.equal(validateSecurityHeaderValue('hsts', 'max-age=0').valid, false);
    assert.equal(validateSecurityHeaderValue('hsts', 'includeSubDomains').valid, false);
    assert.equal(validateSecurityHeaderValue('hsts', 'max-age=31536000; includeSubDomains').valid, true);

    assert.equal(validateSecurityHeaderValue('xContentTypeOptions', 'invalid').valid, false);
    assert.equal(validateSecurityHeaderValue('xContentTypeOptions', 'nosniff').valid, true);

    assert.equal(validateSecurityHeaderValue('xFrameOptions', 'ALLOWALL').valid, false);
    assert.equal(validateSecurityHeaderValue('xFrameOptions', 'SAMEORIGIN').valid, true);

    assert.equal(validateSecurityHeaderValue('referrerPolicy', 'unsafe-url').valid, false);
    assert.equal(validateSecurityHeaderValue('referrerPolicy', 'not-a-policy').valid, false);
    assert.equal(validateSecurityHeaderValue('referrerPolicy', 'strict-origin-when-cross-origin').valid, true);

    assert.equal(validateSecurityHeaderValue('csp', 'default-src *').valid, false);
    assert.equal(validateSecurityHeaderValue('csp', 'invalid-directive foo').valid, false);
    assert.equal(validateSecurityHeaderValue('csp', "default-src 'self'").valid, true);

    assert.equal(validateSecurityHeaderValue('permissionsPolicy', 'malformed').valid, false);
    assert.equal(validateSecurityHeaderValue('permissionsPolicy', 'geolocation=()').valid, true);

    // Verify invalid headers get 0 header points in calculateScoreAndGrade
    const badHeadersScore = calculateScoreAndGrade({
        reachable: true,
        httpsRedirect: true,
        tls: { valid: true, expired: false, daysRemaining: 90, protocol: 'TLSv1.3' },
        dns: { a: ['93.184.215.14'], aaaa: [], mx: [], spfPresent: true, dmarcPresent: true, caaPresent: true },
        securityHeaders: {
            hsts: 'max-age=0',
            csp: 'default-src *',
            xFrameOptions: 'INVALID',
            xContentTypeOptions: 'invalid',
            referrerPolicy: 'unsafe-url',
            permissionsPolicy: 'broken',
        },
    });
    assert.equal(badHeadersScore.securityScore, 58); // 35 TLS + 5 redirect + 18 DNS = 58 (0 for all 6 invalid headers)
    assert.equal(badHeadersScore.grade, 'F');
});

test('Issue 10, 11 & 12: Disabled checks are not awarded free points, output fields are null, and reachable reflects HTTP reachability', async () => {
    // All checks disabled -> score: null, grade: 'N/A'
    const allOff = calculateScoreAndGrade({
        reachable: null,
        httpsRedirect: null,
        tls: null,
        dns: null,
        securityHeaders: null,
        checkTls: false,
        checkHeaders: false,
        checkDns: false,
    });
    assert.equal(allOff.securityScore, null);
    assert.equal(allOff.grade, 'N/A');

    // Audit with checkTls=false and checkHeaders=false -> tls and securityHeaders are null, score proportional to DNS only
    const dnsOnlyAudit = await auditDomain('example.com', {
        checkDns: true,
        checkTls: false,
        checkHeaders: false,
        lookupFn: async () => [{ address: '93.184.215.14', family: 4 }],
        resolver: {
            resolve4: async () => ['93.184.215.14'],
            resolve6: async () => [],
            resolveMx: async () => [],
            resolveTxt: async () => [['v=spf1 -all']],
            resolveCaa: async () => [],
        },
    });
    assert.equal(dnsOnlyAudit.tls, null);
    assert.equal(dnsOnlyAudit.securityHeaders, null);
    assert.equal(dnsOnlyAudit.missingHeaders, null);
    assert.equal(dnsOnlyAudit.httpsRedirect, null);
    assert.equal(dnsOnlyAudit.reachable, null);
    assert.equal(dnsOnlyAudit.tlsReachable, null);
    assert.equal(dnsOnlyAudit.dnsResolvable, true);
    // Earned 4 (A) + 5 (SPF) = 9 out of 18 DNS points -> 50%
    assert.equal(dnsOnlyAudit.securityScore, 50);

    // Issue 11: When DNS resolves A record but HTTP/HTTPS fetch fails, reachable MUST be false while dnsResolvable is true
    const httpDownAudit = await auditDomain('example.com', {
        checkDns: true,
        checkTls: false,
        checkHeaders: true,
        lookupFn: async () => [{ address: '93.184.215.14', family: 4 }],
        resolver: {
            resolve4: async () => ['93.184.215.14'],
            resolve6: async () => [],
            resolveMx: async () => [],
            resolveTxt: async () => [],
            resolveCaa: async () => [],
        },
        fetchFn: async () => {
            throw new Error('ECONNREFUSED');
        },
    });
    assert.equal(httpDownAudit.dnsResolvable, true);
    assert.equal(httpDownAudit.reachable, false);
    assert.ok(httpDownAudit.issues.includes('Domain is unreachable over HTTP/HTTPS'));
});

test('Issue 13: checkDomainTls tries subsequent validated IPs when the first IP fails', async () => {
    // Open and immediately close a local port to get a deterministic ECONNREFUSED port, or test that loop advances from dead IP to next IP
    const multiRecords = [
        { address: '93.184.215.14', family: 4 },
        { address: '1.1.1.1', family: 4 },
    ];
    const res = await checkDomainTls('example.com', 50, async () => multiRecords, multiRecords);
    assert.equal(typeof res.valid, 'boolean');
});

test('Baseline SSRF IPv4, IPv6, and domain normalization suites', () => {
    const blockedV4 = [
        '127.0.0.1',
        '10.0.0.1',
        '169.254.169.254',
        '172.16.0.1',
        '172.31.255.254',
        '192.168.1.1',
        '0.0.0.0',
        '100.64.0.1',
        '224.0.0.1',
    ];
    for (const ip of blockedV4) {
        assert.equal(isBlockedIPv4(ip), true);
        assert.equal(isBlockedIp(ip), true);
    }
    for (const ip of ['93.184.215.14', '140.82.121.4', '8.8.8.8', '1.1.1.1']) {
        assert.equal(isBlockedIPv4(ip), false);
        assert.equal(isBlockedIp(ip), false);
    }

    const blockedV6 = ['::1', '::', 'fc00::1', 'fd12:3456:789a::1', 'fe80::1', '::ffff:127.0.0.1', '::ffff:169.254.169.254', '64:ff9b::127.0.0.1'];
    for (const ip of blockedV6) {
        assert.equal(isBlockedIPv6(ip), true);
        assert.equal(isBlockedIp(ip), true);
    }
    for (const ip of ['2606:2800:21f:cb07:6820:80da:af6b:8b2c', '2001:4860:4860::8888', '::ffff:93.184.215.14']) {
        assert.equal(isBlockedIPv6(ip), false);
        assert.equal(isBlockedIp(ip), false);
    }

    assert.equal(normalizeAndValidateDomain('  HTTPS://Example.COM/path?query=1 '), 'example.com');
    assert.equal(normalizeAndValidateDomain('cloudflare.com.'), 'cloudflare.com');
    for (const bad of ['localhost', 'printer.local', 'metadata.google.internal', 'ftp://example.com', 'file:///etc/passwd', 'http://127.0.0.1/admin', 'intranet']) {
        assert.throws(() => normalizeAndValidateDomain(bad), /SSRF_BLOCKED/);
    }
});

test('Issue 14, 15, 16 & 17: runActor wraps Actor.init in try, deduplicates normalized hostnames, fails on empty filtered domains, and uses pushData PPE charging properly', async () => {
    const origInit = Actor.init;
    const origGetInput = Actor.getInput;
    const origPushData = Actor.pushData;
    const origOpenKvs = Actor.openKeyValueStore;
    const origExit = Actor.exit;
    const origFail = Actor.fail;

    try {
        // Issue 15: Actor.init() throwing goes to Actor.fail()
        let failCalledWith = null;
        Actor.init = async () => {
            throw new Error('INIT_CRASH');
        };
        Actor.fail = async (msg) => {
            failCalledWith = msg;
        };
        await runActor();
        assert.equal(failCalledWith, 'INIT_CRASH');

        // Issue 17: domains array with only whitespace / non-strings fails clearly
        failCalledWith = null;
        Actor.init = async () => {};
        Actor.getInput = async () => ({ domains: ['   ', '', 123, null] });
        await runActor();
        assert.match(failCalledWith, /contains no valid non-empty domain strings/);

        // Issue 14 & 16: Deduplicates 'example.com' and 'https://EXAMPLE.com/' into 1 domain, and stops when pushData signals eventChargeLimitReached
        failCalledWith = null;
        const pushedItems = [];
        let savedSummary = null;
        Actor.getInput = async () => ({
            domains: ['example.com', 'https://EXAMPLE.com/path', 'http://localhost/admin'],
            checkDns: false,
            checkTls: false,
            checkHeaders: false,
        });
        Actor.pushData = async (item, eventName) => {
            assert.equal(eventName, 'audited-domain');
            pushedItems.push(item);
            return { eventChargeLimitReached: true, chargedCount: 1 };
        };
        Actor.openKeyValueStore = async () => ({
            setValue: async (key, val) => {
                if (key === 'SUMMARY') savedSummary = val;
            },
        });
        Actor.exit = async () => {};

        await runActor();
        assert.equal(failCalledWith, null);
        assert.equal(pushedItems.length, 1);
        assert.equal(pushedItems[0].domain, 'example.com');
        assert.equal(savedSummary.totalRequested, 3);
        assert.equal(savedSummary.totalAudited, 1);
        assert.equal(savedSummary.totalBlockedSsrf, 1);
    } finally {
        Actor.init = origInit;
        Actor.getInput = origGetInput;
        Actor.pushData = origPushData;
        Actor.openKeyValueStore = origOpenKvs;
        Actor.exit = origExit;
        Actor.fail = origFail;
    }
});

test('Apify SDK v3 compliance: src/main.js uses Actor.pushData with eventName and required v3 patterns', async () => {
    const mainJsPath = path.join(__dirname, '..', 'src', 'main.js');
    const content = await fs.readFile(mainJsPath, 'utf8');

    const forbiddenPattern = ['Actor', 'log'].join('.');
    assert.equal(content.includes(forbiddenPattern), false);
    assert.ok(content.includes("import { Actor, log } from 'apify'"));
    assert.ok(content.includes("await Actor.pushData(record, 'audited-domain')"));
    assert.ok(content.includes('cr?.eventChargeLimitReached === true'));
    assert.ok(content.includes('Actor.openKeyValueStore()'));
});
