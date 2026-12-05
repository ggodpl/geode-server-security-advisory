# SSRF destination validation bypass

| Field | Value |
|-------|-------|
| Product | [geode-sdk/server](https://github.com/geode-sdk/server/) (Geode Server) |
| Affected versions | v0.57.0 through v0.61.3 |
| Fixed in | v0.61.4 ([ece0653](https://github.com/geode-sdk/server/commit/ece065350aea65589666511b63a62566d984287f)) |
| CWE | CWE-918 (primary), CWE-184, CWE-204 (contributing) |
| CVSS 3.1 | 5.0 - CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N |
| CVSS 4.0 | 5.3 - CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:N/VI:N/VA:N/SC:L/SI:N/SA:N |
| Reporter | ggodpl |

## Summary
[Geode Server](https://github.com/geode-sdk/server) v0.57.0 through v0.61.3 applies its server-side request forgery (SSRF) destination filter only during DNS resolution, so it is not applied to IP-literal URLs, to redirects to IP-literal targets, or to any request when an outbound proxy is configured. The filter also does not block 6to4, NAT64, IPv4-compatible IPv6, Teredo, or 0.0.0.0/8 addresses. An authenticated attacker can make the server send `GET` requests to internal network destinations, and can use differing responses to determine whether those requests succeeded.

## Affected components
The affected components are the [`dns.rs` module](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/dns.rs) and the [default HTTP client configuration](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/config.rs#L105-L113).

## Root cause
SSRF protection uses a reqwest DNS resolver to call the `is_disallowed_ip` function which checks for potentially dangerous IP addresses. DNS resolution is skipped for IP-literal targets, so that function is only useful if the domain name resolves to an IP address caught by `is_disallowed_ip`.

Additionally, `is_disallowed_ip` has several gaps:
- 6to4
- NAT64
- IPv4-compatible addresses
- Teredo
- 0.0.0.0/8 block.

The `download` function only verifies the URL scheme:
```rs
async fn download(
    http_client: &reqwest::Client,
    url: &str,
    limit_mb: u32,
) -> Result<Bytes, ModZipError> {
    let url = Url::parse(url).map_err(|_| ModZipError::InvalidModFileUrl)?;

    if !allowed_scheme(&url) { // only checks scheme
        return Err(ModZipError::InvalidModFileUrl);
    }

    // ...
}

fn allowed_scheme(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
}
```

The `POST /v1/mods/{}/versions` endpoint returns `ApiError::Reqwest` when the GET fails, and `ApiError::Zip` when the GET succeeds, but the mod archive was invalid.

Configuring a proxy (`HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` environment variables) makes reqwest connect to the proxy, and the proxy resolves the target, meaning the custom resolver is never consulted. Setting `reqwest::Client::builder::no_proxy` solves this, but breaks deployments relying on egress proxies.

Public hostnames can redirect to IP literals, which skips the resolver check.

## Attack scenario
The attacker needs a Geode account, which anyone can create by logging in with GitHub.

Steps:
- Attacker uploads a mod with a download URL set to a disallowed IP address
- DNS resolution is skipped, since the URL is IP-literal
- Geode Server attempts to download content at that URL and parse it as a Geode mod
- Based on the response, the attacker can see whether or not the resource exists

## Impact
The attacker can probe the deployment environment. This is a blind SSRF; the attacker can only check whether a resource exists using GET requests.

## Remediation and mitigation steps
### Official fix
Fixed by [#105](https://github.com/geode-sdk/server/pull/105), which adds URL validation to the `download` function, adds a custom redirect policy, fixes gaps in `is_disallowed_ip` and sets `no_proxy`.

### Proposed solution
Instead of relying on just the DNS resolver, add a custom redirect policy that will validate the URL at each hop, validate the URL in `download`, and handle 6to4, NAT64, IPv4-compatible addresses, Teredo and 0.0.0.0/8 block.

Don't show raw reqwest errors to users. Unify Zip and Reqwest paths when returning an error.

### Mitigation recommendation
Operators may add an egress firewall blocking internal ranges from the server process.

## Detection
Operators may inspect the egress firewall logs, reqwest errors in server logs, and look for IP-literal download URLs in stored mod versions.

## Weaknesses
- **CWE-918** Server-Side Request Forgery - Geode Server can be tricked into making requests to internal destinations on attacker's behalf
- **CWE-184** Incomplete List of Disallowed Inputs - Geode Server's SSRF protection has an incomplete list of dangerous IP addresses
- **CWE-204** Observable Response Discrepancy - Geode Server responds differently depending on where the fetch fails, giving the attacker an oracle for probing

## CVSS rationale
### Scope
CVSS 3.1 uses S:C and CVSS 4.0 uses SC:L/SI:N/SA:N because internal services are a separate security authority.

## Timeline
- 2026-11-25: Vulnerability found
- 2026-11-26: Vulnerability reported
- 2026-11-28: Vulnerability acknowledged
- 2026-11-30: Fix proposed in #105, pending review
- 2026-12-01: Advisory written
- 2026-12-03: Fix merged
- 2026-12-04: Advisory published
- 2026-12-05: Fixed release published

## Important links
### Fix
- [#105](https://github.com/geode-sdk/server/pull/105)
- [Fix commit](https://github.com/geode-sdk/server/commit/ece065350aea65589666511b63a62566d984287f)
- [v0.61.4 commit](https://github.com/geode-sdk/server/commit/0e8ef6d6589f99a95764d8c270f8f9a5b04fb152)
- [v0.61.4 release](https://github.com/geode-sdk/server/releases/tag/v0.61.4)
### Related advisories
- [S3 migration path re-fetches without validation (06)](./06-unvalidated-s3-migration.md)