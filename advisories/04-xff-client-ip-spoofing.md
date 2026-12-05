# Client IP can be spoofed using X-Forwarded-For and Forwarded headers

| Field | Value |
|-------|-------|
| Product | [geode-sdk/server](https://github.com/geode-sdk/server/) (Geode Server) |
| Affected versions | v0.39.2 through v0.61.3 |
| Fixed in | v0.61.4 ([d093442](https://github.com/geode-sdk/server/commit/d093442013a91c50767fa3af9290bad6e3259d2d)) |
| CWE | CWE-348 (primary), CWE-807, CWE-290 |
| CVSS 3.1 | 5.3 - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N |
| CVSS 4.0 | 6.9 - CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N |
| Reporter | ggodpl |

## Summary
[Geode Server](https://github.com/geode-sdk/server) v0.39.2 through v0.61.3 determines the client IP from the user-controlled `X-Forwarded-For` and `Forwarded` headers, via actix-web's `ConnectionInfo::realip_remote_addr`, in the mod version download, GitHub device-flow login, and login polling endpoints. A remote unauthenticated attacker can spoof their IP address to inflate mod download counts, or to bypass the IP binding of GitHub device-flow login attempts to hijack another user's login when combined with [03](./03-ip-bound-login-attempts.md).

## Affected components
The affected endpoints are [`GET /v1/mods/{id}/version/{version}/download`](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/http/endpoints/mod_versions.rs#L212-L286), [`POST /v1/login/github/poll`](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/http/endpoints/auth/github.rs#L146-L245) and [`POST /v1/login/github`](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/http/endpoints/auth/github.rs#L35-L66).

The affected example nginx configuration is available at [`docs/examples/nginx.example.conf`](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/docs/examples/nginx.example.conf#L35). Due to the code fix from v0.61.4 this example is no longer dangerous.

## Root cause
All 3 endpoints use `actix_web::dev::ConnectionInfo::realip_remote_addr` to get the client IP address. That function resolves the address in the following order, taking the leftmost address:
- `Forwarded` header
- `X-Forwarded-For` header
- peer address.

Actix Web's documentation warns against use of `realip_remote_addr` for security purposes unless these headers cannot be spoofed by the client.

The example nginx configuration provided by Geode uses `$proxy_add_x_forwarded_for`, which appends `$remote_addr` to the client-provided value, and nginx passes the client's `Forwarded` header through untouched.

## Attack scenario
The affected endpoints touch 2 different systems of the Geode Server:
- GitHub authentication via device-flow
- mod download counting.

The attacker could spoof their client IP address to either:
- abuse vulnerability described in the [03](./03-ip-bound-login-attempts.md) advisory, allowing them to hijack a login attempt of any victim, provided they know their IP address
- inflate mod download counts.

## Impact
The vulnerability doesn't have a significant impact by itself, but it can be chained with other vulnerabilities to achieve account takeover.

## Remediation and mitigation steps
### Official fix
Fixed by [#106](https://github.com/geode-sdk/server/pull/106), which adds a custom extractor for XFF.

### Deployment mitigation
The production nginx configuration was changed to clear the `Forwarded` header and to properly overwrite the `X-Forwarded-For` header. No changes were made to the example nginx configuration.

### Proposed solution
The example nginx configuration should mention the spoofing risk and show an example of how it could be mitigated, such as overwriting the `X-Forwarded-For` header and clearing the `Forwarded` header, or using the `ngx_http_realip_module` for deployments with a CDN in front of them.

For example:
```conf
proxy_set_header X-Forwarded-For $remote_addr;
proxy_set_header Forwarded "";
```

Another solution is a custom extractor, for example:
```rs
// in src/http/extractors/client_ip.rs
#[derive(Clone)]
pub struct TrustedProxies(pub Vec<IpNet>);

impl TrustedProxies {
    fn contains(&self, ip: &IpAddr) -> bool {
        self.0.iter().any(|net| net.contains(ip))
    }
}

pub struct ClientIp(pub IpAddr);

impl FromRequest for ClientIp {
    type Error = actix_web::Error;
    type Future = Ready<Result<Self, Self::Error>>;

    fn from_request(req: &HttpRequest, _: &mut Payload) -> Self::Future {
        ready(
            resolve_client_ip(req)
                .map(ClientIp)
                .ok_or_else(|| error::ErrorInternalServerError("no peer address")),
        )
    }
}

fn resolve_client_ip(req: &HttpRequest) -> Option<IpAddr> {
    let peer = req.peer_addr()?.ip().to_canonical();

    let Some(trusted) = req.app_data::<web::Data<TrustedProxies>>() else {
        return Some(peer);
    };
    if !trusted.contains(&peer) {
        return Some(peer);
    }

    let hops: Vec<&str> = req
        .headers()
        .get_all("x-forwarded-for")
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    
    let mut client = peer;
    for hop in hops.iter().rev() {
        let Ok(ip) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        client = ip.to_canonical();
        if !trusted.contains(&client) {
            break;
        }
    }

    Some(client)
}

// then in src/http/mod.rs
let trusted = web::Data::new(TrustedProxies(vec![
    "127.0.0.1/32".parse().unwrap(),
    "10.0.0.0/8".parse().unwrap(), // example load balancer range
]));

let app = App::new()
    .app_data(data.clone())
    .app_data(trusted.clone())
    .app_data(QueryConfig::default().error_handler(query_error_handler))
    // ...

// and in endpoints
#[post("/login/github")]
#[tracing::instrument(skip_all)]
pub async fn start_github_login(
    data: web::Data<AppData>,
    ClientIp(ip): ClientIp,
) -> Result<impl Responder, ApiError> {
    // ...
}
```

## Weaknesses
- **CWE-348** Use of Less Trusted Source - Geode Server uses the user-controlled `X-Forwarded-For` and `Forwarded` headers to determine their IP address
- **CWE-807** Reliance on Untrusted Inputs in a Security Decision - Geode Server uses the user-controller `X-Forwarded-For` and `Forwarded` headers in login attempt management
- **CWE-290** Authentication Bypass by Spoofing - This vulnerability enables bypassing the network-locality requirement of [03](./03-ip-bound-login-attempts.md)

## CVSS rationale
CVSS scores exclude the chain with [03](./03-ip-bound-login-attempts.md).

## Timeline
- 2026-11-26: Vulnerability found
- 2026-11-28: Vulnerability reported
- 2026-11-28: Vulnerability acknowledged
- 2026-11-28: Server-side nginx configuration changed to fix the issue
- 2026-11-30: Advisory written
- 2026-12-01: An official fix proposed in #106, pending
- 2026-12-03: Fix merged
- 2026-12-04: Advisory published
- 2026-12-05: Fixed release published

## Important links
### Fix
- [#106](https://github.com/geode-sdk/server/pull/106)
- [Fix commit](https://github.com/geode-sdk/server/commit/d093442013a91c50767fa3af9290bad6e3259d2d)
- [v0.61.4 commit](https://github.com/geode-sdk/server/commit/0e8ef6d6589f99a95764d8c270f8f9a5b04fb152)
- [v0.61.4 release](https://github.com/geode-sdk/server/releases/tag/v0.61.4)
### Related advisories
- [Login attempts bound to client IP (03)](./03-ip-bound-login-attempts.md)
- [Device-flow poll throttling is ineffective (07)](./07-ineffective-poll-throttling.md)
