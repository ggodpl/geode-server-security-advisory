# Geode Server security advisories

Security advisories for [Geode Server](https://github.com/geode-sdk/server), the backend of the [Geode SDK](https://geode-sdk.org) mod index.

## Advisories
| ID | Title | CVSS 3.1 | CVSS 4.0 | Status |
|----|-------|----------|----------|--------|
| [01](advisories/01-github-token-audience.md) | GitHub token audience not verified during authentication | 9.6 Critical | 9.4 Critical | Fixed in v0.61.2 |
| [02](advisories/02-repo-token-owner-fallback.md) | Repository-scoped token fallback maps login attempt to repository owner's identity | 9.0 Critical | 9.5 Critical | Fixed in v0.61.2 |
| [03](advisories/03-ip-bound-login-attempts.md) | Login attempts bound to client IP | 8.3 High | 9.0 Critical | Fixed in v0.61.3 |
| [04](advisories/04-xff-client-ip-spoofing.md) | Client IP can be spoofed using X-Forwarded-For and Forwarded headers | 5.3 Medium | 6.9 Medium | Mitigated in production; code fixed in v0.61.4 |
| [05](advisories/05-ssrf-filter-bypass.md) | SSRF destination validation bypass | 5.0 Medium | 5.3 Medium | Fixed in v0.61.4 |
| [06](advisories/06-unvalidated-s3-migration.md) | S3 migration path re-fetches without validation | 7.1 High | 5.1 Medium | Fixed in v0.61.4 |
| [07](advisories/07-ineffective-poll-throttling.md) | Device-flow poll throttling is ineffective | 7.5 High | 8.7 High | Partially fixed in v0.61.4 |

## If you run your own Geode Server instance
- Upgrade to v0.61.4 or later, then invalidate all existing sessions.
- Make sure your reverse proxy overwrites `X-Forwarded-For` and strips `Forwarded`, or uses the real-ip module if your server is behind a CDN (see 04). This is required before v0.61.4 and recommended afterwards as defense in depth; the example nginx config does not do this.
- For servers running behind a CDN, configure `TRUSTED_PROXIES` in your `.env` file
- Outbound environment proxies (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) will no longer work.
- Block outbound traffic from the server to internal and private address ranges (see 05 and 06; defense in depth).

## If you use Geode
You don't need to do anything. These issues affect the index server, not Geode loader or your game.

## If you're a mod developer
If you're running workflows that use the `POST /v1/login/github/token` endpoint, you need to use a different authentication method. The official recommendation is storing the Geode token in your repository secrets and using that to authorize.

## Exploitation
There are no public reports of exploitation of any of these issues.

## Scoring
Each advisory is scored with both CVSS 3.1 and CVSS 4.0, and explains the reasoning in the "CVSS rationale" section. Account takeover issues are scored with a changed scope (S:C / SC:H/SI:H/SA:H), because a compromised verified developer, staff or admin account can push code that runs on mod users' machines.

## Licensing
The advisory text is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Code snippets from Geode Server remain under [its license](https://github.com/geode-sdk/server/blob/main/LICENSE.txt).