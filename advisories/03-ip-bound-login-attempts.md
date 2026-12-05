# Login attempts bound to client IP

| Field | Value |
|-------|-------|
| Product | [geode-sdk/server](https://github.com/geode-sdk/server/) (Geode Server) |
| Affected versions | v0.1.0 through v0.61.2 |
| Fixed in | v0.61.3 ([6b04c51](https://github.com/geode-sdk/server/commit/6b04c513423715e5c66a3c15ca663435fa923efa)) |
| CWE | CWE-291 (primary), CWE-488 |
| CVSS 3.1 | 8.3 - CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:H |
| CVSS 4.0 | 9.0 - CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H |
| Reporter | ggodpl |

## Summary
[Geode Server](https://github.com/geode-sdk/server) v0.1.0 through v0.61.2 binds GitHub device-flow login attempts to client IP address, and the `POST /v1/login/github` endpoint returns an existing unexpired login attempt to any client with the same IP address. A remote attacker who shares a public IP address with a victim (for example, behind CGNAT, a VPN, or a campus or corporate network), or who spoofs the victim's IP address, can obtain the victim's login attempt identifier and poll `POST /v1/login/github/poll` to receive the victim's Geode session once the victim completes the authorization, resulting in account takeover.

## Affected components
The affected endpoint is [`POST /v1/login/github`](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/http/endpoints/auth/github.rs#L35-L66). The faulty GitHub authentication client is in [`src/auth/github.rs`](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/auth/github.rs#L94-L154).

## Root cause
The `start_polling_auth` function used the user's IP address as a database key storing current login attempts. This caused users sharing the same IP address (e.g. CGNAT, campus or corporate networks) to hijack each other's sessions, even accidentally.

The offending code:
```rs
pub async fn start_polling_auth(
    &self,
    ip: IpNetwork,
    pool: &mut PgConnection,
) -> Result<StoredLoginAttempt, AuthenticationError> {
    if let Some(r) = github_login_attempts::get_one_by_ip(ip, pool).await? { // gets the current login attempt by IP...
        if r.is_expired() {
            let uuid = Uuid::parse_str(&r.uuid).unwrap();
            github_login_attempts::remove(uuid, pool).await?;
        } else {
            return Ok(r); // ...and returns it unless expired
        }
    }

    // ...
}
```

## Attack scenario
The attacker does not need any privileges on the Geode Server to abuse this vulnerability. The attacker needs to share the same IP address as the victim.

This scenario is only applicable when both the victim and the attacker share a network and a public IP address, or when the attacker's IP address is spoofed (see [04](./04-xff-client-ip-spoofing.md)).

Steps:
- Victim starts a new login attempt
- Attacker starts their own login attempt from the same IP
- Attacker gets the victim's login attempt and receives the attempt UUID and user code
- Both hold the attempt UUID, so they can poll `/v1/login/github/poll`
- Attacker may win the race and get the victim's session

Alternatively:
- Attacker starts a login attempt
- Victim tries to start a new login attempt from the same IP
- Victim's request returns the attacker's existing attempt
- Both hold the attempt UUID, so they can poll `/v1/login/github/poll`
- Attacker may win the race and get the victim's session. In this case the race is attacker-favored.

## Impact
The attacker gets full control over the victim's Geode account.

For verified mod developers this poses a supply-chain attack risk, as verified mod developers can publish new mod updates without any verification. If the attacker managed to take over a verified account, they could push a malicious mod update, allowing arbitrary code execution on mod users' machines.

For Geode index staff this poses a similar supply-chain attack risk, as index staff can approve mod updates. If the attacker managed to take over an index staff's account, they could approve malicious mod updates, allowing arbitrary code execution on mod users' machines.

For administrators this poses a similar risk, as administrators can mark any account as verified or as belonging to index staff. Stolen administrator accounts can also push new Geode loader versions.

Benign users behind CGNAT or VPNs can also accidentally log into each other's accounts.

## Remediation and mitigation steps
### Official fix
In the official fix the endpoint creates a fresh login attempt instead of handing the existing one.

### Proposed solution
Instead of handing out the existing login attempt, always create a fresh one.

### Mitigation recommendation
Since direct detection is not possible (see [Detection](#detection)), all sessions should be invalidated, prompting all users to log in again.

## Detection
Since all hijacked login attempts look like legitimate login attempts, there's no way to reliably detect such sessions.

Operators may still inspect unusual logins, unexpected account modifications, suspicious mod releases, suspicious mod approvals, suspicious loader releases or unexpected account verifications/staff privileges.

## Weaknesses
- **CWE-291** Reliance on IP Address for Authentication - Geode Server relies on IP addresses as unique client identifiers
- **CWE-488** Exposure of Data Element to Wrong Session - Geode Server leaks login attempt data between different clients

## CVSS rationale
### Scope
CVSS 3.1 uses S:C and CVSS 4.0 uses SC:H/SI:H/SA:H because of the supply-chain risk from [Impact](#impact):
- Mod users have to download mod updates manually, but the action is routine and Geode allows users to download all mod updates with a single button, meaning most users never verify which mods are being actively updated. This is a different security authority, as mods run on user machines.
- Verified-developer uploads skip review, so their updates are available to all mod users immediately.
- Loader updates install on launch, so a breached admin account can lead to potential arbitrary code execution with no user interaction other than opening the game.

### User interaction
CVSS 3.1 uses UI:R and CVSS 4.0 uses UI:P because the victim needs to start a login attempt.

### Attack complexity / Attack requirements
CVSS 3.1 uses AC:H and CVSS 4.0 uses AT:P because the attacker needs to share an IP address with the victim and needs to win the race.

## Timeline
- 2026-11-26: Vulnerability found
- 2026-11-28: Vulnerability reported
- 2026-11-28: Vulnerability acknowledged
- 2026-11-30: Advisory written
- 2026-12-02: Vulnerability fixed
- 2026-12-02: Fixed release published
- 2026-12-04: Advisory published

## Important links
### Official fix
- [Fix commit](https://github.com/geode-sdk/server/commit/6b04c513423715e5c66a3c15ca663435fa923efa)
- [v0.61.3 commit](https://github.com/geode-sdk/server/commit/c5437884f9169e86ee54e31490eaa559e03203c5)
- [v0.61.3 release](https://github.com/geode-sdk/server/releases/tag/v0.61.3)
### Related advisories
- [Client IP can be spoofed using X-Forwarded-For and Forwarded headers (04)](./04-xff-client-ip-spoofing.md)
- [Device-flow poll throttling is ineffective (07)](./07-ineffective-poll-throttling.md)