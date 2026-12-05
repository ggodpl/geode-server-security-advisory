# Device-flow poll throttling is ineffective

| Field | Value |
|-------|-------|
| Product | [geode-sdk/server](https://github.com/geode-sdk/server/) (Geode Server) |
| Affected versions | v0.1.0 through v0.61.3 |
| Fixed in | v0.61.4 ([54feafa](https://github.com/geode-sdk/server/commit/54feafa2e813f75a66d2d21a5212727a74e1cd72)) (partially) |
| CWE | CWE-799 (primary), CWE-460, CWE-367 |
| CVSS 3.1 | 7.5 - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H |
| CVSS 4.0 | 8.7 - CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N |
| Reporter | ggodpl |

## Summary
[Geode Server](https://github.com/geode-sdk/server) v0.1.0 through v0.61.3 does not effectively rate-limit the `POST /v1/login/github/poll` endpoint. The last poll time is recorded inside a database transaction that is rolled back whenever GitHub responds with `authorization_pending` or `slow_down`, the interval check and update are not atomic, and `slow_down` responses are ignored. An unauthenticated attacker can poll a login attempt without throttling, causing the server to send unthrottled OAuth token requests to GitHub and exhaust the GitHub rate limit shared by all logins, which block authentication for all users for up to an hour and can be repeated.

## Affected components
The affected endpoint is [`v1/login/github/poll`](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/http/endpoints/auth/github.rs#L146-L245).

## Root cause
The `poll_github_login` function sets the last poll timestamp inside of a transaction, which gets rolled back when `poll_github` fails. The `poll_github` function can throw on `authorization_pending` and `slow_down` GitHub errors.

```rs
#[post("/login/github/poll")]
#[tracing::instrument(skip_all)]
pub async fn poll_github_login(
    json: web::Json<PollParams>,
    data: web::Data<AppData>,
    connection_info: ConnectionInfo,
) -> Result<impl Responder, ApiError> {
    
    // ...

    if !attempt.interval_passed() { // checks whether the required interval passed since the last poll
        return Err(ApiError::BadRequest("Too fast".into()));
    }

    // ...

    let mut tx = pool.begin().await?;

    let client = data.github_client();
    github_login_attempts::poll_now(uuid, &mut tx).await?; // sets the last poll's timestamp to Utc::now...
    let token = client.poll_github(&attempt.device_code, true, None).await?; // ...and attempts to poll GitHub. if this throws, the transaction is rolled back and poll time is never commited...
    github_login_attempts::remove(uuid, &mut tx).await?; // ...otherwise, it is simply removed

    tx.commit().await?;
    
    // ...
}
```

Additionally, if 2 poll requests arrive at the same time, they can race because the `github_login_attempt::interval_passed` check happens before the new poll time is set.

## Attack scenario
The attacker does not need any privileges on the Geode Server to abuse this vulnerability.

Steps:
- Attacker hammers the `/v1/login/github/poll` endpoint
- Geode Server fails to throttle polling
- Geode Server keeps making new polls to GitHub, ignoring `slow_down` errors
- GitHub may rate-limit Geode Server's GitHub application

## Impact
The attacker can make Geode Server send multiple poll requests to GitHub API in quick succession.

When combined with the vulnerability described in [03](./03-ip-bound-login-attempts.md), the attacker can reliably win a race against poll-abiding victims.

## Remediation and mitigation steps
### Official fix
Fixed by [#105](https://github.com/geode-sdk/server/pull/105), which combines `poll_now` and `interval_passed` functions into a single atomic query that is outside of any transactions, and adds support for `slow_down` errors.

### Proposed solution
Instead of separating `interval_passed` and `poll_now`, combine them into a single query that both checks the current poll time and updates it:
```rs
pub async fn try_poll(uuid: Uuid, conn: &mut PgConnection) -> Result<bool, DatabaseError> {
    let res = sqlx::query!(
        r#"UPDATE github_login_attempts
        SET last_poll = NOW()
        WHERE uid = $1
            AND last_poll + MAKE_INTERVAL(secs => "interval") < NOW()"#,
        uuid
    )
    .execute(conn)
    .await
    .inspect_err(|e| tracing::error!("{:?}", e))?;

    Ok(res.rows_affected() == 1)
}
```

> [!WARNING]
> Combined with the official and proposed fix for 03, this actually doesn't fix the DoS attack, as each hit will create a new attempt. For fresh attempts, an IP-bound or global rate limit should be used instead.

Don't put the poll throttling mechanism inside of a transaction:
```rs
if !github_login_attempts::try_poll(uuid, &mut pool).await? {
    return Err(ApiError::TooManyRequests("Too fast".into()));
}
```

Act on GitHub's `slow_down` errors, adjusting the polling interval:
```rs
#[tracing::instrument(skip_all)]
pub async fn slow_down(uuid: Uuid, new_interval: Option<i32>, conn: &mut PgConnection) -> Result<Option<i32>, DatabaseError> {
    sqlx::query_scalar!(
        r#"UPDATE github_login_attempts
        SET "interval" = GREATEST("interval", COALESCE($2, "interval" + 5)),
            last_poll = NOW()
        WHERE uid = $1
        RETURNING "interval""#,
        uuid,
        new_interval
    )
    .fetch_optional(conn)
    .await
    .inspect_err(|e| tracing::error!("{:?}", e))
    .map_err(|e| e.into())
}
```

## Weaknesses
- **CWE-799** Improper Control of Interaction Frequency - Geode Server fails to restrict how often the user can poll
- **CWE-460** Improper Cleanup of Thrown Exception - Geode Server rolls back a transaction on `authorization_pending`/`slow_down`, which wrongly discards the poll timestamp
- **CWE-367** Time-of-check Time-of-use (TOCTOU) Race Condition - Geode Server's poll timestamp check and update are not atomic, allowing multiple requests to go through if they are sent in a quick succession

## CVSS rationale
### Availability
CVSS 3.1 uses A:H and CVSS 4.0 uses VA:H because [GitHub limits GitHub Apps and OAuth apps to 2000 OAuth access token requests per hour](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api?apiVersion=2026-03-10), a budget shared by the device and web flows. Unthrottled polling of a single login attempt can exhaust it, blocking authentication for all users for up to an hour, repeatably. GitHub also warns that continuing to make requests while rate limited may result in the integration being banned.

## Timeline
- 2026-11-28: Vulnerability found
- 2026-11-28: Vulnerability reported
- 2026-11-28: Vulnerability acknowledged
- 2026-11-30: Fix proposed in #105, pending review
- 2026-12-02: Advisory written
- 2026-12-03: Fix merged
- 2026-12-04: Fixed release published
- 2026-12-04: Advisory published

## Important links
### Fix
- [#105](https://github.com/geode-sdk/server/pull/105)
- [Fix commit](https://github.com/geode-sdk/server/commit/54feafa2e813f75a66d2d21a5212727a74e1cd72)
- [v0.61.4 commit](https://github.com/geode-sdk/server/commit/0e8ef6d6589f99a95764d8c270f8f9a5b04fb152)
### Related advisories
- [Login attempts bound to client IP (03)](./03-ip-bound-login-attempts.md)
- [Client IP can be spoofed using X-Forwarded-For and Forwarded headers (04)](./04-xff-client-ip-spoofing.md)