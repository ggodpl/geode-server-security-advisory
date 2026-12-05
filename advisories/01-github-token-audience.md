# GitHub token audience not verified during authentication

| Field | Value |
|-------|-------|
| Product | [geode-sdk/server](https://github.com/geode-sdk/server/) (Geode Server) |
| Affected versions | v0.36.0 through v0.61.1 |
| Fixed in | v0.61.2 ([7aa519a](https://github.com/geode-sdk/server/commit/7aa519a482b10e24edfa527dfe6421fa03f30b56)) |
| CWE | CWE-1390 (primary), CWE-346 |
| CVSS 3.1 | 9.6 - CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H |
| CVSS 4.0 | 9.4 - CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H |
| Reporter | ggodpl |

## Summary
[Geode Server](https://github.com/geode-sdk/server) v0.36.0 through v0.61.1 does not verify that a GitHub access token submitted to the `POST /v1/login/github/token` endpoint was issued to the server's own OAuth application. A remote attacker who obtains any valid GitHub access token for a victim's account, including a token with no scopes (for example, by getting the victim to authorize an attacker-controlled OAuth application), can exchange it for a Geode authentication token and take over the victim's Geode account, including verified developer, index staff, or administrator accounts that can publish or approve mod and loader updates.

## Affected components
The affected endpoint is [`POST /v1/login/github/token`](https://github.com/geode-sdk/server/blob/57baa3c97411eb376f1d292cd4c69db5b946b48c/src/http/endpoints/auth/github.rs#L255-L292). The faulty GitHub authentication client is in [`src/auth/github.rs`](https://github.com/geode-sdk/server/blob/57baa3c97411eb376f1d292cd4c69db5b946b48c/src/auth/github.rs#L214-L241).

## Root cause
The `get_user` function did not verify the audience of a GitHub OAuth token, only checking the user the token was issued to, treating the token as proof of identity. This applies to any valid GitHub token scoped to that user, without requiring any OAuth scopes.

The offending code:
```rs
pub async fn get_user(&self, token: &str) -> Result<GitHubFetchedUser, AuthenticationError> {
    let resp = self
        .http_client
        .get("https://api.github.com/user") // tries to fetch the user...
        .header("Accept", HeaderValue::from_str("application/json").unwrap())
        .header("User-Agent", "geode_index")
        .bearer_auth(token) // ...by authenticating with the provided token...
        .send()
        .await?;

    // ...

    resp.json::<GitHubFetchedUser>() // ...and returns the fetched user as the authenticated user
        .await
        .inspect_err(|e| tracing::error!("github::get_user: failed to parse response: {e}"))
        .or(Err(AuthenticationError::InternalError(
            "Failed to parse user JSON received from GitHub".into(),
        )))
}
```

[GitHub OAuth tokens without scope](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps#available-scopes), [classic personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#permissions), [fine-grained personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#fine-grained-personal-access-tokens) and [GitHub App user tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app#about-user-access-tokens) (`ghu_`) always give access to public profile information.

For repository-specific tokens, the endpoint uses a vulnerable fallback, as described in [02](./02-repo-token-owner-fallback.md).

## Attack scenario
The attacker does not need any privileges on the Geode Server to abuse this vulnerability. The victim needs to authenticate with a malicious GitHub OAuth application, or have authenticated with a GitHub OAuth application that has been breached in the past. OAuth tokens don't expire by default. Tokens in logs or compromised CI also work.

The scopeless consent screen only asks to read public information, which looks harmless and makes the lure more convincing.

Steps:
- Attacker creates a malicious GitHub OAuth application
- Attacker creates a place (website, service) where that OAuth application is used for authentication
- Victim authorizes with the malicious OAuth application
- Attacker uses the created GitHub access token to log into the victim's Geode account

## Impact
The attacker gets full control over the victim's Geode account.

For verified mod developers this poses a supply-chain attack risk, as verified mod developers can publish new mod updates without any verification. If the attacker managed to take over a verified account, they could push a malicious mod update, allowing arbitrary code execution on mod users' machines.

For Geode index staff this poses a similar supply-chain attack risk, as index staff can approve mod updates. If the attacker managed to take over an index staff's account, they could approve malicious mod updates, allowing arbitrary code execution on mod users' machines.

For administrators this poses a similar risk, as administrators can mark any account as verified or as belonging to index staff. Stolen administrator accounts can also push new Geode loader versions.

## Proof of concept
The following video shows proof of concept. The user authenticates with a GitHub OAuth application called `test`, which is connected to the local Geode Server instance, and logs into the Geode Server. Afterwards, the user goes to an attacker-controlled website and authenticates with a GitHub OAuth application called `Totally the Geode Index`, which despite not being connected to the Geode Server instance is able to perform actions on the account.

https://github.com/user-attachments/assets/a6a25856-e57c-4846-b50c-127837b1913e

[YouTube link](https://www.youtube.com/watch?v=ia_s9ASVeH4)

The attacker-controlled website in the video used the following code to upload a mod on the victim's account:
```js
async function loginToGeode(token) {
  const res = await fetch(`${GEODE_URL}/v1/login/github/token`, {
    method: 'POST',
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    body: JSON.stringify({
      token,
    }),
  });

  const { payload } = await res.json();

  const modCreateRes = await fetch(`${GEODE_URL}/v1/mods`, {
    method: 'POST',
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      Authorization: `Bearer ${payload}`,
    },
    body: JSON.stringify({
      download_link: 'https://github.com/capeling/soggy-mod/releases/download/v1.2.0/capeling.soggy-mod.geode',
    }),
  });
}
```

## Remediation and mitigation steps
### Official fix
In the official fix the token-based authentication was deleted, leaving only the web- and device-flows.

### Alternative solution
Instead of using the `https://api.github.com/user` endpoint and authenticating with the provided access token, `get_user` should use the `https://api.github.com/applications/CLIENT_ID/token` endpoint, authenticate with the GitHub OAuth application's client ID and client secret and pass the `access_token` as a payload.

For example:
```rs
#[derive(Deserialize)]
struct TokenCheck {
    user: GitHubFetchedUser,
}

pub async fn get_user(&self, token: &str) -> Result<GitHubFetchedUser, AuthenticationError> {
    let resp = self
        .http_client
        .post(format!(
            "https://api.github.com/applications/{}/token", // tokens are checked for a specific application
            self.client_id
        ))
        .basic_auth(&self.client_id, Some(&self.client_secret))
        .header(header::ACCEPT, "application/vnd.github+json")
        .header(header::USER_AGENT, "geode_index")
        .json(&serde_json::json!({ "access_token": token }))
        .send()
        .await?;

    match resp.status() {
        s if s.is_success() => {},
        StatusCode::NOT_FOUND | StatusCode::UNPROCESSABLE_ENTITY => {
            return Err(AuthenticationError::InvalidToken);
        },
        s => {
            tracing::error!(status = %s, "github::get_user: unexpected status from GitHub");
            return Err(AuthenticationError::InternalError(
                "Failed to verify token with GitHub".into(),
            ));
        }
    }

    resp.json::<TokenCheck>()
        .await
        .map(|c| c.user)
        .map_err(|e| {
            tracing::error!("github::get_user: failed to parse response: {e}");
            AuthenticationError::InternalError("Failed to parse GitHub response".into())
        })
}
```

### Mitigation recommendation
Since direct detection is not possible (see [Detection](#detection)), all sessions should be invalidated, prompting all users to log in again.

Users should revoke unfamiliar OAuth grants.

## Detection
The raw `access_token`, application ID or other login details are not stored, so detection via database entries isn't possible.

Operators may still inspect nginx access logs for `/v1/login/github/token`, unusual logins, unexpected account modifications, suspicious mod releases, suspicious mod approvals, suspicious loader releases or unexpected account verifications/staff privileges. The token endpoint was also used legitimately in GitHub Actions, so a hit is not necessarily an attack.

## Weaknesses
- **CWE-1390** Weak Authentication - Geode Server insufficiently verifies the user identity before granting them access
- **CWE-346** Origin Validation Error - Geode Server insufficiently verifies the origin of the GitHub tokens it uses as proof of identity

## CVSS rationale
### Scope
CVSS 3.1 uses S:C and CVSS 4.0 uses SC:H/SI:H/SA:H because of the supply-chain risk from [Impact](#impact):
- Mod users have to download mod updates manually, but the action is routine and Geode allows users to download all mod updates with a single button, meaning most users never verify which mods are being actively updated. This is a different security authority, as mods run on user machines.
- Verified-developer uploads skip review, so their updates are available to all mod users immediately.
- Loader updates install on launch, so a breached admin account can lead to potential arbitrary code execution with no user interaction other than opening the game.

### User interaction
CVSS 3.1 uses UI:R and CVSS 4.0 uses UI:A because the primary scenario needs the victim to authorize an OAuth application or generate an access token to their account.

## Timeline
- 2026-11-25: Vulnerability found
- 2026-11-26: Vulnerability reported
- 2026-11-28: Vulnerability acknowledged
- 2026-11-28: Vulnerability fixed
- 2026-11-28: Fixed release published
- 2026-11-30: Advisory written
- 2026-12-04: Advisory published

## Important links
### Official fix
- [Fix commit](https://github.com/geode-sdk/server/commit/7aa519a482b10e24edfa527dfe6421fa03f30b56)
- [v0.61.2 commit](https://github.com/geode-sdk/server/commit/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9)
- [v0.61.2 release](https://github.com/geode-sdk/server/releases/tag/v0.61.2)
### Related advisories
- [Repository-scoped token fallback maps login attempt to repository owner's identity (02)](./02-repo-token-owner-fallback.md)
