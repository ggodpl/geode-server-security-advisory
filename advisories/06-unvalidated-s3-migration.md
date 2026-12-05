# S3 migration path re-fetches without validation

| Field | Value |
|-------|-------|
| Product | [geode-sdk/server](https://github.com/geode-sdk/server/) (Geode Server) |
| Affected versions | v0.56.0 through v0.61.3 |
| Fixed in | v0.61.4 ([a06a93d](https://github.com/geode-sdk/server/commit/a06a93d8d81aa14aae110ee82e99925c28e1e705)) |
| CWE | CWE-354 (primary), CWE-367, CWE-252 |
| CVSS 3.1 | 7.1 - CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:L/A:N |
| CVSS 4.0 | 5.1 - CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:N/VI:L/VA:N/SC:H/SI:L/SA:N |
| Reporter | ggodpl |

## Summary
[Geode Server](https://github.com/geode-sdk/server) v0.56.0 through v0.61.3 re-downloads mod files from their original download URLs during the startup S3 migration and uploads them to S3 storage without validation for any approved version that failed an earlier S3 upload. An authenticated attacker can use a redirect URL to change the file content between migration attempts.

## Affected components
The affected component is the [S3 worker](https://github.com/geode-sdk/server/blob/23c6ec81d6a4d6ab1ca7d1e839f0b051950451b9/src/s3_worker.rs).

## Root cause
The startup migration in `migrate_existing_mods_to_s3` retries migrations for all latest versions without a `managed_download_link`. 

```rs
async fn migrate_existing_mods_to_s3(data: &AppData) -> anyhow::Result<()> {
    let supported_gd = GDVersionEnum::supported_for_storage();

    // gets the latest approved version of each mod for each supported GD version
    let versions = sqlx::query!(
        "SELECT ...",
        supported_gd as &[GDVersionEnum]
    )
    .fetch_all(&mut *data.db().acquire().await?)
    .await?;

    if !versions.is_empty() {
        let total = versions.len();
        let mut failed = 0;

        tracing::info!(total = versions.len(), "migrating existing mods to S3");

        for record in versions {
            if migrate_one(
                data,
                &record.download_link,
                &record.id,
                &record.version,
                record.mv_id,
            ) // mods without a managed_download_link are migrated using migrate_one
            .await
            .is_err()
            {
                failed += 1;
            }
        }

        tracing::info!(total, failed, "finished migrating mods");
    }
    
    // ...

    Ok(())
}
```

The migration retry is done using the `migrate_one` function, which downloads content from the provided download URL without the hash and zip checks every other path performs and uploads it to the S3 bucket as-is.

```rs
async fn migrate_one(
    data: &AppData,
    original_url: &str,
    mod_id: &str,
    version: &str,
    version_id: i32,
) -> anyhow::Result<()> {
    let bytes = mod_zip::download_mod( // uses the download_mod function, which performs no additional checks...
        data.check_dns_http_client(),
        original_url,
        data.max_download_mb(),
    )
    .await?;

    upload_mod(data, bytes, mod_id, version, version_id, true).await // ...and uploads straight to the S3 bucket
}

async fn upload_mod(
    data: &AppData,
    bytes: Bytes,
    mod_id: &str,
    version: &str,
    version_id: i32,
    is_migration: bool,
) -> anyhow::Result<()> {
    let storage = data.cdn_storage().expect("mod storage must be set by now");
    let mut db = data.db().acquire().await?;

    let path = path_for_mod(mod_id, version);
    let public_url = storage.asset_url(&path);

    storage
        .store(&path, &bytes, "application/octet-stream") // stores with no additional checks...
        .await?;

    update_managed_download_link(version_id, Some(&public_url), &mut db).await?; // ...and updates the managed_download_link 

    // ...

    Ok(())
}
```

```rs
pub async fn download_mod(
    http_client: &reqwest::Client,
    url: &str,
    limit_mb: u32,
) -> Result<Bytes, ModZipError> {
    download(http_client, url, limit_mb).await // gets raw bytes from a URL
}
```

S3 failures and channel drops are silent and aren't retried until the next startup migration. The `send_s3_task` function returns a boolean, but all callers ignore it.

```rs
pub(crate) fn send_s3_task(&self, task: S3WorkerTask) -> bool {
    let Some(sender) = self.s3_sender.get() else {
        return false;
    };
    let request_id = http::REQUEST_ID.try_with(|id| *id).ok();
    sender.try_send(QueuedS3Task { task, request_id }).is_ok() // this can fail
}
```

```rs
#[post("/mods/{id}/versions")]
#[tracing::instrument(skip_all, fields(mod_id = %path))]
pub async fn create_version(
    path: web::Path<String>,
    data: web::Data<AppData>,
    payload: web::Json<CreateQueryParams>,
    auth: Auth,
) -> Result<impl Responder, ApiError> {
    // ...

    if make_accepted {
        // ...

        data.send_s3_task(S3WorkerTask::UploadMod { // all 3 callers ignore the return value
            data: bytes,
            mod_id: the_mod.id,
            version: version.version.clone(),
            version_id: version.id,
        });
    }
    // ...
}
```

## Attack scenario
The attacker needs a way to publish many mod versions in very quick succession. Since regular mod developers need to have their mod versions approved by a staff member, this can only be reliably done with a verified account.

Steps:
- Attacker creates a valid Geode mod
- Attacker introduces an S3 failure, for example by sending 64 mod versions that will fill up the entire channel
- Attacker sets up a redirect URL that points to a valid Geode mod
- Attacker publishes a malicious mod version that uses the redirect URL as the download URL
- Since the mod was unable to migrate, it is left with no `managed_download_link`
- Attacker changes the redirect target to point to a different resource (such as an internal resource, see [05](./05-ssrf-filter-bypass.md))
- Attacker waits for the server to redeploy or restart
- Geode Server runs a background migration task to catch up all unmigrated mod versions
- Geode Server migrates the malicious mod version using a path that does not validate the download URL, which now points to a different resource
- Geode Server downloads the resource at the provided URL
- Geode Server uploads the resource to a public S3 bucket and sets the S3 bucket file link as the mod download URL
- Attacker can download the resource from the S3 bucket

## Impact
The attacker can download any exposed local resource (full SSRF, chained with [05](./05-ssrf-filter-bypass.md)).

The attacker can swap the redirect target to a different download URL after staff review if the S3 task fails for any reason.

## Remediation and mitigation steps
### Official fix
Fixed by [#105](https://github.com/geode-sdk/server/pull/105), which adds logging to `send_s3_task` and `upload_mod`, changes the download function in `migrate_one` to `download_mod_hash_comp`, and runs `migrate_existing_mods_to_s3` every 3 hours.

### Proposed solution
Instead of downloading with no validation, use a hash-comparing download function (like `download_mod_hash_comp`) and compare the downloaded resource hash with the stored hash. Additionally, add sufficient logging for failed S3 tasks in `send_s3_task` and use the returned boolean value.

## Detection
Operators may recompute hashes of S3 objects and compare them to the stored version hashes.

## Weaknesses
- **CWE-354** Improper Validation of Integrity Check Value - Geode Server does not compare the downloaded resource's hash with the stored version hash
- **CWE-367** Time-of-check Time-of-use (TOCTOU) Race Condition - Geode Server checks the resource's validity at a different time than when it's used
- **CWE-252** Unchecked Return Value - Geode Server never checks the return value of `send_s3_task`

## CVSS rationale
### Privileges required
CVSS 3.1 and CVSS 4.0 use PR:L because verification status is required for reliable exploitation.

### Attack complexity / Attack requirements
CVSS 3.1 uses AC:H and CVSS 4.0 uses AT:P because the attacker has to wait for a server restart, which they can't control.

### Integrity
CVSS 3.1 uses I:L and CVSS 4.0 uses VI:L + SI:L because swapping the mod's contents only matters for unverified developers, who can't cause S3 failures reliably, and because the Geode loader checks the hash of the downloaded mod updates.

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
- [Fix commit](https://github.com/geode-sdk/server/commit/a06a93d8d81aa14aae110ee82e99925c28e1e705)
- [v0.61.4 commit](https://github.com/geode-sdk/server/commit/0e8ef6d6589f99a95764d8c270f8f9a5b04fb152)
- [v0.61.4 release](https://github.com/geode-sdk/server/releases/tag/v0.61.4)
### Related advisories
- [SSRF destination validation bypass (05)](./05-ssrf-filter-bypass.md)