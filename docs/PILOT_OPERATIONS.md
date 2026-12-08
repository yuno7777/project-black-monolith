# GitHub triage pilot operations

Run one configured GitHub repository and one tenant per deployment. Keep
the database and module services private. Serve the dashboard and any remote
workload connections over HTTPS. Provision separate workload, operator, and
GitHub credentials through the deployment's secret store.

## Choose a deployment profile

Run `./monolith init` once in the release directory. Put the deployment
settings in its protected `.env` or inject them through the secret store.
Add `--check` to validate configuration without starting containers.

| Command | What runs on this host |
| --- | --- |
| `./monolith deploy lean` | Dashboard and PostgreSQL. All three protection modules run on infrastructure you already operate. |
| `./monolith deploy standard` | Dashboard, PostgreSQL, and all three protection modules. Use this for a standalone host. |
| `./monolith deploy team` | Standard services plus signed critical-event webhook delivery and named operator accounts. |

For lean, set `MCP_SHIELD_INTERNAL_URL`, `VECTOR_ANCHOR_INTERNAL_URL`, and
`TRACE_AUDIT_INTERNAL_URL` to the private HTTPS service origins. Provision
matching tenant, admin, and per-module ingest credentials on both sides.
Configure the remote modules to send events and check revocation against
the private HTTPS address of this dashboard. Configure agent clients with
the matching module addresses and workload grants, and run the protected
session rehearsal before admitting traffic. The gateway still requires
the protection modules to pass its preflight.

For team, set `OPERATOR_TOKENS_JSON` using the identity guide and give
each operator an individual credential. Set `MONOLITH_ALERT_WEBHOOK_URL`
to the HTTPS receiver and install a shared
`MONOLITH_ALERT_WEBHOOK_SECRET` there. Lean and standard omit webhook
delivery. The original `docker compose up` command continues to support
the existing developer stack.

Add `--managed-database` to any profile to use a prepared PostgreSQL 17
database in place of the local database and bootstrap containers. Provision
the roles in `supabase/bootstrap/001-runtime-role.sh` before starting.
Supply `DATABASE_ADMIN_URL` for the migration login and `DATABASE_URL`
for the restricted runtime login, both on the same direct database endpoint.
The runtime login must be a member of the `monolith_app` role. Both URLs
must include `?sslmode=verify-full` and the endpoint's certificate must
chain to a root trusted by the dashboard image. Use a direct connection
that supports the migrator's session advisory lock and live notifications.

The default Compose project is `monolith-<profile>`, with
`-managed` appended for a managed database. Keep the same project for
updates to that deployment. To change profiles, restore into a separate
project and follow the recovery checks before moving traffic. Set
`MONOLITH_DASHBOARD_PORT`, `MONOLITH_VECTOR_ANCHOR_PORT`, and
`MONOLITH_TRACE_AUDIT_PORT` to unused loopback ports for side-by-side
verification. Point the test gateway at those same published addresses.

## Check the pilot before admitting workloads

Record the candidate commit, archive checksum, Compose project, and tenant.
Run the [first protected event rehearsal](GITHUB_TRIAGE_QUICKSTART.md#see-your-first-protected-event)
in a disposable deployment. In the pilot, provision separate admin, analyst,
and viewer accounts using the [identity guide](IDENTITY_AND_ACCESS.md#operator-configuration-and-browser-sessions).
The base Compose file bootstraps one admin. Deploy the production operator map
or OIDC settings through your deployment configuration.

Sign in separately as each operator. Use **GitHub approvals** or the business
**Decision inbox** to inspect the exact destination and action. An approved
review must record the reviewer, decision outcome, and provider receipt.
Use the viewer account to confirm read access and absence of review controls.
Revoke a test session from **GitHub approvals** and verify its requests are
refused. From **Operations → Agent incident controls**, pause the test agent
and export its evidence. Confirm a separate authorized workload can still run.
Enter why you are resuming the agent, select **Sign off and resume**, and verify
that the test session remains revoked.

## Rotate credentials

Rotate one credential at a time through the deployment secret store. Record
the identity, scope, change time, and verification outcome. Use a synthetic
test action or read to confirm the replacement works.

- For a workload token, follow the [overlapping digest procedure](IDENTITY_AND_ACCESS.md#authenticated-agent-workloads).
  Recreate the dashboard and workload-facing modules after adding the new
  digest and again after removing the old digest. Confirm the new token can
  read its assigned issue or source and that the previous token is refused.
- For a GitHub token, replace `MONOLITH_GITHUB_TOKEN` with a token scoped to
  the same test repository. Recreate the dashboard, check the fixture issue,
  and revoke the previous credential in GitHub after the check.
- For a Zendesk connector bearer token, pause the affected agent, replace the
  matching dashboard and connector values, and restart both processes. Reuse
  the connector's receipt ledger. Use **Check ticket** to verify the connector
  and its allowlist before resuming. Rotate the Zendesk OAuth token in the
  connector process using the same pause and ticket check.

With Compose, run these commands from the deployed release after updating the
protected deployment environment. Include the deployment's usual override files.

```sh
docker compose -p "$COMPOSE_PROJECT_NAME" --env-file "$DEPLOYMENT_ENV" \
  up -d --wait --no-deps --force-recreate dashboard
docker compose -p "$COMPOSE_PROJECT_NAME" --env-file "$DEPLOYMENT_ENV" \
  up -d --wait --no-deps --force-recreate vector-anchor trace-audit
./monolith doctor
```

## Approval outcomes

The dashboard stores the repository, issue, proposed content, workload scope,
reviewer, timestamps, and GitHub response status. It records approval consumption
before contacting GitHub. The final dispatch and session revocation use the same
session lock. A request admitted to GitHub may finish before revocation commits.

Treat `uncertain`, or a `dispatching` action left after a crash, as work that
may have reached GitHub. Open the issue from **GitHub approvals** and check
the comment or issue timeline against the exact reviewed action. If the
evidence is conclusive, use **Record GitHub verification** to record the
observed outcome and its GitHub reference. An interrupted dispatch becomes
eligible for verification after one minute. The record keeps the original
approver and response alongside the verification reviewer, time and note.

While an equivalent action is unresolved, another approval for the same
change is blocked. If you verify that the change was applied, deny matching
proposals created before verification. If you verify that it was not applied,
a fresh proposal can be reviewed. Keep the action unresolved when the evidence
is inconclusive. Every consumed approval stays closed to replay.

## Backup and restore

Stop the dashboard, the alert dispatcher, and the three modules before making
a maintenance backup. Keep PostgreSQL running for the logical dump. Retain
the release archive and deployment configuration version with the backup.

```sh
pg_dump --format=custom --file=monolith.dump "$DATABASE_ADMIN_URL"
pg_restore --exit-on-error --single-transaction --dbname="$RESTORE_DATABASE_URL" monolith.dump
```

For the Docker Compose deployment, back up the four module volumes separately.
Use the original Compose project name to locate the volumes. Restore into a new
project with no module volumes and keep its services stopped until the database
and approval checks below pass.

```sh
docker compose -p monolith stop dashboard alert-dispatcher mcp-shield vector-anchor trace-audit
bash scripts/pilot_module_volumes.sh backup monolith ./module-backup
bash scripts/pilot_module_volumes.sh restore monolith-recovery ./module-backup
```

On Linux the backup helper stages the four archives in a private sibling
directory and publishes the destination once the checksum manifest is complete.
After an ordinary backup failure you can retry the same path. Existing backup
destinations are preserved.

The helper verifies every archive's SHA-256 before creating volumes and refuses
existing destinations. Restore only backups you trust. Keep the original named
volumes until recovery is verified. If extraction fails, the helper removes
volumes created by that restore so you can correct the backup and retry the
same project. If the host loses power or cleanup reports an error, use a fresh
recovery project and inspect the partial volumes before removing them. Keep the original MCP-Shield baseline key with the
release configuration so the restored baseline can still be validated.

Restore into a new database with the bootstrap roles in place. Start with the
GitHub credential absent and verify the restored ledger and approval history.
Expire pending approvals and mark interrupted dispatches uncertain on the
restored database before enabling a write credential. This avoids dispatching
an old approval whose result occurred after the backup.

```sql
update monolith.github_triage_actions
   set status = case when status = 'dispatching' then 'uncertain' else 'expired' end,
       finished_at = clock_timestamp()
 where status in ('pending', 'dispatching');
```

For deployments using the business workspace, apply the [business decision
recovery procedure](BUSINESS_CONTROL_CENTER.md#recover-after-a-database-restore)
before re-enabling its connector.

Reconcile the affected issues against GitHub before asking reviewers to approve
new proposals. Backups may contain drafts and operational evidence. Restrict
access to the same operators who can read that data in the dashboard.

## Build versioned archives

Use **Reproducible source release** to build the source archive and Linux,
macOS, and Windows bundles with one version. A published tag such as
`v0.4.0-rc.5` starts packaging with version `0.4.0-rc.5`. For manual
packaging, GitHub requires the workflow with `workflow_dispatch` on the
default branch. Use a release-candidate ref that contains the versioned
workflow, such as `release/pilot-0.4.0-rc.5`.

```sh
release_ref=release/pilot-0.4.0-rc.5
gh workflow run package.yml --ref "$release_ref" -f version=0.4.0-rc.5
gh run list --workflow package.yml --branch "$release_ref" --event workflow_dispatch --limit 5
run_id=REPLACE_WITH_DISPATCH_RUN_ID
gh run watch "$run_id" --exit-status
gh run view "$run_id" --json headSha,conclusion
gh run download "$run_id" --dir ./pilot-artifacts
for artifact in ./pilot-artifacts/black-monolith-*; do
  (cd "$artifact" && sha256sum -c *.sha256)
done
```

Replace the example run ID with the dispatched run and verify its commit
before using the artifacts. The version accepts three numeric parts and an
optional lowercase suffix containing letters, digits, and dots.
Pull request builds use the development version `0.3.0-rc.1`.

## Upgrade and rollback

1. Verify the new archive checksum. Take a maintenance backup and retain the
   previous release archive.
2. Reuse the deployment credentials and data volumes. Run the new release's
   migrator and start the new dashboard and modules. Run `./monolith doctor`
   and confirm a read, proposal, review, and ledger lookup on a test issue.
3. To roll back this additive migration, stop the new release and redeploy the
   previous application against the same database. Leave the newer table in
   place to preserve review history. Keep the GitHub credential out of the
   rollback deployment. Restore a backup only if the database requires it.

### Verify an installed deployment

Run the verifier from a source or platform release bundle. Set
`MONOLITH_DASHBOARD_API_URL` and `MONOLITH_OPERATOR_TOKEN` through the
deployment environment. The command checks the installed files, then uses
the signed-in dashboard to compare release identity, the event-envelope
schema digest, live migration checksums and module readiness.

```sh
./monolith verify-deployment --version VERSION --manifest-sha256 TRUSTED_DIGEST
```

Take the manifest digest from a trusted release archive. Use `--stdio-mcp`
when MCP-Shield runs as a local gateway binary. Add `--receipt FILE` to
verify an exported GitHub or business confirmation for the signed-in
tenant. The receipt check requires the evidence signing key unless you
deliberately pass `--allow-unsigned-receipt`. It does not contact the
provider or send an action. A failed check returns exit status 1.

### Rollback with VectorAnchor source permissions

Under **Onboarding → Document source permissions**, enter an optional
expiration time for temporary document access. The preview shows the current
and planned deadlines. Apply refuses the change if the active grant or its
deadline changed after preview. At expiry, new retrievals omit the source
before ranking. Reapplying access after expiry requires a new preview.

Temporary grants are stored separately from indefinite grants. Back up the
entire source policy SQLite database with the Chroma volume. A restore retains
the original expiry. Keep source policy edits paused if you roll back the
VectorAnchor reader to a release that predates temporary grants. That reader
can continue enforcing existing indefinite grants. Temporary grants remain
unavailable until a compatible reader is restored.

When a corpus has source permissions, keep a permission-aware VectorAnchor
running against its original Chroma volume during a dashboard rollback.
Releases from before source permissions can read that volume but do not enforce
its grants. Keep the original event-ingest credential and workload configuration
so VectorAnchor can check live revocations against the rolled-back dashboard.

For a dashboard rollback to a release with compatible database migrations
and authorization features, deploy only the previous dashboard. With Compose,
reuse the existing project name and environment file. Disable GitHub and
business connector dispatch while you verify the rollback.

```sh
MONOLITH_GITHUB_TOKEN= MONOLITH_BUSINESS_CONNECTORS_JSON= docker compose \
  --project-name "$COMPOSE_PROJECT_NAME" \
  --env-file "$DEPLOYMENT_ENV" \
  --file "$PREVIOUS_RELEASE/docker-compose.yml" \
  up -d --no-deps --build dashboard
```

Confirm the running VectorAnchor still belongs to the permission-aware release.
Verify retrieval with an allowed workload, one without a source grant, and a
revoked session. Check the retained approval and event history through the
dashboard. To restore the source-permissions dashboard, redeploy the newer
dashboard against the same data. Re-enable write credentials after reconciliation.
If you need to roll back VectorAnchor itself, choose a release that supports
source permissions and verify enforcement before restoring service.

### Compatibility for agent pauses and workflow policies

Use a dashboard release that supports every active agent pause and published
GitHub workflow policy. Before rolling back to a dashboard that predates
agent pauses, keep affected workloads stopped for the rollback window.
Individual revoked sessions remain recorded in PostgreSQL, and the newer
dashboard will enforce the preserved agent pause when it returns. Keep provider
credentials disabled throughout a rollback to a dashboard that predates the
published policies. Check the active pause, policy revision, source grants,
and interrupted approvals after rolling forward, before admitting workloads
and restoring provider credentials.

Use the [developer quickstart](GITHUB_TRIAGE_QUICKSTART.md) for the pilot
workflow and the [verification report](PILOT_VERIFICATION.md) for gate results.
