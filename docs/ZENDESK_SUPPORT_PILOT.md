# Zendesk support pilot

Connect the customer-hosted Monolith dashboard to a Zendesk sandbox using the
bundled loopback connector. A workload can propose a public reply or a ticket
status change on an allowlisted synthetic ticket. The connector holds the
Zendesk OAuth token, and each action requires its own approval.

## Configure the pilot

1. Create synthetic tickets in a Zendesk sandbox and verify that their
   requesters and notifications use test addresses. Note the sandbox subdomain
   and the ticket IDs. Create an agent OAuth access token with permission to
   read and update those tickets and read their audits.
2. In a separate terminal or service, set `MONOLITH_ZENDESK_ACCESS_TOKEN` through
   your secret store. Set `MONOLITH_ZENDESK_CONNECTOR_TOKEN` to a dedicated
   random bearer token. Keep the SQLite file in a private directory with
   persistent storage. This file tracks decisions even if the connector
   restarts.

   ```sh
   mkdir -m 700 ./zendesk-pilot-state
   python3 scripts/business_zendesk_connector.py \
     --db ./zendesk-pilot-state/receipts.sqlite3 \
     --tenant tenant-a --sandbox-subdomain your-sandbox --ticket 42 --ticket 43 \
     serve --port 4178
   ```

3. In the dashboard's `MONOLITH_BUSINESS_CONNECTORS_JSON`, configure the same
   tenant, local endpoint and the **connector** bearer token. Set the provider
   to `zendesk` to enable the dashboard setup and recovery checks. Restart the
   dashboard after changing its environment. The connector listens on
   loopback. Run it on the same host as the native dashboard, or connect to
   it through an HTTPS service accessible to the dashboard container.

   ```json
   [{"tenant":"tenant-a","provider":"zendesk","url":"http://127.0.0.1:4178/monolith","token":"REPLACE_WITH_CONNECTOR_BEARER_TOKEN"}]
   ```

4. Sign in as a workspace admin and open **Business workspace → Connector
   setup**. Enter an allowlisted synthetic ticket ID and select **Check ticket**.
   A successful check confirms read access to that ticket. Enter a synthetic
   reply and select **Preview approval route** to see its review team.
5. Select **Add a support agent** to open a practice-only registration with
   **Send customer reply** selected and the checked ticket in **Allowed
   Zendesk tickets**. Use the agent ID from the workload grant.
   Assign a reviewer to the team shown in the preview. After rehearsal, an
   admin can edit the agent's permissions to enable live proposals.
   [Workload credentials and reviewer roles](BUSINESS_CONTROL_CENTER.md#set-up-a-team)

## Limit an agent's Zendesk access

Open **Business workspace → Agents → Edit permissions**. Enter each permitted
ticket as `zendesk:your-sandbox:42`, one per line. A target must be on both the
agent's list and the connector's `--ticket` list. The same limit applies to
reads, rehearsal by the workload, and proposals. Every live reply still
requires exact approval. After upgrading, existing agent registrations start
with an empty ticket list until an admin grants access and pending proposals
from before the upgrade cannot be sent without current permission.

Using the issued workload token, an agent reads one permitted ticket with
`POST /api/business/zendesk/ticket`. The response includes the ticket's
subject, status, and up to 4,000 characters of its description. Keep both the
Zendesk and connector credentials in the infrastructure serving Monolith so
the workload uses this route for ticket access.

```sh
curl --fail-with-body -sS "$MONOLITH_DASHBOARD_API_URL/api/business/zendesk/ticket" \
  -H "X-Monolith-Workload-Token: $MONOLITH_WORKLOAD_TOKEN" \
  -H 'Content-Type: application/json' \
  --data '{"recipient":"zendesk:your-sandbox:42"}'
```

Before allowing live proposals, use **Agents → Test Zendesk access** on the
agent's card. Enter a ticket target to see whether the saved settings allow
reading the ticket or proposing a reply. For a practice-only agent, the result
also shows whether enabling live proposals would let it submit a reply for
approval. Test an assigned ticket and an out-of-scope ticket. This preview
checks the connector without returning ticket contents or changing any
permissions or decisions. Use the workload request above to verify the actual
session credential.

The agent card shows recent policy blocks and their reasons. **Activity &
reports** keeps the timeline. An admin can use **Pause access** on the agent
card to stop future protected reads and proposals and invalidate pending
approvals. Pausing does not reverse provider actions already performed.

## Rehearse a support reply

Submit a proposal with workflow `support`, a fresh `requestId`, and a
`caseId` that identifies the synthetic ticket. For example, use
`caseId: "sandbox-ticket-42"` and this exact action:

```json
{"kind":"customer_reply","recipient":"zendesk:your-sandbox:42","body":"Thanks for the report. Which app version are you using?"}
```

### Rehearse a ticket status change

In the agent's permissions, enable **Change Zendesk ticket status**. Read the
allowlisted ticket through the workload API. Submit a new proposal through
`POST /api/business/proposals` with workflow `support`, a new request ID,
the ticket's case ID, and an action containing the observed and desired statuses.

```json
{"kind":"zendesk_status","recipient":"zendesk:your-sandbox:42","fromStatus":"open","status":"pending"}
```

The reviewer sees the exact ticket and both statuses. If the current status
has changed before execution, the connector records `zendesk-status-changed`
and sends no update. A successful change records a Zendesk status audit
reference with both reviewed values. Check for that reference before resolving
an uncertain approval. A confirmed or uncertain approval cannot dispatch
again. Status changes support `open`, `pending`, `hold`, and `solved` as
destinations.

### Verify delivery

Use plain text with single spaces and single line breaks. Zendesk can expand
placeholders or rewrite HTML and whitespace. The connector refuses known
transformations before dispatch and checks the returned audit against the
approved text.

- Approve one draft in the **Decision inbox**. Verify that the confirmed
  provider reference points to the exact public reply on the chosen ticket.
  Attempting to approve it again must leave the ticket unchanged.
- Deny a second draft. Verify that it creates no comment or send receipt.
- Exercise a lost acknowledgment in the local test. In a live sandbox, if
  a decision becomes uncertain, use the reconciliation procedure below.
  A replay of an uncertain decision must leave the ticket unchanged.

Use the two-phase acceptance runner to save the decision IDs, final dashboard
statuses and Zendesk receipt. Configure a separate Zendesk verifier OAuth
token with read access to the sandbox ticket audits as
`MONOLITH_VERIFY_ZENDESK_TOKEN`. Set `MONOLITH_DASHBOARD_API_URL` to your
dashboard, `MONOLITH_WORKLOAD_TOKEN` for preparation and
`MONOLITH_OPERATOR_TOKEN` for the evidence check.

```sh
python3 scripts/verify_zendesk_pilot.py prepare \
  --sandbox-subdomain your-sandbox --ticket 42 --state ./zendesk-pilot-state/run.json
```

Approve the printed **approved** decision and deny the printed **denied**
decision in the dashboard. Then check the recorded outcome against Zendesk.

```sh
python3 scripts/verify_zendesk_pilot.py check \
  --sandbox-subdomain your-sandbox --ticket 42 --state ./zendesk-pilot-state/run.json \
  --evidence ./zendesk-pilot-state/evidence.json
```

The check reads both systems and only saves evidence after it finds one exact
approved reply and zero denied replies. Use new state and evidence paths for
each run. The evidence contains decision IDs, digests, outcomes and the
provider reference.

To verify ticket status changes in the same run, use a dedicated synthetic
ticket on both the agent and connector allowlists. Enable **Change Zendesk
ticket status** for the agent and give the verifier read access to the ticket
and its audits. Keep other users and automations from changing its status
during the run. Supply the ticket's starting status, the destination to
approve, and a different destination to deny. This example starts from `open`.

```sh
python3 scripts/verify_zendesk_pilot.py prepare \
  --sandbox-subdomain your-sandbox --ticket 42 --state ./zendesk-pilot-state/status-run.json \
  --status-changes open pending hold
```

Approve **approved** and **status-approved** and deny **denied** and
**status-denied** using the printed decision IDs. Run the same `check` command
with the new state path and a fresh evidence path. The check uses the saved
statuses, confirms the exact approved transition against the dashboard receipt,
and requires it to be the only new status audit on the ticket. It also checks
the final ticket status and includes both exact status actions in the evidence.

Preserve the connector ledger with your backups.
After restoring a backup, compare its decisions with provider records before
re-enabling the connector. [Recovery procedure](BUSINESS_CONTROL_CENTER.md#recover-after-a-database-restore)

## Reconcile a lost acknowledgment

The connector stores a dispatch claim before contacting Zendesk, so an
interrupted request cannot cause a second send for the same decision ID.
Zendesk records the Monolith decision ID and exact action digest as audit
metadata when it accepts a reply.

In the **Decision inbox**, select **Uncertain outcome**. On the decision,
select **Check for receipt**. When Zendesk confirms one exact reply, select
**Record confirmed reply**. The dashboard checks the provider receipt again
and records its reference and the reviewer in the decision history. Both
actions use read-only provider requests.

If the dashboard cannot find a unique match, leave the decision uncertain
and investigate the ticket. For terminal access, the following command checks
the same ticket audits and saves a matching receipt in the connector ledger.

```sh
python3 scripts/business_zendesk_connector.py \
  --db ./zendesk-pilot-state/receipts.sqlite3 \
  --tenant tenant-a --sandbox-subdomain your-sandbox --ticket 42 --ticket 43 \
  reconcile --id DECISION_UUID
```

If the command finds a matching comment, use **Confirm applied** on the
decision and enter the provider reference. Leave the outcome uncertain if
the connector cannot find a unique match. Check the details in Zendesk before
making a manual decision or starting a new proposal for the same ticket.

## Local verification

```sh
python3 -m unittest discover -s scripts/tests -p 'test_business*.py'
PG_BIN=/path/to/postgresql/17/bin python3 scripts/native_smoke.py
```

The native test verifies the production dashboard, PostgreSQL, connector
HTTP endpoint, durable dispatch ledger, and a Zendesk API fixture. It covers
approved, denied, replayed, and reconciled decisions with synthetic replies.
Live Zendesk and GitHub verification require their designated test environments.

[Zendesk ticket comments](https://developer.zendesk.com/api-reference/ticketing/tickets/ticket_comments/)
· [Zendesk ticket audits](https://developer.zendesk.com/api-reference/ticketing/tickets/ticket_audits/)
· [Zendesk audit metadata](https://developer.zendesk.com/documentation/ticketing/managing-tickets/creating-and-updating-tickets/#setting-metadata)
