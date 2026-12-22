# Synthetic SentinelOne API fixtures

Hand-built shapes from SentinelOne's **public** API docs for CI unit tests.

Placeholders only: `contoso`, `WS-01`, `HOST-A`, `dc01.contoso.com`,
`usea1-contoso.sentinelone.net`, numeric site id `9001002003`,
RFC 5737 IPs (`192.0.2.x`), fake token `FAKE-S1-TOKEN-0000`.
Never commit live tenant payloads.

List-repr IP cleanup fixture for ticket #583:

- `agent_list_inet.json` — one agent whose `inet` fields are lists, with a
  public `externalIp` (`172.114.10.20`), a private `lastIpToMgmt`
  (`172.16.5.10`), and adapter name/MAC rows. Placeholders only.

Inventory fixtures for ticket #467:

- `agents_page1.json` / `agents_page2.json` — two-page cursor (`nextCursor`)
- `agents_count.json` — `GET /agents/count`
- `agents_limit_5000_400.json` — rejected `limit=5000`

Threats / alerts fixtures for ticket #468:

- `threats_page1.json` / `threats_page2.json` — two-page `GET /threats` cursor
- `alerts_rest_200.json` — `GET /cloud-detection/alerts` success
- `alerts_rest_403.json` — REST alerts denied (role)
- `alerts_graphql_200.json` — unified alerts GraphQL read-only query response

Activities fixtures for ticket #469:

- `activities_types.json` — `GET /activities/types` id → action name map
- `activities_page1.json` / `activities_page2.json` — two-page `GET /activities`
  cursor (`createdAt__gte` required on every call)

Threat file fetch fixtures for ticket #470:

- `threat_fetch_file_200.json` — `POST /threats/fetch-file` success (`affected: 1`)
- `threat_timeline_pending.json` — timeline before downloadUrl is ready
- `threat_timeline_with_download.json` — timeline with `/agents/…` downloadUrl
- `threat_get_by_id.json` — `GET /threats?ids=` single Contoso threat (WS-01)

Endpoints view false role-deny fixtures for ticket #586:

- `rbac_role_endpoints_page_false_view_true.json` — Endpoints page `value: false`
  with child `View: true` (6/55-style partial grant)
- `rbac_role_no_endpoints_view.json` — Endpoints View denied (second merge role)
- `rbac_roles_two.json` — two site roles for multi-role merge tests
- `agents_403_permission.json` — `GET /agents` role denial sample
