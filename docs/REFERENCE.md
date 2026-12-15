# duckicelake reference

The deep reference for [duckicelake](../README.md) — the full feature
inventory, governance internals, endpoint/config tables, and repository
layout. Start with the [README](../README.md) for the what-and-why.

---

## Requirements

> **Object storage is S3.** Any S3-compatible backend works for data
> I/O. Storage-credential scoping comes in two flavors:
>
> - Backends with **STS `AssumeRole` + session policies** (AWS, MinIO):
>   the proxy vends temporary credentials scoped to one table's (or one
>   masked export's) prefix. For real AWS, see
>   *Running against real AWS S3 + STS* below.
> - Backends with **no STS at all** (e.g. Hetzner Object Storage): set
>   `DUCKICELAKE_STS_ENDPOINT=none` and the proxy switches to **remote
>   signing** — every S3 request is authorized against governance and
>   SigV4-signed server-side, so root keys never leave the proxy.
>   DuckLake-direct DuckDB clients (which can't remote-sign) use static
>   per-principal keys scoped by generated bucket policies. See the
>   *Hetzner Object Storage* section in [`OPERATIONS.md`](../OPERATIONS.md).
>
> The pixi dev stack bundles **MinIO** purely so you can spin the whole
> thing up locally in one command; for production, point
> `DUCKICELAKE_S3_*` at your real backend.
>
> **PostgreSQL is required as the DuckLake metastore.**
> The proxy talks to DuckLake's catalog tables through a psycopg pool
> (this is true regardless of the eager hook). The hybrid write model
> additionally relies on PostgreSQL-specific machinery —
> `LISTEN` / `NOTIFY`, an `AFTER INSERT` trigger on
> `ducklake_snapshot`, and `pg_try_advisory_lock` for single-listener
> election. DuckLake itself supports other backends (SQLite, MySQL,
> DuckDB), but those would forgo the eager path: writes are still
> visible through the lazy `LoadTable` materialisation, just without
> the ~1s warm-S3 guarantee. Switching backends is not currently
> wired through the proxy's config.

## Architecture at a glance

```
  Iceberg REST client (PyIceberg, DuckDB iceberg ext, Trino, Spark, …)
              │  HTTP (Iceberg OpenAPI v3)
              ▼
       FastAPI proxy (duckicelake.server)  ──▶ Prometheus /metrics
       │     │     │                       ──▶ /healthz /readyz
       │     │     │                       ──▶ JSON logs
       │     │     │
       │     │     │  STS AssumeRole (per-table session policy)
       │     │     ▼
       │     │   S3 STS     ──▶ vended creds (s3.access-key-id, …)
       │     │
       │     │  SQL via DuckDB+ducklake (write conn + read pool)
       │     ▼
       │  Postgres (psycopg pool)
       │     ├── ducklake_*       — schemas, tables, columns, snapshots, stats, deletes
       │     └── duckicelake_*    — properties, tags, branches, partition-spec sidecar,
       │                            nan_value_count cache, format-version override
       │
       │  S3 direct (object I/O)
       ▼
   data/<ns>/<tbl>/                       ── Parquet data files (DuckLake)
   data/<ns>/<tbl>/                       ── Parquet position-delete files (v2)
   data/<ns>/<tbl>/                       ── eq-delete & v3 Puffin DV (.puffin)
   data/<ns>/<tbl>/metadata/
        ├── vN.metadata.json              ── TableMetadata, versioned per commit
        ├── version-hint.text             ── Hive-style pointer to vN
        ├── snap-<id>-<uuid>.avro         ── manifest list (one per snapshot)
        ├── <id>-<uuid>-m0-data.avro      ── data manifest (stats + row_id + key_metadata)
        └── <id>-<uuid>-m1-deletes.avro   ── delete / DV manifest (when applicable)
```

Everything runs out of a single `pixi` environment — no Docker.

## What's in the box

### Iceberg REST surface

- All catalog ops: `/v1/config`, namespace CRUD, table CRUD, rename,
  views CRUD.
- Multi-catalog: `POST /v1/catalogs` provisions an isolated per-tenant
  catalog (own PG metadata schema + S3 prefix); every `/v1/{prefix}/…`
  route — including commits and credential vending — resolves through the
  registry with account-scoped authorization.
- `LoadTable` returns inline TableMetadata + (optionally) vended STS
  creds via `X-Iceberg-Access-Delegation: vended-credentials`.
- `LoadTable?snapshot-id=N` pins a historical snapshot for time-travel.
- Format-version 3 by default (`DUCKICELAKE_DEFAULT_FORMAT_VERSION=2`
  for v2-only writers); `upgrade-format-version` to 3 pins a table. v3
  writes from PyIceberg work through the
  [`pyiceberg_v3`](../src/duckicelake/pyiceberg_v3.py) shim — see the v3
  section below. Changing a table's version rebuilds its metadata and
  manifests (files are written under `-v2` / `-v3` keys). At v2 a table's
  deletes are DuckLake's position-delete Parquets, which lack Iceberg's
  reserved field ids (DuckDB's iceberg extension refuses them); at v3 they
  are deletion vectors, which every v3 reader takes.
- Full Iceberg `commit-table` action set:

  | Action | Translation |
  |---|---|
  | `add-snapshot` (append/overwrite/replace/delete) | `ducklake_add_data_files()` + tombstone via `UPDATE ducklake_data_file.end_snapshot` |
  | position-delete file (content=1) | `INSERT INTO ducklake_delete_file`; for v3 tables, materialize rewrites these into a Puffin file with one `deletion-vector-v1` blob per data file |
  | equality-delete file (content=2) | per-file scan via `read_parquet(..., file_row_number=true)` → emit Iceberg position-delete Parquets scoped to files with `begin_snapshot < commit_snap` (Iceberg-spec sequence-number scoping) |
  | `add-schema` + `set-current-schema` | diff by field-id → `ALTER TABLE ADD/DROP COLUMN` |
  | `add-partition-spec` (identity / year / month / day / hour / bucket) | `ALTER TABLE … SET PARTITIONED BY (…)` |
  | `add-partition-spec` (truncate[N]) | sidecar `duckicelake_table_partition_field`; per-file values synthesised from source `min_value` at emit time |
  | `add-sort-order` | direct INSERT into `ducklake_sort_info` + `ducklake_sort_expression` |
  | `set-properties` / `remove-properties` | sidecar `duckicelake_table_property` |
  | `set-snapshot-ref type=tag` | sidecar `duckicelake_table_tag` (`ref_type='tag'`) |
  | `set-snapshot-ref type=branch` (non-main) | sidecar entry as **read-only branch pointer**; writes targeting a non-main branch 501 |
  | `remove-snapshot-ref` / `remove-snapshot` | sidecar delete / `ducklake_expire_snapshots` |
  | `upgrade-format-version` to 2 or 3 | sidecar `duckicelake.format-version` property; materialize emits matching Avro schemas |
  | `assign-uuid` / `add-statistics` / `remove-statistics` | accepted no-ops (we derive UUID + synthesise stats from DuckLake) |
  | `set-location` | **501** (DuckLake owns layout via attach-time DATA_PATH) |
  | `void` partition transform | **501** (drop the field from a fresh spec instead) |

### Snapshot chain + per-file metadata

- One Iceberg snapshot per DuckLake commit, linked via
  `parent-snapshot-id`, with `summary.operation` enriched from
  `ducklake_snapshot_changes.changes_made` (append/delete/overwrite/replace).
- `snapshot-log[]`, `metadata-log[]`, `refs.main` always tracking
  DuckLake HEAD; tags + read-only branches via sidecar.
- Per-file column stats: `value_counts`, `null_value_counts`,
  `nan_value_counts` (exact, computed via `read_parquet(... WHERE
  isnan(col))` and cached in `duckicelake_file_nan_count`), and
  `lower_bounds` / `upper_bounds` with Iceberg-spec binary encoding
  (LE for ints/floats/timestamps, BE two's-complement for decimals,
  UTF-8 strings, 16-byte BE UUIDs).
- Row lineage (v3, as adopted): DuckLake's row ids as each data file's
  `first_row_id`; every data manifest has a `first_row_id`; each
  snapshot has `first-row-id` + `added-rows`, chained; the table has
  `next-row-id`. Checked against Iceberg Java 1.12 (Spark reads the rows
  and `_row_id`; opt-in test, `DUCKICELAKE_TEST_SPARK_JARS`), pyiceberg and
  DuckDB's iceberg extension.
- LoadTable config carries the region twice: `s3.region` (pyiceberg,
  DuckDB) and `client.region` (Iceberg Java's S3FileIO, so Spark, Flink and
  Trino need no `AWS_REGION`).
- `key_metadata` surfaced from `ducklake_data_file.encryption_key`
  (null on unencrypted catalogs).

### Partition pruning end-to-end

Per-file partition values land in the manifest Avro with Iceberg-correct
semantics:
- `identity`, `bucket[N]` — DuckLake's stored values pass through (the
  Murmur3 hash aligns with Iceberg's `(murmur3 & INT_MAX) % N`).
- `year` / `month` / `day` / `hour` — recomputed server-side from source
  column `min_value` because DuckLake's semantics differ.
- `truncate[N]` — synthesised from source `min_value` via
  `iceberg_transforms.apply_truncate` (DuckLake has no native truncate).

Verified: PyIceberg pushdown prunes `country='US'` from 3 files → 2
read; `ts >= 2026-04-22 UTC` from 3 files → 1 read.

### Iceberg v3 writes (via the shim)

PyIceberg 0.11.1 still raises `Cannot write manifest list for table
version: 3`. The fix PR upstream
([iceberg-python#3070](https://github.com/apache/iceberg-python/pull/3070))
stalled in March 2026.

[`pyiceberg_v3.install()`](../src/duckicelake/pyiceberg_v3.py) vendors
that PR's essentials as a monkey-patch: `ManifestWriterV3` /
`ManifestListWriterV3` subclasses, `write_manifest` /
`write_manifest_list` factory dispatch, `SUPPORTED_TABLE_FORMAT_VERSION`
bumped to 3 (in both `pyiceberg.table.metadata` and
`pyiceberg.table.update`), `DataFile.from_args` rewired so default
arg resolves dynamically (else V2-shape records flow into V3
writers and IndexError), client-side gates patched in
`Transaction.upgrade_table_version` + `_apply_table_update` for
`UpgradeFormatVersionUpdate` (seeds `next_row_id=0`) +
`AddSnapshotUpdate` (synthesises `first_row_id`).

Call once before any `RestCatalog` operation:

```python
from duckicelake.pyiceberg_v3 import install
install()
```

The same shim also adds the v3 primitive types (`variant`, `geometry`,
`geography`) that PyIceberg's pydantic validator otherwise rejects.

The proxy itself accepts `upgrade-format-version` to 3 and
re-materialises manifests + manifest-list in V3 Avro shape (with
`first_row_id` field) when the table's format-version is 3.

### v3 Puffin deletion vectors

For format-version 3 tables, the proxy rewrites position-delete
Parquets into a single Puffin file per snapshot containing one
`deletion-vector-v1` blob per affected data file:
- Roaring64 portable serialisation (Iceberg-spec compatible: 8B
  little-endian count of 32-bit bitmaps, then per-bucket key + CRoaring
  portable bytes).
- Magic `D1 D3 39 64`, big-endian length + CRC-32 framing per spec.
- Footer: `PFA1` magic + UTF-8 JSON FileMetadata + size + flags + magic.
- Manifest entry carries `file_format=puffin`, `content_offset`,
  `content_size_in_bytes`, `referenced_data_file`, and
  `record_count` (= cardinality).

V2 tables keep the legacy Parquet position-delete shape — readers that
only understand v2 still work.

### v3 type wiring

| Iceberg | DuckDB |
|---|---|
| `variant` | `VARIANT` |
| `geometry` / `geography` | `GEOMETRY` (via the `spatial` extension) |
| `timestamp_ns` / `timestamptz_ns` | `TIMESTAMP_NS` |
| `decimal(p, s)`, `uuid`, `date`, `time`, `boolean`, all numerics | direct |

PyIceberg and the demo show v3 types loading + reading round-trip;
DuckDB's `iceberg` ext currently surfaces `variant` / `geometry` as
`UNKNOWN` (upstream gap in `duckdb-iceberg` 1.5.x).

### OAuth2 + RBAC

- `POST /v1/oauth/tokens` issues HMAC-signed JWTs; middleware enforces
  `Authorization: Bearer` on every `/v1/*` route except `/v1/config`,
  `/v1/oauth/tokens`, `/healthz`, `/readyz`, `/metrics`, `/openapi.json`.
- Scope grammar embedded in the JWT: `ns:<name>:<cap>` (per-namespace)
  or `*` (superuser). `cap ∈ {r, w, rw, *}`. Catalog-level writes
  (create / drop namespace) require a wildcard-namespace scope.
- Configure via `DUCKICELAKE_OAUTH_CLIENTS="id:secret|scope,id2:sec2|scope2"`
  or `DUCKICELAKE_OAUTH_CLIENTS_FILE=<path>` (JSON).
- `DUCKICELAKE_REQUIRE_AUTH=1` → server refuses to start if no clients
  configured. Production safety belt.
- PyIceberg consumes via `credential="id:secret"`, DuckDB via
  `CREATE SECRET (TYPE ICEBERG, TOKEN '<token>')`.

### STS credential vending

`X-Iceberg-Access-Delegation: vended-credentials` triggers a real STS
`AssumeRole` against the object store, with a session policy scoped to the
table's data-file
keys + its `metadata/*` prefix. Returns
`s3.access-key-id` / `s3.secret-access-key` / `s3.session-token` /
`s3.credentials-expiration` in the LoadTable `config` map.

**Root keys are not embedded by default.** Response configs carry only
endpoint/region/url-style; clients are expected to use vended credentials
(the delegation header, or `GET …/ducklake-credentials` for
DuckLake-direct). Dev stacks that want the old
convenience set `suppress_root_creds = false` in `duckicelake.toml` (or
`DUCKICELAKE_SUPPRESS_ROOT_CREDS=0`).

### Throughput / scale

- Postgres `ConnectionPool` (psycopg-pool) — most LoadTable work hits
  PG directly (info-schema queries moved off DuckDB to bypass the
  write-conn lock).
- DuckDB read pool (separate from the write conn) for parallel scans
  during equality-delete handling.
- Single `boto3` S3 client per process — built once at startup,
  thread-safe, pools its own HTTPS connections.
- Single Postgres transaction per commit (`commit_transaction()`
  context with `contextvars`-driven shared cursor).
- In-process LRU metadata cache keyed on `(ns, table) → (snap_id,
  metadata)`, bounded via `DUCKICELAKE_CACHE_MAX` (default 1024).
- Eager materialise at commit time so post-commit reads hit cache.
- Per-snapshot S3 writes parallelised via a thread pool; `head_object`
  before `put_object` skips re-uploads of byte-identical content.
- Per-file equality-delete scans run in parallel across the read pool.
- Endpoints are sync `def` (FastAPI runs them in its threadpool, so
  blocking I/O doesn't pin the event loop). `pixi run serve-hi` boots
  4 uvicorn workers.

Measured: ~349 req/s on cache-hit LoadTable at concurrency 32 on one
machine.

### Observability

- `/metrics` — Prometheus exposition. Per-endpoint latency histograms,
  request counts by status class, commit outcomes, in-process cache
  size + hit/miss counters, PG pool in-use / idle.
- `/healthz` — liveness (always 200 if the process is up).
- `/readyz` — readiness (200 only when Postgres responds to
  `SELECT 1`).
- JSON-formatted logs by default (`DUCKICELAKE_LOG_FORMAT=json`); flip
  to `text` for dev. Configurable level via `DUCKICELAKE_LOG_LEVEL`.

### Admin

- `DELETE /v1/{prefix}/.../tables/{tbl}?purgeRequested=true` — DROP
  TABLE plus delete every S3 object under the table prefix (data,
  delete files, manifests, metadata JSON).
- `POST /v1/{prefix}/admin/namespaces/{ns}/tables/{tbl}/compact` —
  compacts one table now (merge small files, rewrite delete-heavy ones) and
  deletes files scheduled for deletion more than `DUCKICELAKE_FILE_GRACE_HOURS`
  ago — never the files it just replaced, which in-flight readers may still
  need. Idempotent; safe to cron.
- **Auto-compaction** (on by default): every
  `DUCKICELAKE_COMPACTION_CHECK_SECONDS` (900) a metadata query per catalog
  finds tables with at least `DUCKICELAKE_COMPACTION_MIN_FILES` (8) live data
  files under `DUCKICELAKE_COMPACTION_SMALL_FILE_BYTES` (64 MiB), or a file
  with more than `DUCKICELAKE_COMPACTION_DELETE_RATIO` (0.2) of its rows
  deleted, and compacts just those (`ducklake_merge_adjacent_files` /
  `ducklake_rewrite_data_files`, on a dedicated connection so commits aren't
  blocked). A table with nothing to do gets no new snapshot. Opt a table out
  with DuckLake's own option:
  `CALL lake.set_option('auto_compact', false, table_name => 't', schema => 's')`.
  Compaction is a new snapshot: Iceberg clients see it on their next
  LoadTable, and cached result sets over that table are rebuilt on next use.
- **Scheduled maintenance** (on by default): once per
  `DUCKICELAKE_MAINTENANCE_HOURS`, every catalog
  1. creates any missing lookup indexes on its DuckLake metadata tables
     (`duckicelake_ix_*`, by `table_id` etc. — additive; DuckLake never reads
     them; `DUCKICELAKE_CATALOG_INDEXES=0` to skip),
  2. flushes inlined rows to Parquet and compacts the whole catalog,
  3. expires snapshots older than `DUCKICELAKE_SNAPSHOT_RETENTION_DAYS`
     (dropping their metadata, including column statistics of tables dropped
     since, which every commit would otherwise re-read),
  4. deletes files scheduled for deletion more than
     `DUCKICELAKE_FILE_GRACE_HOURS` ago, and
  5. sweeps orphaned data files older than that — DuckLake data files a
     failed or interrupted write left behind (`DUCKICELAKE_ORPHAN_SWEEP=0` to
     skip). DuckLake's own `ducklake_delete_orphaned_files` would delete every
     untracked Parquet file under the data path, masked exports and Iceberg
     metadata included, so only its dry-run list is used, filtered to
     `ducklake-*` files outside `__masked__/` and `metadata/` and not under
     another catalog's data path.

  One worker at a time (auto-compaction waits for a running pass); last runs
  in `public.duckicelake_maintenance_run`.

### Result sets (query result cache)

`POST /v1/{prefix}/namespaces/{ns}/result-sets` with `{"sql": "SELECT …"}`
runs the query **as the caller** — the session `ducklake-credentials` would
vend them (RLS reader, masks, row filters; agents and airtight channels get
the file-layer tier), locked down — and writes the result as Parquet under
`{results root}{catalog}/{id}/`. The response carries the file URLs, columns,
row count and a gateway credential that reads **only that result set**
(read-only, owner only, refused once governance changed since it was built).
Delegation params are as for `ducklake-credentials`; the route needs only
read scope on the namespace.

- **Reuse:** keyed on catalog, who is asking + session context, query
  text, default namespace, the catalog's governance version (bumped by
  Postgres triggers on every governance write) and a fingerprint of each table
  read (live data/delete file ids + columns; views or table functions fall
  back to the catalog's latest snapshot). A hit returns the same result with a
  fresh credential. Queries calling `now()`, `random()`, `current_date`, …
  are built but never reused.
- **Sharing** (`DUCKICELAKE_RESULT_SHARE`, on): "who is asking" is the
  caller's *governance class* — the roles granted to them in this catalog,
  the roles on their token, the session context (actor/channel) and the token
  scope. Masks, row filters and Postgres RLS table visibility depend on
  nothing else, so principals equal in all of these get the same bytes and
  share one result (`"shared": true`). A query, or a policy on a table it
  reads, that calls a session function (`current_user`, `current_setting`,
  `getvariable`, …), and any table-function query, stays per principal.
  Each principal served a shared result is recorded as its reader (and
  audited once, decision `shared`); the gateway and `GET …/result-sets/{id}`
  serve a result only to its builder and readers.
- **`mode: "lookup"`** only answers hit (with credentials) or
  `{"status": "miss"}` — for a client that runs misses itself.
- `GET …/result-sets/{id}` re-issues credentials for a live result the caller
  built or was served (`410` after a governance change).
- **Agents** reach result sets through the MCP and SMCP tools
  `query_result_set` (build or reuse, returns id, shape and a preview) and
  `fetch_result_set` (pages of up to 1000 rows, read back through the gateway
  with the result's own credential; `include_credentials` also hands the
  agent the Parquet URLs and that credential). The plain `query` tool still
  returns at most 500 rows and points at these when it truncates.
- **Sizing:** a build runs with `DUCKICELAKE_RESULT_MEMORY_LIMIT` /
  `_THREADS`, spills to a private directory under `DUCKICELAKE_WORK_DIR` up to
  `DUCKICELAKE_SPILL_LIMIT`, and is interrupted after
  `DUCKICELAKE_RESULT_TIMEOUT_SECONDS`. Agent queries get
  `DUCKICELAKE_AGENT_MEMORY_LIMIT` and `DUCKICELAKE_AGENT_TIMEOUT_SECONDS`
  the same way.
- **Retention:** unused for `DUCKICELAKE_RESULT_IDLE_HOURS` (24) → purged;
  each reuse extends it that long; every result is purged
  `DUCKICELAKE_RESULT_MAX_DAYS` (30) after it was built. A background sweeper
  enforces this (plus orphaned objects). `python -m duckicelake.result_sets
  lifecycle --apply` adds a bucket lifecycle backstop on the results root
  (expire after max days + 1; on versioned buckets, non-current versions after
  1 day so purged results don't linger), merged with the bucket's other rules.
- The results root is outside every catalog's data prefix, so no catalog-wide
  credential reaches it.

### Tests + CI

- 310+ `pytest` tests covering the REST surface, cache LRU, metrics
  endpoint, Puffin writer byte-level structure, the eager-materialisation
  listener, config-file loading, multi-catalog isolation (per-tenant PG
  schemas / S3 prefixes / reader roles, account-scoped routing, per-catalog
  commits), the fail-closed regression suite (multi-worker DDL race,
  planning-error denial, strict mode), STS vending unit coverage
  (endpoint sentinels, session-policy size degradation, AssumeRole retry
  paths), the no-STS remote-signing path end-to-end against MinIO
  (including PyIceberg's own `S3V4RestSigner` client class and file-layer
  masking enforced per signed request), and the governance layer end-to-end —
  including the byte-level proofs that a masked principal's vended
  credentials cannot read base Parquet (403) while masked copies, the
  RLS-governed reader role, and the shadow Iceberg metadata all serve
  masked rows; a privileged principal reads cleartext throughout.
- GitHub Actions workflow at [.github/workflows/ci.yml](../.github/workflows/ci.yml)
  runs `backends-up` + `pytest` + the full `duckdb-client` demo on
  every push.


## Governance reference

The [README](../README.md) covers the governance model and the
byte-level tier; this is the full authoring/composition/hardening
detail.

### How row-access policies work

A masking policy rewrites a *column*; a **row-access policy drops whole
rows**. Its `body` is a boolean **keep-predicate** over the row — a row
survives only if the predicate is true. Attach it to a **table** (naming
the columns it reads) or to a **tag** on the table/schema.

**They stack with `AND`.** Add a second policy and a row must satisfy
*both*. With `eu_only` (`country = 'EU'`) and `min_mrr` (`mrr >= 2000`)
attached, the proxy nests them ahead of any masking (predicates joined in
policy-name order):

```sql
SELECT "id", left("email", 2) || '***' AS "email", …
FROM (SELECT * FROM "analytics"."customers"
      WHERE (country = 'EU') AND (mrr >= 2000)) AS "customers"
```

**The filter sees RAW values, before masking.** Because the predicate runs
in the inner subquery, you can filter on a column whose output is masked —
e.g. a policy `body` of `email LIKE '%@work.net'` keeps Carol's row even
though her `email` comes back as `ca***`. (This matches how a SQL engine's
row policies see unmasked data.)

**Bypass is per-policy.** Each policy carries its own `unmasked-roles`, so a
principal can hold the row filter's bypass yet still be column-masked, or
vice-versa — `analyst_eu` above is unmasked but still EU-only.

### Working with tags & policies

**Change a policy — just re-POST it.** Names are the key; a repeat POST is an
upsert. Widen who bypasses `mask_email`, or swap its body, with no delete:

```bash
curl -sX POST $P/masking-policies -H $H -d '{"name":"mask_email","signature":"(val VARCHAR)","body":"regexp_replace(val, ''[^@]+'', ''***'')","unmasked-roles":["pii_reader","support"]}'
```

The masking view / pre-masked export carries a signature of the mask shape,
so it **rotates automatically** — the next read picks up the new body; the
stale view/export is garbage-collected. Re-POSTing an `object-tag` or a
`policy-attachment` upserts it the same way.

**Delete — detach first (references block the delete).** A policy that's
still attached, or a tag that's still in use, returns **409**; remove the
references, then delete:

```bash
# detach the mask from its tag, THEN delete the policy
curl -sX DELETE $P/policy-attachments  -H $H -d '{"policy-kind":"masking","policy-name":"mask_email","target-kind":"tag","tag-namespace":"pii","tag-name":"email"}'
curl -sX DELETE $P/masking-policies/mask_email          # 409 while still attached
curl -sX DELETE $P/object-tags         -H $H -d '{"object-kind":"column","schema":"analytics","object":"customers","column":"email","tag-namespace":"pii","tag-name":"email"}'
curl -sX DELETE $P/tags/pii/email                       # 409 while still assigned/attached
curl -sX DELETE $P/role-grants         -H $H -d '{"role":"pii_reader","principal":"analyst_eu"}'
curl -sX DELETE $P/object-grants       -H $H -d '{"object-kind":"table","schema":"analytics","object":"customers","privilege":"select","role":"analysts"}'
```

Detaching a mask, untagging a column, or revoking a grant flips the affected
reads back to cleartext on the **next** request, and the proxy drops the now-
stale masking views / pre-masked exports for those tables automatically.

### Governance as a spec (export / plan / apply)

A catalog's governance round-trips through one declarative document, so it
can live in git and be reviewed like code. It covers authored intent: tags,
roles + members, object grants, tag assignments, masking and row-access
policies with their attachments. Static S3 keys (credentials), object owners
and the audit trail are deliberately not in it.

```yaml
version: 1
kind: duckicelake/governance
tags:
- tag: pii.email
roles:
- role: pii_reader
  members: [alice@acme.test]
grants:
- role: analysts
  privilege: select
  on: {schema: analytics, table: customers}
tag_assignments:
- tag: pii.email
  on: {schema: analytics, table: customers, column: email}
masking_policies:
- name: mask_email
  signature: (val VARCHAR)
  body: left(val, 2) || '***'
  unmasked_roles: [pii_reader]
  attach:
  - tag: pii.email
row_access_policies:
- name: eu_only
  signature: (region VARCHAR)
  body: region = 'EU'
  attach:
  - on: {schema: analytics, table: orders}
    columns: [region]
```

```bash
curl -s $P/spec > governance.yaml                          # export (?format=json too)
curl -sX POST "$P/spec" --data-binary @governance.yaml     # plan (the default)
curl -sX POST "$P/spec?mode=apply&if_version=42&source=$(git rev-parse HEAD)" --data-binary @governance.yaml
# or: python -m duckicelake.governance_spec {export|plan|apply} <catalog> [file] [--prune]
```

- **Plan is a real dry run.** Apply and plan both run every change through
  the same store methods as the authoring endpoints, inside **one** Postgres
  transaction; a plan then rolls back. A plan that passes is exactly what
  apply does, the one-mask-per-column invariant included (409 either way),
  and a failing apply leaves nothing half-applied.
- **Additive by default, authoritative with `prune=true`**: without it the
  import only creates and updates; with it, whatever the catalog has that
  the spec lacks is removed (dependents first: attachments, assignments,
  grants, members, then policies, tags, roles). Tables whose policy set
  shrank get their masking views / exports resynced, as a REST detach does.
- **`if_version`** (the plan's `base_version`) makes apply refuse with 409 if
  governance changed since the plan. The CLI always passes it.
- **Strict**: unknown keys, duplicates, YAML aliases, bodies that are not one
  expression, and references to a policy, tag or role the resulting state
  does not define are 400s, because a typo in a security spec must not
  quietly mean "no policy". Unknown tables/columns, values outside a tag's
  `allowed_values`, and bypass roles nobody holds are warnings (governance
  may be authored before the data lands).
- **Audited**: every change writes its usual audit row, plus one
  `import_governance_spec` row with the spec's content `digest` (formatting-
  and order-independent), `source` (e.g. a git revision), `prune` and counts.
- Export lists every tag and role the catalog *uses*, even ones only ever
  referenced (the store never required a definition row); importing that
  export creates the missing definitions once, after which export → import
  is a no-op.

### Lineage

Every catalog keeps OpenLineage `RunEvent`s in its own sidecar table
(`duckicelake_lineage_event`, next to the audit trail), so lineage is as
isolated as the catalog and disappears with it on deprovision. Datasets are
named `duckicelake://<public host>/<catalog>` + `schema.table`.

| Kind | Where it comes from | Inputs → outputs |
|---|---|---|
| `commit` | DuckLake's own commit log (`ducklake_snapshot_changes`), harvested every minute and right before maintenance expires snapshots, so every write path is covered | — → the tables a snapshot created, replaced (`OVERWRITE`), wrote, altered, renamed or dropped (`lifecycleStateChange`, `duckicelake_write` facets) |
| `access` | a granted credential vend (read or write) or a LoadTable | the table → —, with principal, masked columns, row filter, actor/channel |
| `query` | a materialized result set | the tables its SQL read → the result set |
| `ingest` | `POST /v1/{prefix}/lineage` from another producer | as sent |

**Who wrote a commit** comes from a trigger on `ducklake_snapshot` that
records the committing session's Postgres login role; a vended per-principal
role maps back to its principal, so a DuckLake-direct writer cannot claim to
be someone else (DuckLake's own `author` field is client-set and is kept
only as a facet). Iceberg REST commits run on the proxy's connection; the
commit handler names the caller for the snapshots it made. A producer can
tie its run to the commit by putting
`{"openlineage": {"run_id": …, "job_namespace": …, "job_name": …}}` in the
DuckLake commit's `extra_info`; it becomes the commit event's `parent` facet.
A commit made before the trigger existed (lineage switched on later) has
`writer.recorded: false`; if the audit trail shows exactly one principal
committing that table through REST at that moment, it is named with
`via: "audit"`, otherwise the writer stays empty.

A LoadTable of a table no policy applies to has no audit row, but is an
access event all the same — once per principal and table in
`DUCKICELAKE_LINEAGE_ACCESS_DEDUP_SECONDS` (300; `0` records every load),
since an Iceberg client loads a table for every query it plans.

**Names.** DuckDB matches names ignoring case, so a producer may send
`sales.orders` for a table created as `Sales.Orders`. Ingested datasets of
this catalog are stored under the name the catalog has (the event's
`duckicelake_ingest.renamed` says what was changed), and `?dataset=` is
matched the same way, so producer events and the table's own commits are
one node.

**Carried tags.** A producer that copies tagged data says which tags went
along in the output dataset's `duckicelake_carriedTags` facet
(`{"tags": ["pii.email"]}`). duckicelake keeps them per table, drops them
when the table is created anew, replaced or dropped — by anyone, since it
reads that from the commit log — and moves them on a rename; the run that
made a replacing commit (its `parent` facet) keeps what it reported. They
enforce nothing here: a broker reads `GET …/lineage/carried-tags` to treat
a copy like its source.

Not recorded: denied/failed requests (they stay in the audit trail only),
S3 requests themselves, and schema-only or maintenance snapshots
(compaction, inline flushes).

```bash
curl -s "$L?dataset=sales.orders&direction=upstream"          # graph + who touched it
curl -s "$L/events?dataset=sales.orders&kind=commit,access"     # raw events
curl -s "$L/events?after_id=1234&format=ndjson"                 # forwarding cursor (X-Last-Id)
curl -s "$L/events?dataset=sales.orders&order=desc&limit=50"    # the latest events
curl -s "$L/carried-tags"                                       # tags tables carry from their sources
curl -sX POST $L -H $H -d @run_event.json                       # ingest (admin or broker)
# L=localhost:8181/v1/lake/lineage — the OpenLineage HTTP transport works with endpoint=v1/lake/lineage
```

Reads are admin-only (lineage names tables and the people who used them)
and harvest the latest commits first. `DUCKICELAKE_LINEAGE=0` turns it off;
`DUCKICELAKE_LINEAGE_HARVEST_SECONDS` (60) sets the harvest interval;
`DUCKICELAKE_LINEAGE_RETENTION_DAYS` (365, 0 = forever) is applied by the
maintenance pass.

### How policies compose

- **Can one tag carry multiple policies?** Yes — a tag can hold several
  attachments (a masking policy *and* a row-access policy, or masks for
  different columns). But **a column resolves to exactly one masking
  policy**: attaching a second mask that would reach an already-masked
  column (directly or via a tag) is rejected with **409**. Row-access
  policies have no such limit — they stack with `AND`.
- **Tag cascade accumulates.** Tags at schema → table → column *union* (a
  column-level tag doesn't erase a broader one); a column is governed by
  every policy on any tag it carries plus any direct column attachment —
  subject to the one-mask rule.
- **Masking + row-access compose in one view.** Row filters run first on raw
  rows; the surviving rows are projected through the column masks. Bypass is
  evaluated independently per policy.
- **A principal's effective policy** = their roles (JWT claim ∪ sidecar
  grants) resolved against the table's tags/policies → at most one mask per
  column + the `AND` of all non-bypassed row filters. Inspect it live:
  `GET …/governance/effective-policies?table=analytics.customers&principal=…`
  returns both the *derived* set and the *enforced* plan (masked columns,
  row filter, the generated view SQL).

**The model.** Object tags (`pii.email`, hierarchical cascade
schema → table → column), masking policies + row-access policies (SQL
bodies with a declarative `unmasked-roles` bypass), policy attachments
(to a tag or directly to columns/tables), roles + grants, and a complete
audit trail — all stored in `duckicelake_*` Postgres sidecars and authored
over REST (`/v1/{prefix}/governance/*`).

**Iceberg-REST enforcement.** At `LoadTable` the proxy resolves the
caller's principal + roles (JWT `roles` claim ∪ sidecar grants) into a
per-table enforcement plan and stamps the returned metadata — column `doc`
annotations, `duckicelake.mask.<col>` expressions, `iceberg.row-filter`
(the Trino/Spark fast-path key), and the generated masking-view SQL. Every
decision is audited.

**Executed masking views, both read paths.** The engine materialises one
physical DuckLake view per (table, mask-signature) — `__mask_{table}__{sig}` —
that *executes* the mask:

- View-capable REST engines (PyIceberg / Trino / Spark) load it via
  `GET …/views/…`; LoadTable advertises the caller's view name via the
  `duckicelake.masking-view-name` property.
- DuckLake-direct DuckDB clients call
  `GET /v1/{prefix}/namespaces/{ns}/ducklake-credentials?table=…` and get
  the PG DSN + ATTACH statement, **read-only prefix-scoped STS creds**
  (files committed after vending stay readable), their masked view name,
  and `post_attach_sql` that makes masking **transparent** for unqualified
  queries (`SET search_path` onto a `__masked_{sig}` schema).
- Policy or schema changes rotate the signature; stale views are
  garbage-collected. Per-table opt-out via the
  `duckicelake.masking-disabled` property.

**Per-principal reader roles + row-level security.** `ducklake-credentials`
vends a **per-principal, per-vend Postgres LOGIN role**
(`duckicelake_p_<sub>_<sha8>_<nonce>`, random password, `VALID UNTIL` = the
STS expiry, `READ_ONLY` attach) instead of the owning role — a fresh role
per vend, so concurrent vends for one principal never invalidate each
other's secret; all map to the same principal and are GC'd by expiry.
Row-level security on the `ducklake_*` catalog tables enforces visibility:
explicit `select` object-grants flip a table to allowlist (ungranted
principals can't even see it), and the same machinery hides base file rows
for file-layer-masked tables. The RLS check is a set-membership test
(`table_id NOT IN (SELECT … hidden …)`) Postgres evaluates **once per scan
and hashes** — not a per-row function call — so it stays cheap on large
catalogs.

**File-layer masking — byte-level, every engine.** Set
`"file-layer-masking": true` on a masking policy and the proxy materialises
the mask **physically** — per-(table, mask-signature) current-state Parquet
exports under `data/__masked__/…` (deletes and row filters applied by
construction, Iceberg field-ids stamped), eagerly refreshed on every
DuckLake commit. Masked principals then get:

- *DuckLake-direct*: the masking view reads the pre-masked Parquet, creds
  cover **only** the masked prefix (base bytes physically 403), and RLS
  hides base file rows — the base table is empty even by name.
- *Iceberg REST*: LoadTable returns **shadow Iceberg metadata** built over
  the export + read-only masked-prefix STS — so even the DuckDB `iceberg`
  extension (no views, no scan planning) transparently scans masked bytes.

This is the only byte-level mechanism available for engines that read
Parquet directly: DuckDB has no per-column Parquet encryption and no REST
scan-planning client, so pre-masked copies are the path. The default stays
catalog-level only.

Failure posture is **tiered**: the airtight surfaces — file-layer masking
and RLS credential vending — always fail **closed** (an internal error
denies the read/vend rather than leaking base bytes or the owner DSN),
while the cooperative catalog-level tier fails **open** by default (a
governance error degrades to unmasked-with-audit, never a broken read) —
flip `DUCKICELAKE_GOVERNANCE_FAIL_CLOSED=1` to make governance errors deny
there too. **Root S3 keys are no longer embedded in responses by
default**: clients see only vended credentials.

**Hardening & boundaries** (audited by two adversarial review passes):

- **Reserved governance state can't be forged or disabled by a client.**
  `set/remove-properties` on any `duckicelake.*` key is rejected (403) — a
  write token can't flip off `duckicelake.file-layer-masking` to disable
  RLS file-hiding. `__mask_*` table/view names are rejected at create and
  rename so user objects can't collide with masking-view plumbing.
- **Masked principals never reach base bytes.** Vended creds scope to the
  masked-signature prefix only; namespace-level vends add explicit IAM
  *Deny* on every file-layer table's base prefix — derived from the policy,
  so a table that was authored but never yet exported is still denied. On
  **no-STS backends** (Hetzner) there is no scoped session token, so masked-
  principal creds come from a **confined static key** (bucket policy Deny base
  + Allow only the masked-sig export); a plain static key fails closed. See
  [file_layer_no_sts.md](file_layer_no_sts.md).
- **File-layer masking is current-state only — and says so.** The masked
  Parquet export tracks the live snapshot; there is no per-historical-snapshot
  masked export. A time-travel LoadTable (`?snapshot-id=N` for an older N) on
  a file-layer table is therefore *denied* (501), never silently served the
  current snapshot under the requested id. A masked export dir is retained
  until any STS creds that could still be reading it have expired (a grace
  window above the credential TTL, not just a count cap), so a slow reader's
  in-flight scan isn't swept out from under it.
- **Injection-safe SQL.** Identifiers and string literals (table/column
  names, S3 paths) are escaped in the export `COPY` / `read_parquet` /
  `FIELD_IDS` paths, which run as the owning role with root creds.
- **Catalog hygiene.** The reader role is never granted the tables that
  would bypass or undermine RLS: inlined-data payloads (raw rows, no
  `table_id` to police), `ducklake_snapshot_changes` (leaks hidden tables'
  names), and `ducklake_files_scheduled_for_deletion` (base data-file paths
  of hidden / file-layer tables). RLS coverage re-arms automatically if a
  new `ducklake_*` system table appears after startup. Governance sidecar
  DDL runs once per process, not per request. *Known residual disclosure
  (low):* a reader can still see `ducklake_schema` (namespace names) and
  `ducklake_view` (view definitions, incl. masking-view SQL) — the DuckLake
  extension needs both to resolve and execute the masking views; neither
  exposes row data. RLS-filtering those is tracked follow-up.
- **Policies follow the catalog, not stale names.** Governance rows key on
  `(schema, table, column)`, so a rename or drop would otherwise orphan them
  — a mask silently lapsing (leak) or a recreated name inheriting a stale
  mask. `rename_table` carries the table's tags/attachments/grants to the new
  name; an `add-schema` column rename (same field-id, new name) carries the
  column's tag + column-target masks to the new name; `drop_table` purges
  them; all resync the masking views/exports. And an attachment the resolver
  would ignore (masking→`table`,
  row-access→`column`) is rejected at attach (400) so a no-op can't
  masquerade as protection.
- **Honest about the dev/prod gap.** The catalog-level masking views are
  cooperative (a client with the base table name + base creds reads raw);
  file-layer masking is the airtight tier for tables that opt in. The dev
  stack runs Postgres `trust` auth, so RLS *authentication* is only real
  under production `scram-sha-256` + TLS — the `pg_hba` recipe is in
  [OPERATIONS.md](../OPERATIONS.md). The owning role authenticates by socket
  trust in dev or cert/ident in prod; for managed Postgres that needs a
  scram password, set `DUCKICELAKE_PG_PASSWORD` (it flows into every owner
  connection and is redacted from logs). **Disabling RLS
  (`DUCKICELAKE_RLS=0`) vends the owner DSN — now including that password —
  to clients, so keep RLS on in production.**

Try it against a running stack:

```bash
./scripts/governance_demo.sh    # author tags/policies/roles via REST + SQL proof
./scripts/lakesh_demo.sh        # lakesh: unmasked REST read vs vended masked view
pixi run pytest -q tests/test_governance.py tests/test_governance_phase3.py tests/test_governance_phase4.py
```

The LLM-agent story this is built for: give the agent's token a role
without the `unmasked-roles` bypass (or no roles at all), point it at the
proxy — REST or `ducklake-credentials` — and it reads `al***` where a
human analyst holding `pii_reader` reads `alice@example.com`, through the
same API, with every access audited.

### What's verified

Beyond the full `pytest` suite, the governance layer has been exercised
end-to-end against a live local stack (proxy + MinIO + Postgres). All of
the following are confirmed working:

- **Byte-level masking on every read engine.** With a file-layer policy
  active, a masked principal's vended credentials get **403** on the base
  Parquet keys and **200** on the masked copies; the masked values come
  back through the raw S3 path, the **DuckDB `iceberg` extension**
  (`iceberg_scan` over the shadow metadata), and **PyIceberg** — none of
  them DuckDB-specific, all reading `al***` instead of the real address.
- **DuckLake-direct masking.** `lakesh` and a plain DuckDB session reading
  through the vended reader-role DSN see masked rows via the materialized
  view (transparent for unqualified queries).
- **The adversarial cases hold.** A write token cannot disable governance
  (`set/remove-properties` on `duckicelake.*` → 403); `__mask_*` table/view
  names are rejected (400); a namespace-level credential vend denies the
  base bytes of a file-layer table **even if it was never exported**.
- **RLS enforces visibility and stays cheap.** An ungranted principal can't
  see an allowlisted table at all; a granted one and the owner can; the
  policy check plans as a once-per-scan hashed sub-plan, not a per-row
  function call.
- **Concurrency & lifecycle.** 10 simultaneous credential vends for one
  principal yield 10 independent roles that all authenticate (no
  password-rotation race); a post-vend write shows up masked in an already
  open session within ~1s (eager refresh); schema changes rotate the mask
  signature and `DROP TABLE … purgeRequested=true` removes the masked
  copies.
- **Performance.** Export materialization and masked scans are on par with
  base scans on a 1M-row table; re-vending reuses the existing export.
- **Multi-worker stability.** `serve-hi` (4 uvicorn workers) boots with
  zero startup-DDL races (advisory-lock-serialized `ensure_rls` / sidecar /
  trigger DDL), all workers arm RLS, and credential vends return 200 from
  every worker — including after killing a worker mid-run (the respawn
  re-arms cleanly; a worker that misses startup arming self-heals on its
  first vend).
- **Multi-catalog isolation.** A provisioned tenant catalog's namespaces,
  tables, commits, and vended credentials are fully disjoint from the
  default catalog (own PG metadata schema + S3 prefix); a tenant reader
  role is denied the default catalog's metadata with
  `InsufficientPrivilege`; an add-schema commit against the tenant lands in
  its schema and leaves the default catalog's same-named table untouched.


## Architectural decisions

See [ARCHITECTURE.md](../ARCHITECTURE.md) for full rationale — short
version:

- **Single-writer invariant**: every commit ends as rows in DuckLake's
  Postgres tables inside one transaction. No two writers race on
  catalog state. DuckLake's `ducklake_add_data_files` allocator
  serialises file additions; our `register_delete_files` /
  `tombstone_data_files` mirror the same pattern with explicit
  snapshot allocation under a PG lock.
- **Lazy materialisation, content-addressed cache**: keyed on DuckLake
  snapshot id. UniForm had to go eager because HMS gave them no lazy
  hook; we own the REST surface so we cache + invalidate cleanly.
- **Iceberg snapshot-id == DuckLake snapshot-id**, deterministic. No
  random int64s like UniForm — direct correlation makes ops debuggable.
- **Equality deletes are spec-scoped**: per-file scan + emit, scoped
  to files with `begin_snapshot < commit_snap`. Files added after the
  delete are never retro-deleted.
- **Read-only branches over no branches**: DuckLake has no native
  branching. We expose named refs as read-only pointers (covers
  pinning + release labelling); writes targeting a non-main branch 501.


## Sample data & querying

Load the optional demo dataset (idempotent — re-running never duplicates):

```bash
pixi run seed            # analytics.customers (8 rows) + analytics.orders (15 rows, 2 snapshots)
pixi run seed-governed   # ...and author the demo mask: pii.email on customers.email,
                         # bypassed by role pii_reader (granted to principal 'alice')
```

Then query it from any of the three common clients (all examples verified
against the dev stack):

**pyiceberg**

```python
from pyiceberg.catalog.rest import RestCatalog

cat = RestCatalog(
    "lake", uri="http://127.0.0.1:8181", warehouse="lake",
    **{
        "s3.endpoint": "http://127.0.0.1:9000",
        "s3.access-key-id": "minioadmin",
        "s3.secret-access-key": "minioadmin",
        "s3.region": "us-east-1",
        "s3.path-style-access": "true",
    },
)
t = cat.load_table("analytics.customers")
print(t.scan().to_arrow().to_pandas())

# time-travel: orders has ≥2 snapshots — scan the first one with data
o = cat.load_table("analytics.orders")
first = next(s.snapshot_id for s in o.metadata.snapshots
             if int(s.summary.get("added-records", 0)) > 0)
print(o.scan(snapshot_id=first).to_arrow().num_rows)   # 8, current is 15
```

(If auth is enabled, add `"credential": "client_id:client_secret"`.)

**DuckDB iceberg extension**

```sql
INSTALL httpfs; LOAD httpfs; INSTALL iceberg; LOAD iceberg;
CREATE OR REPLACE SECRET ice_s3 (
    TYPE S3, KEY_ID 'minioadmin', SECRET 'minioadmin',
    REGION 'us-east-1', ENDPOINT '127.0.0.1:9000',
    USE_SSL false, URL_STYLE 'path');
ATTACH 'lake' AS ice (
    TYPE ICEBERG, ENDPOINT 'http://127.0.0.1:8181',
    AUTHORIZATION_TYPE 'none', ACCESS_DELEGATION_MODE 'none');

SELECT c.country, sum(o.amount) AS revenue
FROM ice.analytics.customers c
JOIN ice.analytics.orders o ON o.customer_id = c.id
WHERE o.status = 'paid'
GROUP BY c.country ORDER BY revenue DESC;

-- time-travel by snapshot id
SELECT count(*) FROM ice.analytics.orders AT (VERSION => <snapshot-id>);
```

(`ACCESS_DELEGATION_MODE 'none'` matters — see the
[iceberg-extension notes](#duckdb-iceberg-extension-configuration-notes).)

**lakesh** (the companion SQL shell)

```bash
lakesh config init       # writes ~/.config/lakesh/config.toml
```

```toml
default = "local"
[profiles.local]
uri       = "http://127.0.0.1:8181"
warehouse = "lake"
[profiles.local.s3]
endpoint   = "http://127.0.0.1:9000"
region     = "us-east-1"
access_key = "minioadmin"
secret_key = "minioadmin"
path_style = true
```

```bash
lakesh doctor                                             # connectivity check
lakesh exec -q 'SELECT count(*) FROM analytics.customers' # one-shot query
lakesh                                                    # REPL: \l, \d analytics, SELECT …
```

With `pixi run seed-governed`, contrast the governed views:
`GET /v1/lake/governance/effective-policies?table=analytics.customers&principal=bob`
shows `email` masked, while `principal=alice` (holds `pii_reader`) reads it
clear — the full walkthrough is `./scripts/governance_demo.sh`.


## Multi-catalog: isolated per-tenant catalogs

One proxy can serve many **isolated DuckLake catalogs** from a shared
Postgres database and S3 bucket — one Postgres metadata schema + one S3
data prefix per catalog, selected by the Iceberg REST `{prefix}` path
segment. The default catalog (`DUCKICELAKE_CATALOG`, prefix `lake`) needs
no registration; existing single-catalog deployments are unchanged.

```bash
# control-plane: register a tenant catalog (admin-scope token when auth is on)
curl -X POST localhost:8181/v1/catalogs -H 'content-type: application/json' -d '{
  "catalog_id": "acme", "metadata_schema": "dl_acme__main",
  "data_prefix": "acme/main/", "account_id": "acme-corp"}'

# data-plane: same Iceberg REST surface, per-tenant prefix
curl localhost:8181/v1/acme/namespaces
```

- **Isolation**: the tenant's `ducklake_*` metadata lives in its own PG
  schema (`METADATA_SCHEMA` on the DuckLake attach), its Parquet under its
  own prefix; per-catalog RLS reader groups mean a vended tenant reader
  can't even see another tenant's metadata rows.
- **Account scoping**: with auth enabled, a catalog provisioned with an
  `account_id` is only reachable by tokens carrying the matching `account`
  claim (4th field in `DUCKICELAKE_OAUTH_CLIENTS`:
  `id:secret|scope|roles|account`) or an admin-scope token; a cross-account
  prefix answers the same 404 as an unknown one.
- **Writes too**: table create/commit/drop, views, and
  `ducklake-credentials` vending all route through the resolved catalog;
  reader RLS is armed lazily on a tenant's first vend, fail-closed.

Design details: [docs/multi_catalog_isolation.md](multi_catalog_isolation.md).


## Endpoint summary

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/config` | catalog prefix + endpoint allowlist; `?warehouse=<catalog_id>` answers per-catalog |
| POST | `/v1/catalogs` | provision an isolated per-tenant catalog (admin-scope token when auth is on) |
| GET | `/healthz`, `/readyz`, `/metrics` | ops endpoints (auth-exempt) |
| POST | `/v1/oauth/tokens` | OAuth2 client-credentials token endpoint |
| GET / POST / DELETE | `/v1/{prefix}/namespaces[/{ns}]` | schema CRUD |
| GET / HEAD | `/v1/{prefix}/namespaces/{ns}` | exists / load |
| GET | `/v1/{prefix}/namespaces/{ns}/tables` | list |
| POST | `/v1/{prefix}/namespaces/{ns}/tables` | create with Iceberg schema |
| GET / HEAD | `/v1/{prefix}/namespaces/{ns}/tables/{tbl}` | LoadTable; `?snapshot-id=N` for time-travel |
| DELETE | `/v1/{prefix}/namespaces/{ns}/tables/{tbl}` | DROP TABLE; `?purgeRequested=true` to clean S3 |
| POST | `/v1/{prefix}/namespaces/{ns}/tables/{tbl}` | commit (full action set above) |
| POST | `/v1/{prefix}/tables/rename` | same-namespace rename |
| GET / POST / DELETE | `/v1/{prefix}/namespaces/{ns}/views[/{v}]` | view CRUD (SQL stored in DuckLake); `__mask_*` names reserved + hidden from listings |
| GET | `/v1/{prefix}/namespaces/{ns}/ducklake-credentials` | DuckLake-direct vending: DSN + scoped STS creds + masked view + transparent routing (`?table=`) |
| POST | `/v1/{prefix}/governance/{tags, object-tags, masking-policies, row-access-policies, policy-attachments, roles, role-grants, object-grants}` | governance authoring (admin-scoped); re-POST = upsert |
| DELETE | same paths (policies/tags/roles by name in the path; attachments/object-tags/grants by body) | delete / detach / untag / revoke; 409 while still referenced |
| GET | `/v1/{prefix}/governance/effective-policies` | derived policy set + enforced plan for `?table=…&principal=…` |
| GET | `/v1/{prefix}/governance/audit` | governance + enforcement audit trail |
| GET | `/v1/{prefix}/governance/spec` | governance as a declarative spec (YAML; `?format=json`) |
| POST | `/v1/{prefix}/governance/spec` | plan (default) or `?mode=apply` a spec; `prune`, `if_version`, `source` |
| GET | `/v1/{prefix}/lineage` | dataset lineage graph around `?dataset=schema.table` + who touched it (admin) |
| GET | `/v1/{prefix}/lineage/events` | OpenLineage events; `after_id` cursor, `dataset`, `kind`, `since`, `order=desc`, `format=ndjson` (admin) |
| GET | `/v1/{prefix}/lineage/carried-tags` | the tags each table carries from what it was made of (admin or broker) |
| POST | `/v1/{prefix}/lineage` | ingest OpenLineage RunEvents (admin or broker; caller stamped) |
| POST | `/v1/{prefix}/admin/namespaces/{ns}/tables/{tbl}/compact` | DuckLake compaction + file cleanup |
| POST | `/v1/{prefix}/namespaces/{ns}/result-sets` | run a SELECT as the caller, return its result as Parquet + a credential for it (cached; `mode: lookup`) |
| GET | `/v1/{prefix}/namespaces/{ns}/result-sets/{id}` | fresh credential for a live result set the caller owns |


## Layout

```
duckicelake/
├── pixi.toml                     # one-env stack (Postgres, MinIO, Python, deps)
├── pyproject.toml
├── README.md / ARCHITECTURE.md / OPERATIONS.md / MISSING.md
├── .github/workflows/ci.yml      # CI: backends-up + pytest + demo
├── scripts/
│   ├── pg.sh                     # Postgres lifecycle
│   ├── minio.sh                  # MinIO lifecycle
│   ├── governance_demo.sh        # author tags/policies/roles via REST + SQL proof
│   ├── lakesh_demo.sh            # lakesh against the governed catalog (vended creds)
│   ├── seed_events.py            # idempotent analytics.events seed for the demos
│   ├── sql_proof.py              # masked-vs-unmasked rows from the live policy SQL
│   └── probe_searchpath.py       # DuckDB search_path transparency probe (file-layer transparent routing)
├── duckicelake.toml.example      # config-file template (env ↔ TOML key map)
├── docs/
│   └── multi_catalog_isolation.md # multi-catalog design: isolation model + phasing
├── src/duckicelake/
│   ├── config.py                 # settings: env > .env > duckicelake.toml
│   ├── auth.py                   # OAuth2 + JWT + scope grammar + roles claim
│   ├── catalog.py                # DuckLake wrapper: PG pool + DuckDB read/write split
│   │                             #   + sidecar tables + LRU metadata cache + S3 client
│   ├── governance.py             # governance sidecars: tags/policies/roles/grants/audit
│   ├── governance_api.py         # REST authoring router (/v1/{prefix}/governance/*)
│   ├── policies.py               # policy engine: per-principal plan, mask signature,
│   │                             #   masked-view SQL, metadata stamping
│   ├── masking_views.py          # ad-hoc DuckLake masking views: materialise/GC/transparent
│   ├── masked_export.py          # file-layer masking: masked Parquet exports + shadow metadata
│   ├── pg_rls.py                 # per-principal PG reader roles + RLS on ducklake_*
│   ├── registry.py               # multi-catalog registry: per-tenant contexts + provisioning
│   ├── notify.py                 # eager materialisation listener (LISTEN/NOTIFY + election)
│   ├── types.py                  # Iceberg ↔ DuckDB ↔ DuckLake type translation
│   ├── bounds.py                 # Iceberg binary bound encoders
│   ├── iceberg.py                # TableMetadata scaffold
│   ├── manifest.py               # Iceberg v2/v3 Avro writers (data + delete + DV manifests)
│   ├── partition_sort.py         # Iceberg ↔ DuckLake partition / sort translation
│   ├── iceberg_transforms.py     # day/month/year/hour/bucket/truncate value computation
│   ├── puffin.py                 # v3 Puffin writer for deletion-vector-v1 blobs
│   ├── pyiceberg_v3.py           # client-side shim: v3 types + v3 manifest writers
│   ├── materialize.py            # full snapshot-chain materialiser (lazy + cached)
│   ├── read_manifest.py          # parses client-supplied manifest chains on commit
│   ├── sts.py                    # S3 STS AssumeRole + session policies (file/prefix scoped)
│   ├── observability.py          # Prometheus metrics + JSON logging
│   ├── models.py                 # Pydantic REST request/response models
│   ├── server.py                 # FastAPI app: endpoints + middleware + handlers
│   ├── bootstrap.py              # `pixi run ducklake-init`
│   ├── seed.py                   # `pixi run seed[-governed]` — optional sample data
│   ├── smoke.py                  # catalog-only smoke
│   └── duckdb_client.py          # full demo with assertions across all features
└── tests/
    ├── conftest.py               # session-scoped uvicorn + clean-state fixtures
    ├── test_catalog_surface.py   # REST surface smoke
    ├── test_cache_and_observability.py
    ├── test_config.py            # config-file loading + precedence + root-key suppression
    ├── test_governance.py        # authoring, audit, plan, LoadTable stamping
    ├── test_governance_lifecycle.py # one-mask-per-column, delete/detach/revoke, rename/drop carry
    ├── test_governance_phase3.py # masking views, ducklake-credentials, STS scoping, RLS, fail-open
    ├── test_governance_phase4.py # file-layer masking: exports, byte proofs, shadow metadata
    ├── test_governance_security.py # fail-closed regressions: DDL race, planning errors, strict mode
    ├── test_catalog_registry.py  # multi-catalog registry: provision/resolve/cache
    ├── test_multi_catalog.py     # per-tenant PG-schema + S3-prefix + row isolation
    ├── test_multi_catalog_http.py# multi-catalog REST: routing, authz, per-catalog commits
    ├── test_notify_materialise.py# eager materialisation end-to-end
    └── test_puffin.py            # byte-level Puffin writer tests
```


## Configuration

Every `DUCKICELAKE_*` setting can come from, in precedence order:

1. real environment variables,
2. a `.env` file in the working directory (`DUCKICELAKE_*` keys only),
3. `./duckicelake.toml` — or the file `DUCKICELAKE_CONFIG_FILE` points at.

See [duckicelake.toml.example](../duckicelake.toml.example) for the TOML key
map: top-level `key` ↔ `DUCKICELAKE_KEY`, `[section] key` ↔
`DUCKICELAKE_SECTION_KEY` (so `[s3] endpoint` is `DUCKICELAKE_S3_ENDPOINT`),
booleans as `true`/`false`. File values are injected at startup without
overriding the real environment, so they also feed auth, logging, and the
notify listener. `duckicelake.toml` and `.env` are gitignored — they may
carry secrets.

| Var | Default | Purpose |
|---|---|---|
| `DUCKICELAKE_PG_HOST` | `<repo>/.pgsock` | Postgres host (pixi-managed local socket by default) |
| `DUCKICELAKE_PG_PORT` | `55432` | |
| `DUCKICELAKE_PG_USER` | `ducklake` | |
| `DUCKICELAKE_PG_DATABASE` | `ducklake` | |
| `DUCKICELAKE_PG_PASSWORD` | _(unset)_ | Owner-role password for managed Postgres (scram). Dev uses socket trust, so leave unset. Must be conninfo-safe: no spaces/quotes/backslashes. |
| `DUCKICELAKE_CATALOG` | `lake` | DuckLake catalog name (used as REST `prefix`) |
| `DUCKICELAKE_S3_ENDPOINT` | `http://127.0.0.1:9000` | |
| `DUCKICELAKE_S3_REGION` | `us-east-1` | |
| `DUCKICELAKE_S3_BUCKET` | `lakehouse` | |
| `DUCKICELAKE_S3_ROOT_KEY` / `_ROOT_SECRET` | `minioadmin` | dev defaults; production: IAM role / IRSA / Vault |
| `DUCKICELAKE_S3_PREFIX` | `data/` | |
| `DUCKICELAKE_S3_PATH_STYLE` | `1` | path-style addressing (MinIO, Hetzner) |
| `DUCKICELAKE_STS_ENDPOINT` | *(unset → the S3 endpoint)* | `aws` → regional AWS STS; `none` → no STS (remote signing + static keys, e.g. Hetzner); or an explicit URL |
| `DUCKICELAKE_STS_ROLE_ARN` | *(MinIO placeholder)* | AssumeRole target; real AWS requires an existing, assumable role |
| `DUCKICELAKE_STS_MAX_DURATION` | `43200` | upper clamp for vended DurationSeconds; keep ≤ the role's MaxSessionDuration on AWS |
| `DUCKICELAKE_PUBLIC_URL` | *(unset → request base URL)* | external proxy URL; becomes `s3.signer.uri` for remote-signing clients |
| `DUCKICELAKE_SIGNER_CACHE_TTL` | `10.0` | signer authorization cache TTL, seconds (bounds PG load and revocation lag) |
| `DUCKICELAKE_HETZNER_PROJECT_ID` | *(empty)* | Hetzner project owning the S3 credentials — bucket-policy generator only |
| `DUCKICELAKE_CONFIG_FILE` | *(unset → `./duckicelake.toml`)* | alternate TOML config path |
| `DUCKICELAKE_SUPPRESS_ROOT_CREDS` | `1` | omit root S3 keys from response configs; `0` is dev-only (bypasses governance masking) |
| `DUCKICELAKE_TRANSPARENT_MASKING` | `1` | `SET search_path` transparent routing from `ducklake-credentials` |
| `DUCKICELAKE_RLS` | `1` | per-principal PG reader roles + RLS on `ducklake_*` for vended credentials |
| `DUCKICELAKE_GOVERNANCE_FAIL_CLOSED` | `0` | `1` → the cooperative tier ALSO fails closed: any governance error on a governed read denies (503) instead of degrading to unmasked-with-audit |
| `DUCKICELAKE_READER_GROUP_ROLE` | `duckicelake_reader` | NOLOGIN group carrying reader grants + RLS targets |
| `DUCKICELAKE_MASKED_RETAIN_SNAP_DIRS` | `2` | snap dirs kept per mask-signature (file-layer masking) |
| `DUCKICELAKE_MASKED_RETAIN_GRACE_SECONDS` | `3900` | never sweep a snap dir younger than this (outlives the STS credential TTL) |
| `DUCKICELAKE_MASKED_EXPORT_TTL_DAYS` | `7` | idle signatures stop being eagerly refreshed |
| `DUCKICELAKE_MASKED_EXPORT_FILE_SIZE` | `256MB` | parquet part size for masked exports |
| `DUCKICELAKE_DISABLE_NOTIFY` | *(unset)* | `1` → disable the eager materialisation listener |
| `DUCKICELAKE_DEFAULT_FORMAT_VERSION` | `3` | `2` if your Iceberg-REST writers only write v2 manifests |
| `DUCKICELAKE_CACHE_MAX` | `1024` | LRU cap for in-process metadata cache |
| `DUCKICELAKE_LOG_FORMAT` | `json` | `json` for prod, `text` for dev |
| `DUCKICELAKE_LOG_LEVEL` | `INFO` | |
| `DUCKICELAKE_AUDIT_RETENTION_DAYS` | `0` *(keep forever)* | lazily purge governance-audit rows older than this |
| `DUCKICELAKE_MAX_ACTIVE_CATALOGS` | `32` | LRU cap on attached per-tenant catalog contexts |
| `DUCKICELAKE_CATALOG_IDLE_SECONDS` | `1800` | close per-tenant catalogs unused this long (never mid-request) |
| `DUCKICELAKE_DUCKLAKE_SPEC` | `1.0` | DuckLake spec for catalogs this server creates; empty = extension default (1.1 on DuckDB 2.0, unreadable by 1.x clients) |
| `DUCKICELAKE_AIRTIGHT_CHANNELS` | `console` | session channels forced onto file-layer masking (clients that run arbitrary SQL) |
| `DUCKICELAKE_MASKED_EXPORT_WAIT_SECONDS` | `120` | how long a concurrent first read waits for the in-flight masked export |
| `DUCKICELAKE_RESULTS_PREFIX` | *(derived: sibling `duckicelake-results/` of a `…data/` prefix)* | result-set root, outside every data prefix |
| `DUCKICELAKE_RESULT_IDLE_HOURS` / `_MAX_DAYS` | `24` / `30` | result-set retention (sliding idle window / hard limit) |
| `DUCKICELAKE_RESULT_MAX_ROWS` | `5000000` | larger results are refused (413) |
| `DUCKICELAKE_RESULT_TIMEOUT_SECONDS` | `300` | query time limit for a result-set build |
| `DUCKICELAKE_RESULT_CONCURRENCY` | `2` | concurrent builds per worker (429 beyond, after 30 s) |
| `DUCKICELAKE_RESULT_MEMORY_LIMIT` / `_THREADS` | `2GB` / `2` | per-build DuckDB limits |
| `DUCKICELAKE_RESULT_SWEEP_SECONDS` | `600` | result-set sweeper interval |
| `DUCKICELAKE_MAINTENANCE_HOURS` | `24` | scheduled catalog maintenance interval; `0` = off |
| `DUCKICELAKE_SNAPSHOT_RETENTION_DAYS` | `7` | snapshots older than this are expired (time-travel window) |
| `DUCKICELAKE_FILE_GRACE_HOURS` | `24` | files scheduled for deletion (and orphans) are removed after this |
| `DUCKICELAKE_ORPHAN_SWEEP` | `1` | sweep orphaned DuckLake data files during maintenance |
| `DUCKICELAKE_CATALOG_INDEXES` | `1` | create lookup indexes on the DuckLake metadata tables |
| `DUCKICELAKE_COMPACTION_CHECK_SECONDS` | `900` | auto-compaction check interval; `0` = off |
| `DUCKICELAKE_COMPACTION_MIN_FILES` / `_SMALL_FILE_BYTES` | `8` / `67108864` | a table with this many live files under this size is compacted |
| `DUCKICELAKE_COMPACTION_DELETE_RATIO` | `0.2` | files with more than this share of rows deleted are rewritten |
| `DUCKICELAKE_RESULT_SHARE` | `1` | share results within a governance class (`0` = per principal) |
| `DUCKICELAKE_WORK_DIR` | system temp dir | local scratch for spill files and results being written — use a disk, not a tmpfs |
| `DUCKICELAKE_SPILL_LIMIT` | `10GB` | spill cap per result-set build / agent query |
| `DUCKICELAKE_DUCKDB_MEMORY_LIMIT` | `1GB` | memory limit of each of the catalog's own DuckDB connections (empty = DuckDB default, 80% of RAM each) |
| `DUCKICELAKE_AGENT_TIMEOUT_SECONDS` / `_MEMORY_LIMIT` | `120` / `1GB` | per-query limits for MCP/SMCP agent queries |
| `DUCKICELAKE_REQUIRE_AUTH` | *(unset)* | `1` → fail boot if no OAuth clients configured |
| `DUCKICELAKE_OAUTH_CLIENTS` | *(empty → auth disabled)* | `id:secret\|scope\|roles\|account` (roles → governance; account → multi-catalog tenancy) |
| `DUCKICELAKE_OAUTH_CLIENTS_FILE` | *(empty)* | JSON file alternative |
| `DUCKICELAKE_OAUTH_JWT_SECRET` | *required when clients are configured* | HMAC key |
| `DUCKICELAKE_OAUTH_TTL_SECONDS` | `3600` | |
| `DUCKICELAKE_OAUTH_ISSUER` | `duckicelake` | |


## Running against real AWS S3 + STS

The STS vending path is AWS-shaped by construction — regional STS
endpoint, configurable role ARN, session-policy size handling, duration
semantics — but has **not yet been run against live AWS**
([`MISSING.md`](../MISSING.md)). What you need:

```toml
[s3]
endpoint   = "https://s3.eu-central-1.amazonaws.com"
region     = "eu-central-1"
bucket     = "my-lakehouse"
root_key   = "…"                  # the proxy's BASE credentials
root_secret = "…"                 # (IAM user or role-derived keys)
path_style = false

[sts]
endpoint = "aws"                  # -> https://sts.eu-central-1.amazonaws.com
role_arn = "arn:aws:iam::123456789012:role/duckicelake-vend"
```

- **Trust policy**: the vending role's trust policy must allow the
  proxy's base-credential principal to `sts:AssumeRole` it.
- **Intersection semantics**: a session policy can only *narrow* the
  role's own permissions, so the role's permission policy must be a
  superset of everything the proxy vends — grant it `s3:*` on
  `arn:aws:s3:::{bucket}` and `arn:aws:s3:::{bucket}/{prefix}*`; each
  vend then narrows to one table/export prefix.
- **DurationSeconds**: AWS *rejects* values above the role's
  `MaxSessionDuration` (default 3600) where MinIO clamps; the proxy
  retries once at 3600 and logs a pointer at the role setting.
  `DUCKICELAKE_STS_MAX_DURATION` caps what clients may request.
- **Session-policy size**: AWS packs inline session policies to 2048
  chars. Per-file read scoping degrades automatically to a table-prefix
  scope past ~1900 chars (audited as `sts_degraded`); governance Deny
  carve-outs are **never** dropped — an unshrinkable policy fails the
  vend instead (fail closed).


## DuckDB iceberg extension: configuration notes

Three things worth knowing (all handled automatically by
[duckdb_client.py::_iceberg_client_con](../src/duckicelake/duckdb_client.py)):

- **Attach with `ACCESS_DELEGATION_MODE 'none'`**. Without this, the
  iceberg extension builds its own S3 secret from the REST `config` with
  a path-scoped lifetime, and a `use_ssl`/`path-style-access` conflation
  in its config parser produces signatures MinIO rejects on delete-file
  HEAD. With `'none'`, the extension uses the regular `CREATE SECRET
  (TYPE S3, ...)` like any other httpfs operation.
- **Don't set `allow_moved_paths=true`** on `iceberg_scan`. It engages
  a debug path-joiner (`IcebergUtils::GetFullPath`) that mangles
  absolute `s3://` URIs.
- **Snapshot `timestamp-ms` must be ≤ client's transaction-start.**
  `IcebergTableEntry::GetSnapshot` uses transaction-start time as the
  snapshot-lookup anchor. We backdate DuckLake snapshots by 1s on write
  to win the race.


## What's left out

See [MISSING.md](../MISSING.md) for the punch list. The Iceberg spec
surface is effectively complete; remaining gaps are:

- **Architectural** (DuckLake-blocked): true divergent branches,
  per-table `set-location`, real KMS envelope encryption.
- **Governance**: tags/RBAC/masking, catalog row-level security, and
  file-layer (byte-level) masking are implemented and tested; remaining
  gaps are the LLM-agent convenience layer, a per-principal aggregated
  transparent schema, and debounced re-export for hot-write tables.
- **Upstream** (other-project-blocked): Spark v3-format writes (Spark
  3.x), DuckDB iceberg-ext v3 features, DuckDB session TZ shifting
  timestamp stats.
- **Production-readiness ops** (deployment work, not code): HA backends,
  TLS / ingress, secret management, backup automation, distributed
  tracing, shipped Grafana dashboards, audit log table, Spark / Trino
  integration tests, sustained-load + chaos benchmarks, multi-platform CI.
