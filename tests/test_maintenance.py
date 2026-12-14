"""Scheduled maintenance expires old snapshots — dropping the metadata of
tables dropped since, including their column statistics — and records each
run so workers and restarts don't repeat it."""
from __future__ import annotations

import dataclasses
import uuid

import psycopg

from duckicelake import maintenance
from duckicelake.catalog import DuckLakeCatalog
from duckicelake.registry import CatalogRegistry

from conftest import TEST_S3_ROOT


def _dead_stats(settings, schema: str) -> int:
    with psycopg.connect(settings.pg_dsn) as c:
        return c.execute(
            f"""SELECT count(*) FROM "{schema}".ducklake_table_column_stats s
                WHERE NOT EXISTS (SELECT 1 FROM "{schema}".ducklake_table t
                                  WHERE t.table_id = s.table_id AND t.end_snapshot IS NULL)"""
        ).fetchone()[0]


def test_maintain_drops_dead_table_metadata(settings):
    """On a catalog of its own: expiring every snapshot must not disturb
    other tests sharing the default test catalog."""
    cid = f"mt_{uuid.uuid4().hex[:6]}"
    schema = f"dl_{cid}"
    reg = CatalogRegistry(settings)
    try:
        ctx = reg.provision(cid, schema, f"{TEST_S3_ROOT}{cid}/")
        ctx.catalog.create_namespace(["s"])
        with ctx.catalog.cursor() as c:
            c.execute(f'CREATE TABLE "{cid}"."s"."gone" (id INTEGER, v VARCHAR)')
            c.execute(f'INSERT INTO "{cid}"."s"."gone" VALUES (1, \'a\')')
            c.execute(f'DROP TABLE "{cid}"."s"."gone"')
        assert _dead_stats(settings, schema) > 0
        res = ctx.catalog.maintain(retain_days=0, file_grace_hours=0)
        assert res["snapshots_expired"] > 0
        assert _dead_stats(settings, schema) == 0
    finally:
        reg.close_all()
        with psycopg.connect(settings.pg_dsn, autocommit=True) as c:
            c.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            c.execute("DELETE FROM public.duckicelake_catalog WHERE catalog_id = %s", [cid])


def test_run_due_records_runs_and_respects_interval(settings, monkeypatch):
    s = dataclasses.replace(settings, maintenance_hours=24, snapshot_retention_days=7)
    reg = CatalogRegistry(s)
    ran: list[str] = []
    monkeypatch.setattr(DuckLakeCatalog, "maintain",
                        lambda self, **k: ran.append(self._ref.catalog_name) or {"ok": 1})
    with psycopg.connect(s.pg_dsn, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS public.duckicelake_maintenance_run")
    try:
        first = maintenance.run_due(s, reg)
        assert s.catalog_name in first and s.catalog_name in ran
        ran.clear()
        assert maintenance.run_due(s, reg) == {} and ran == []     # not due again yet
    finally:
        reg.close_all()


def test_table_untouched_since_expiry_is_still_served(settings):
    """Expiry drops the ducklake_snapshot rows a table's files were written
    in, but the files stay live. The table must still materialise with its
    rows, not as an empty table, once its own snapshots have all expired."""
    from duckicelake import materialize

    cid = f"mt_{uuid.uuid4().hex[:6]}"
    schema = f"dl_{cid}"
    reg = CatalogRegistry(settings)
    try:
        ctx = reg.provision(cid, schema, f"{TEST_S3_ROOT}{cid}/")
        ctx.catalog.create_namespace(["s"])
        with ctx.catalog.cursor() as c:
            c.execute(f'CREATE TABLE "{cid}"."s"."t" (id INTEGER)')
            c.execute(f'INSERT INTO "{cid}"."s"."t" SELECT range FROM range(5)')
            c.execute(f'INSERT INTO "{cid}"."s"."t" SELECT range FROM range(5, 8)')
            # The latest snapshot (never expired) does not touch t.
            c.execute(f'CREATE TABLE "{cid}"."s"."other" (id INTEGER)')
            c.execute(f'INSERT INTO "{cid}"."s"."other" VALUES (1)')
        res = ctx.catalog.maintain(retain_days=0, file_grace_hours=0, compact=False,
                                   orphans=False)
        assert res["snapshots_expired"] > 0

        snaps = ctx.catalog.list_snapshots(["s"], "t")
        assert snaps, "t's changes must map onto a surviving snapshot"
        ctx.catalog.invalidate_metadata_cache(["s"], "t")
        md = materialize.materialise_table(ctx.catalog, ["s"], "t")
        cur = next(s for s in md["snapshots"] if s["snapshot-id"] == md["current-snapshot-id"])
        assert cur["summary"]["total-records"] == "8"
    finally:
        reg.close_all()
        with psycopg.connect(settings.pg_dsn, autocommit=True) as c:
            c.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            c.execute("DELETE FROM public.duckicelake_catalog WHERE catalog_id = %s", [cid])
