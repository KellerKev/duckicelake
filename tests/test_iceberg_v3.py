"""Iceberg v3 metadata as the adopted spec has it (row lineage).

Per table: `next-row-id` (not the draft `last-row-id` / `row-lineage`).
Per snapshot: `first-row-id` + `added-rows`, chained so each snapshot starts
where the previous one ended. Per manifest list: every data manifest has a
`first_row_id`, delete manifests have none. Deletes are deletion vectors.
"""
from __future__ import annotations

import io
import uuid

import duckdb
import fastavro
import pytest

from duckicelake import s3util


def _ns(suffix: str) -> str:
    return f"v3_{suffix}_{uuid.uuid4().hex[:6]}"


def _attach(settings) -> duckdb.DuckDBPyConnection:
    s3 = settings.s3
    con = duckdb.connect(":memory:")
    for ext in ("ducklake", "postgres", "httpfs"):
        con.execute(f"INSTALL {ext}")
        con.execute(f"LOAD {ext}")
    con.execute(
        f"""
        CREATE OR REPLACE SECRET ext_s3 (
            TYPE S3, KEY_ID '{s3.root_access_key}',
            SECRET '{s3.root_secret_key}', REGION '{s3.region}',
            ENDPOINT '{s3.host}', USE_SSL {str(s3.use_ssl).lower()},
            URL_STYLE '{"path" if s3.path_style else "vhost"}'
        )
        """
    )
    con.execute(
        f"ATTACH 'ducklake:postgres:{settings.pg_dsn}' AS lk "
        f"(DATA_PATH 's3://{s3.bucket}/{s3.data_prefix}', "
        f" DATA_INLINING_ROW_LIMIT 0)"
    )
    return con


def _read_avro(settings, uri: str) -> tuple[list[dict], dict]:
    bucket, key = uri.removeprefix("s3://").split("/", 1)
    body = s3util.s3_client(settings.s3).get_object(Bucket=bucket, Key=key)["Body"].read()
    rdr = fastavro.reader(io.BytesIO(body))
    meta = {k: (v.decode() if isinstance(v, bytes) else v) for k, v in rdr.metadata.items()}
    return list(rdr), meta


@pytest.fixture
def v3_table(client, settings):
    ns = _ns("rl")
    client.post("/v1/lake/namespaces", json={"namespace": [ns]}).raise_for_status()
    client.post(
        f"/v1/lake/namespaces/{ns}/tables",
        json={"name": "t", "schema": {
            "type": "struct", "schema-id": 0,
            "fields": [{"id": 1, "name": "x", "required": True, "type": "long"}],
        }},
    ).raise_for_status()
    con = _attach(settings)
    con.execute(f'USE lk."{ns}"')
    con.execute("INSERT INTO t SELECT range FROM range(5)")
    con.execute("INSERT INTO t SELECT range FROM range(5, 12)")
    con.execute("DELETE FROM t WHERE x = 3")
    con.close()
    r = client.get(f"/v1/lake/namespaces/{ns}/tables/t")
    assert r.status_code == 200, r.text
    return ns, r.json()


def test_new_tables_default_to_v3(v3_table):
    _, body = v3_table
    assert body["metadata"]["format-version"] == 3


def test_row_lineage_fields_follow_the_adopted_spec(v3_table, settings):
    _, body = v3_table
    md = body["metadata"]
    assert "last-row-id" not in md and "row-lineage" not in md
    assert isinstance(md["next-row-id"], int)

    snaps = md["snapshots"]
    assert len(snaps) >= 3
    expected_first = 0
    for s in snaps:
        assert s["first-row-id"] == expected_first, s
        assert s["added-rows"] >= 0
        expected_first = s["first-row-id"] + s["added-rows"]
    assert md["next-row-id"] == expected_first
    assert md["next-row-id"] >= 12           # 12 rows were ever written

    for s in snaps:
        entries, meta = _read_avro(settings, s["manifest-list"])
        assert meta["format-version"] == "3"
        assert int(meta["first-row-id"]) == s["first-row-id"]
        for m in entries:
            if m["content"] == 0:
                assert m["first_row_id"] is not None
                assert m["first_row_id"] >= s["first-row-id"]
                files, _ = _read_avro(settings, m["manifest_path"])
                for f in files:
                    df = f["data_file"]
                    fr = df["first_row_id"]
                    if fr is not None:   # explicit ids stay below next-row-id
                        assert fr + df["record_count"] <= md["next-row-id"]
            else:
                assert m["first_row_id"] is None


def test_deletes_are_deletion_vectors(v3_table, settings):
    _, body = v3_table
    md = body["metadata"]
    current = next(s for s in md["snapshots"]
                   if s["snapshot-id"] == md["current-snapshot-id"])
    entries, _ = _read_avro(settings, current["manifest-list"])
    deletes = [m for m in entries if m["content"] == 1]
    assert deletes, "the DELETE should produce a delete manifest"
    files, _ = _read_avro(settings, deletes[0]["manifest_path"])
    assert files and all(f["data_file"]["file_format"].upper() == "PUFFIN" for f in files)


def test_pyiceberg_parses_v3_metadata(v3_table):
    from pyiceberg.table.metadata import TableMetadataUtil

    _, body = v3_table
    tm = TableMetadataUtil.parse_obj(body["metadata"])
    assert tm.format_version == 3
    assert tm.next_row_id == body["metadata"]["next-row-id"]
    for s in tm.snapshots:
        assert s.first_row_id is not None and s.added_rows is not None


def test_upgrade_beyond_v3_refused(v3_table, client):
    ns, _ = v3_table
    r = client.post(
        f"/v1/lake/namespaces/{ns}/tables/t",
        json={"requirements": [],
              "updates": [{"action": "upgrade-format-version", "format-version": 4}]},
    )
    assert r.status_code == 501, r.text


def _materialise(settings, ns, monkeypatch, default_fv):
    from duckicelake import iceberg, materialize
    from duckicelake.catalog import DuckLakeCatalog

    monkeypatch.setattr(iceberg, "ICEBERG_FORMAT_VERSION", default_fv)
    cat = DuckLakeCatalog(settings)
    cat.connect()
    try:
        cat.invalidate_metadata_cache([ns], "t")
        return cat, materialize.materialise_table(cat, [ns], "t")
    except Exception:
        cat.close()
        raise


def _current_list(settings, md):
    cur = next(s for s in md["snapshots"] if s["snapshot-id"] == md["current-snapshot-id"])
    return cur["manifest-list"], _read_avro(settings, cur["manifest-list"])


def test_default_change_rebuilds_a_cached_document(v3_table, settings, monkeypatch):
    """The table was served at v3 (default); with the default at 2 and no
    new snapshot it is rebuilt at 2, not served from the v3 cache."""
    ns, _ = v3_table
    cat, md = _materialise(settings, ns, monkeypatch, default_fv=2)
    cat.close()
    assert md["format-version"] == 2
    assert "next-row-id" not in md
    uri, (_, meta) = _current_list(settings, md)
    assert meta["format-version"] == "2" and "-v2" in uri


def test_upgrade_without_a_new_snapshot_rewrites_the_manifests(v3_table, settings, monkeypatch):
    """v2 document first; then `upgrade-format-version` 3 (a sidecar write,
    no DuckLake snapshot): the v3 document must come with v3 manifests
    (row lineage, deletion vectors), not the v2 ones relabelled."""
    ns, _ = v3_table
    cat, md2 = _materialise(settings, ns, monkeypatch, default_fv=2)
    try:
        assert md2["format-version"] == 2
        cat.upsert_table_properties([ns], "t", set_map={"duckicelake.format-version": "3"},
                                    remove=[])
    finally:
        cat.close()
    cat, md3 = _materialise(settings, ns, monkeypatch, default_fv=2)
    cat.close()
    assert md3["format-version"] == 3
    assert md3["current-snapshot-id"] == md2["current-snapshot-id"]
    assert isinstance(md3["next-row-id"], int)
    uri, (entries, meta) = _current_list(settings, md3)
    assert "-v3" in uri and meta["format-version"] == "3"
    assert all(m["first_row_id"] is not None for m in entries if m["content"] == 0)
    deletes = [m for m in entries if m["content"] == 1]
    files, _ = _read_avro(settings, deletes[0]["manifest_path"])
    assert all(f["data_file"]["file_format"].upper() == "PUFFIN" for f in files)


@pytest.mark.skipif(not __import__("os").environ.get("DUCKICELAKE_TEST_SPARK_JARS"),
                    reason="set DUCKICELAKE_TEST_SPARK_JARS to a dir with "
                           "iceberg-spark-runtime-3.5 + iceberg-aws-bundle jars")
def test_spark_reads_v3_with_row_lineage(v3_table):
    """Iceberg Java (strict about v3) reads the table over REST with vended
    credentials: rows minus the deleted one, and `_row_id` from lineage."""
    import os
    import shutil
    import subprocess

    from conftest import PROXY_URL

    if not shutil.which("docker"):
        pytest.skip("docker not available")
    ns, _ = v3_table
    jars = os.environ["DUCKICELAKE_TEST_SPARK_JARS"]
    image = os.environ.get("DUCKICELAKE_TEST_SPARK_IMAGE", "tabulario/spark-iceberg:latest")
    sql = (f"SELECT count(*), sum(x), count(DISTINCT _row_id), min(_row_id) IS NOT NULL "
           f"FROM lake.{ns}.t")   # no backticks: the SQL goes inside bash -c "..."
    conf = {
        "spark.sql.catalog.lake": "org.apache.iceberg.spark.SparkCatalog",
        "spark.sql.catalog.lake.type": "rest",
        "spark.sql.catalog.lake.uri": PROXY_URL,
        "spark.sql.catalog.lake.warehouse": "lake",
        "spark.sql.catalog.lake.header.X-Iceberg-Access-Delegation": "vended-credentials",
        "spark.sql.defaultCatalog": "lake",
    }
    conf_args = " ".join(f"--conf {k}={v}" for k, v in conf.items())
    # The image ships its own (older) Iceberg; the jars under test replace it.
    script = (
        "rm -f /opt/spark/jars/iceberg-*.jar && "
        "spark-sql --jars \"$(ls /jars/*.jar | paste -sd,)\" "
        f"{conf_args} -S -e \"{sql}\""
    )
    out = subprocess.run(
        ["docker", "run", "--rm", "--network", "host", "-v", f"{jars}:/jars:ro",
         "--entrypoint", "bash", image, "-c", script],
        capture_output=True, text=True, timeout=600,
    )
    assert out.returncode == 0, out.stderr[-4000:]
    row = out.stdout.strip().splitlines()[-1].split("\t")
    # 12 rows written (0..11), x = 3 deleted
    assert row[0] == "11" and row[1] == str(sum(range(12)) - 3), out.stdout
    assert row[2] == "11" and row[3] == "true", out.stdout


def test_duckdb_iceberg_scan_reads_v3_with_deletion_vector(v3_table, settings):
    """DuckDB's iceberg extension (the masked-export reader) reads the v3
    table: 12 rows written, one removed by a deletion vector."""
    _, body = v3_table
    con = _attach(settings)            # root S3 secret, read-only use here
    for e in ("iceberg",):
        con.execute(f"INSTALL {e}")
        con.execute(f"LOAD {e}")
    n, total = con.execute(
        f"SELECT count(*), sum(x) FROM iceberg_scan('{body['metadata-location']}')"
    ).fetchone()
    con.close()
    assert (n, total) == (11, sum(range(12)) - 3)


def test_load_table_location_is_the_returned_document(v3_table):
    _, body = v3_table
    assert body["metadata-location"] == body["metadata"]["metadata-log"][-1]["metadata-file"]


def test_load_table_gives_java_clients_their_region(v3_table, settings):
    """Iceberg Java's S3FileIO reads `client.region` (pyiceberg and DuckDB read
    `s3.region`); without it Spark fails every read with "Unable to load region"."""
    _, body = v3_table
    assert body["config"]["client.region"] == body["config"]["s3.region"] == settings.s3.region


def test_manifest_list_counts_match_the_manifests(v3_table, settings):
    """DuckDB refuses a manifest with more entries than its list counts."""
    _, body = v3_table
    for s in body["metadata"]["snapshots"]:
        entries, _ = _read_avro(settings, s["manifest-list"])
        for m in entries:
            files, _ = _read_avro(settings, m["manifest_path"])
            assert m["added_files_count"] == len(files)
            assert m["added_rows_count"] == sum(f["data_file"]["record_count"] for f in files)
            assert m["deleted_files_count"] == 0 and m["existing_files_count"] == 0


def test_duckdb_iceberg_scan_reads_v2_too(v3_table, settings, monkeypatch):
    """v2, at the snapshot before the DELETE: two data files in one
    manifest. (A v2 snapshot with deletes is not readable by DuckDB: v2
    serves DuckLake's position-delete Parquets, which lack Iceberg's field
    ids. v3 turns them into deletion vectors.)"""
    ns, _ = v3_table
    cat, md = _materialise(settings, ns, monkeypatch, default_fv=2)
    cat.close()
    before_delete = md["snapshots"][-2]["snapshot-id"]
    con = _attach(settings)
    con.execute("INSTALL iceberg")
    con.execute("LOAD iceberg")
    loc = md["metadata-log"][-1]["metadata-file"]
    n, total = con.execute(
        f"SELECT count(*), sum(x) FROM iceberg_scan('{loc}', snapshot_from_id => {before_delete})"
    ).fetchone()
    con.close()
    assert (n, total) == (12, sum(range(12)))
