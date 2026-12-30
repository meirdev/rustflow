"""`--expire`: old files of the collector's own are removed from the output
tree, everything else is left alone, and the option is validated."""

import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

STAMP = "%Y%m%dT%H%M%SZ"


def touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    return path


def test_old_files_are_removed_and_the_rest_kept(collect, pcap_dir, tmp_path):
    out = tmp_path / "out"
    heard = tmp_path / "heard"
    heard.mkdir()
    recent = (datetime.now(UTC) - timedelta(minutes=30)).strftime(STAMP)
    old = [
        touch(out / "flows-20260101T000000Z.parquet"),
        touch(out / "2026/01/05/10/flows-20260105T100000Z.parquet"),
        touch(out / "2026/01/05/10/flows-20260105T100000Z-1.parquet"),
        touch(out / "2026/01/05/10/.flows-20260105T100500Z.parquet.12.tmp"),
    ]
    kept = [
        touch(out / f"flows-{recent}.parquet"),
        touch(out / "2026/01/05/11/other-20260105T110000Z.parquet"),
        touch(out / "2026/01/05/11/flows-20260105T110000Z.csv"),
        touch(out / "notes.txt"),
    ]

    collect(
        pcap_dir / "ipfix_sanity.pcap",
        "netflow",
        "--format",
        "common",
        "--serialization",
        "parquet",
        "--output",
        str(out),
        "--interval",
        "1m",
        "--level",
        "2",
        "--expire",
        "1h",
        "--expire-exec",
        f"touch {heard}/%t",
    )

    for path in old:
        assert not path.exists(), path
    for path in kept:
        assert path.exists(), path
    assert not (out / "2026/01/05/10").exists()
    assert (out / "2026/01/05/11").exists()
    written = [p for p in out.rglob("flows-*.parquet") if p not in kept]
    assert len(written) == 1, written
    # The hook heard of the complete files, not of the temporary one.
    assert sorted(p.name for p in heard.iterdir()) == [
        "20260101T000000Z",
        "20260105T100000Z",
    ]


def test_hive_trees_are_written_and_expired_alike(collect, pcap_dir, tmp_path):
    out = tmp_path / "out"
    old = touch(out / "date=2026-01-05/hour=10/flows-20260105T100000Z.parquet")
    kept = touch(out / "date=2026-01-05/hour=10/other-20260105T100000Z.parquet")
    plain = touch(out / "2026/01/05/10/flows-20260105T100000Z.parquet")

    collect(
        pcap_dir / "ipfix_sanity.pcap",
        "netflow",
        "--format",
        "common",
        "--serialization",
        "parquet",
        "--output",
        str(out),
        "--interval",
        "1m",
        "--level",
        "2",
        "--hive",
        "--expire",
        "1h",
    )

    assert not old.exists()
    assert kept.exists()
    # A plain-named directory is not a partition of a Hive tree.
    assert plain.exists()
    written = list(out.glob("date=*/hour=*/flows-*.parquet"))
    assert len(written) == 1, written


def test_age_counts_from_the_end_of_the_interval(collect, pcap_dir, tmp_path):
    def file_started(ago: timedelta) -> Path:
        return touch(
            tmp_path / f"flows-{(datetime.now(UTC) - ago).strftime(STAMP)}.csv"
        )

    ended_half_an_hour_ago = file_started(timedelta(minutes=90))
    ended_two_hours_ago = file_started(timedelta(hours=3))
    collect(
        pcap_dir / "ipfix_sanity.pcap", "netflow", "--format", "common", "-s", "csv",
        "--output", str(tmp_path), "--interval", "1h", "--expire", "1h",
    )  # fmt: skip
    assert ended_half_an_hour_ago.exists()
    assert not ended_two_hours_ago.exists()


def test_commands_for_many_files_do_not_wait_for_each_other(
    collect, pcap_dir, tmp_path
):
    out, heard = tmp_path / "out", tmp_path / "heard"
    heard.mkdir()
    for number in range(200):
        touch(out / f"flows-20260105T100000Z-{number}.csv")

    started = time.monotonic()
    collect(
        pcap_dir / "ipfix_sanity.pcap", "netflow", "--format", "common", "-s", "csv",
        "--output", str(out), "--interval", "1h", "--expire", "1h",
        "--expire-exec", f"touch {heard}/%p",
    )  # fmt: skip
    assert len(list(heard.iterdir())) == 200
    assert time.monotonic() - started < 5


@pytest.mark.parametrize(
    "args,message",
    [
        (["--interval", "1m", "--expire", "30s"], "at least as long as --interval"),
        (["--expire", "1h"], "required arguments were not provided"),
        (["--interval", "1m", "--hive"], "--level <LEVEL>"),
    ],
    ids=["shorter-than-interval", "without-interval", "hive-without-level"],
)
def test_expire_is_validated(collect, pcap_dir, tmp_path, args, message):
    with pytest.raises(subprocess.CalledProcessError) as error:
        collect(
            pcap_dir / "ipfix_sanity.pcap",
            "netflow",
            "--format",
            "common",
            "--serialization",
            "parquet",
            "--output",
            str(tmp_path / "out"),
            *args,
        )
    assert message in error.value.stderr.decode()
