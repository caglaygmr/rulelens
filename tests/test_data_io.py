import gzip

from rulelens.data import iter_lines, load_ait_labels

LABELS = (
    '{"line": 2, "labels": ["dirb", "foothold"], "rules": {}}\n'
    '{"line": 5, "labels": ["webshell_cmd"], "rules": {}}\n'
)


def test_reads_plain_and_gz_the_same(tmp_path):
    plain = tmp_path / "a.log"
    plain.write_text("bir\niki\n", encoding="utf-8")
    with gzip.open(tmp_path / "b.log.gz", "wt", encoding="utf-8") as f:
        f.write("bir\niki\n")
    assert list(iter_lines(plain)) == list(iter_lines(tmp_path / "b.log")) == ["bir", "iki"]


def test_load_ait_labels_from_gz(tmp_path):
    with gzip.open(tmp_path / "access.log.gz", "wt", encoding="utf-8") as f:
        f.write(LABELS)
    # .gz uzantısı verilmese de bulur
    assert load_ait_labels(tmp_path / "access.log") == {2: ["dirb", "foothold"], 5: ["webshell_cmd"]}
