from pathlib import Path

import pytest

from rulelens.rules.parser import children_of, load_rules, parse_rule_file

SAMPLE = """
<!-- yorum: dosyalarda tek kök eleman yok -->
<group name="syslog,sshd,">
  <rule id="5700" level="0" noalert="1">
    <decoded_as>sshd</decoded_as>
    <description>SSHD messages grouped.</description>
  </rule>

  <rule id="5710" level="5">
    <if_sid>5700</if_sid>
    <match>illegal user|invalid user</match>
    <description>sshd: Attempt to login using a non-existent user</description>
    <mitre><id>T1110.001</id></mitre>
    <group>authentication_failed,</group>
  </rule>

  <rule id="5712" level="10" frequency="8" timeframe="120">
    <if_matched_sid>5710</if_matched_sid>
    <same_source_ip />
    <match negate="yes">from 10.0.0.</match>
    <description>sshd: brute force trying to get access to the system.</description>
  </rule>
</group>
"""


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    path = tmp_path / "sample_rules.xml"
    path.write_text(SAMPLE, encoding="utf-8")
    return path


def test_parses_all_rules(sample_file):
    rules = parse_rule_file(sample_file)
    assert [r.id for r in rules] == [5700, 5710, 5712]


def test_basic_fields(sample_file):
    rule = {r.id: r for r in parse_rule_file(sample_file)}[5710]
    assert rule.level == 5
    assert rule.if_sid == [5700]
    assert rule.mitre == ["T1110.001"]
    # Hem dış <group name> hem de kural içindeki <group> birleşir
    assert rule.groups == ["syslog", "sshd", "authentication_failed"]
    assert rule.conditions[0].tag == "match"
    assert rule.conditions[0].value == "illegal user|invalid user"


def test_root_rule(sample_file):
    rule = parse_rule_file(sample_file)[0]
    assert rule.noalert
    assert rule.decoded_as == "sshd"
    assert rule.parents == []


def test_correlation_rule(sample_file):
    rule = {r.id: r for r in parse_rule_file(sample_file)}[5712]
    assert rule.is_correlation
    assert (rule.frequency, rule.timeframe) == (8, 120)
    assert rule.if_matched_sid == [5710]
    assert "same_source_ip" in rule.flags
    assert rule.conditions[0].negate is True


def test_children_tree(sample_file):
    rules = load_rules(sample_file.parent)
    tree = children_of(rules)
    assert tree[5700] == [5710]
    assert tree[5710] == [5712]
    assert tree[5712] == []


REAL_RULES = Path(__file__).parent.parent / "data" / "raw" / "rules"


@pytest.mark.skipif(not REAL_RULES.exists(), reason="önce scripts/download_rules.py çalıştırın")
def test_real_ruleset_loads():
    rules = load_rules(REAL_RULES)
    assert 5710 in rules  # sshd: geçersiz kullanıcı ile giriş denemesi
    assert rules[5710].if_sid == [5700]
    # Ağaçta ebeveyni bulunamayan kural olmamalı (dosyalar birbirine referans verir)
    missing = {p for r in rules.values() for p in r.parents if p not in rules}
    assert not missing, f"ebeveyni eksik kurallar: {missing}"
