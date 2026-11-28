from pathlib import Path

import pytest

from rulelens.engine.decoders import DecoderSet
from rulelens.engine.engine import RuleEngine
from rulelens.rules.parser import load_rules

DECODERS = """
<decoder name="sshd">
  <program_name>^sshd</program_name>
</decoder>
<decoder name="sshd-invalid">
  <parent>sshd</parent>
  <prematch>^Invalid user </prematch>
  <regex offset="after_prematch">^(\\S+) from (\\S+)</regex>
  <order>srcuser, srcip</order>
</decoder>
<!-- yorum içinde -- olabilir -->
<decoder name="web-accesslog">
  <type>web-log</type>
  <prematch>^\\S+ \\S+ \\S+ \\.*[\\S+ \\S\\d+] "\\w+ \\S+ HTTP\\S+" </prematch>
</decoder>
<decoder name="web-accesslog-ip">
  <parent>web-accesslog</parent>
  <regex>^(\\S+) \\S+ \\S+ \\.*[\\S+ \\S\\d+] "(\\w+) (\\S+) HTTP\\S+" (\\d+) </regex>
  <order>srcip, protocol, url, id</order>
</decoder>
"""

RULES = """
<var name="BAD">invalid|illegal</var>
<group name="syslog,">
  <rule id="1" level="0" noalert="1"><category>syslog</category><description>şablon</description></rule>
  <rule id="1002" level="2"><match>$BAD</match><description>genel</description></rule>
  <rule id="5700" level="0" noalert="1"><decoded_as>sshd</decoded_as><description>sshd</description></rule>
  <rule id="5710" level="5"><if_sid>5700</if_sid><match>invalid user</match><description>geçersiz kullanıcı</description></rule>
  <rule id="5712" level="10" frequency="2" timeframe="120">
    <if_matched_sid>5710</if_matched_sid><same_source_ip />
    <description>brute force</description>
  </rule>
</group>
<group name="web,">
  <rule id="31100" level="0"><category>web-log</category><description>web</description></rule>
  <rule id="31101" level="5"><if_sid>31100</if_sid><id>^4</id><description>4xx</description></rule>
  <rule id="31115" level="13" maxsize="200"><if_sid>31100</if_sid><description>uzun URL</description></rule>
</group>
"""


@pytest.fixture
def engine(tmp_path: Path) -> RuleEngine:
    (tmp_path / "dec").mkdir()
    (tmp_path / "rules").mkdir()
    (tmp_path / "dec" / "d.xml").write_text(DECODERS)
    (tmp_path / "rules" / "r.xml").write_text(RULES)
    return RuleEngine(load_rules(tmp_path / "rules"), DecoderSet.load(tmp_path / "dec"))


def ssh(ip: str, sec: int) -> str:
    return f"Dec  5 14:10:{sec:02d} host sshd[1]: Invalid user admin from {ip} port 22"


def test_decoder_fields(engine):
    ev = engine.decoders.decode(ssh("1.2.3.4", 0))
    assert ev.decoder == "sshd" and ev.program_name == "sshd"
    assert ev.fields == {"srcuser": "admin", "srcip": "1.2.3.4"}


def test_specific_rule_beats_generic(engine):
    # 1002 da "invalid" kelimesini yakalar ama sshd zinciri (level 0 kök) önce denenir
    assert engine.evaluate(ssh("1.2.3.4", 0)).rule_id == 5710


def test_correlation(tmp_path):
    (tmp_path / "dec").mkdir()
    (tmp_path / "rules").mkdir()
    (tmp_path / "dec" / "d.xml").write_text(DECODERS)
    (tmp_path / "rules" / "r.xml").write_text(RULES)
    eng = RuleEngine(load_rules(tmp_path / "rules"), DecoderSet.load(tmp_path / "dec"),
                     frequency_offset=0)
    ids = [eng.evaluate(ssh("1.2.3.4", s)).rule_id for s in range(5)]
    # 2 önceki olay birikince tetiklenir, sonra sayaç sıfırlanır
    assert ids == [5710, 5710, 5712, 5710, 5710]
    # farklı IP kendi sayacıyla başlar
    assert eng.evaluate(ssh("9.9.9.9", 6)).rule_id == 5710


DIFFERENT_URL_RULES = """
<group name="web,">
  <rule id="31100" level="0"><category>web-log</category><description>web</description></rule>
  <rule id="100110" level="1"><if_sid>31100</if_sid><id>^3</id><description>3xx</description></rule>
  <rule id="100111" level="10" frequency="2" timeframe="60">
    <if_matched_sid>100110</if_matched_sid><same_source_ip /><different_url />
    <description>tarama</description>
  </rule>
</group>
"""


def test_different_url_correlation(tmp_path):
    (tmp_path / "dec").mkdir()
    (tmp_path / "rules").mkdir()
    (tmp_path / "dec" / "d.xml").write_text(DECODERS)
    (tmp_path / "rules" / "r.xml").write_text(DIFFERENT_URL_RULES)
    eng = RuleEngine(load_rules(tmp_path / "rules"), DecoderSet.load(tmp_path / "dec"), frequency_offset=0)

    def req(url, sec):
        return f'10.0.0.1 - - [22/Sep/2025:06:27:{sec:02d} +0000] "GET {url} HTTP/1.1" 302 1 "-" "x"'

    # Aynı URL tekrar tekrar: hiç tetiklenmez (senkronizasyon istemcisi gibi)
    assert [eng.evaluate(req("/sync", s)).rule_id for s in range(4)] == [100110] * 4
    # Farklı bir URL gelince, ondan farklı URL'li geçmiş olaylar (4 × /sync) sayılır → tetiklenir;
    # sonra sayaç sıfırlanır.
    ids = [eng.evaluate(req(f"/p{s}", 10 + s)).rule_id for s in range(3)]
    assert ids == [100111, 100110, 100110]


def test_web_rules(engine):
    line = '10.0.0.1 - - [22/Sep/2025:06:27:06 +0000] "GET /x HTTP/1.1" 404 341 "-" "curl"'
    res = engine.evaluate(line)
    assert res.rule_id == 31101 and res.alerted
    assert res.event.fields["url"] == "/x"
    long = line.replace("/x", "/" + "a" * 300)
    assert engine.evaluate(long).rule_id == 31115  # maxsize aşıldı


def test_unmatched_line(engine):
    res = engine.evaluate("tamamen alakasız bir satır")
    assert res.rule_id is None and not res.alerted
