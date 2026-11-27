import pytest

from rulelens.data.labels import AttackClass, to_class


def test_unlabeled_is_normal():
    assert to_class(None) is AttackClass.NORMAL
    assert to_class([]) is AttackClass.NORMAL


def test_phase_labels_are_ignored():
    assert to_class(["attacker_http", "dirb", "foothold"]) is AttackClass.DIRB
    assert to_class(["escalate", "webshell_cmd"]) is AttackClass.WEBSHELL


def test_merged_classes():
    assert to_class(["traceroute"]) is AttackClass.NETWORK_SCAN
    assert to_class(["dnsteal", "dnsteal-received"]) is AttackClass.DNS_EXFILTRATION


def test_most_dangerous_wins():
    assert to_class(["dirb", "webshell_cmd"]) is AttackClass.WEBSHELL
    assert to_class(["webshell_cmd", "escalated_command"]) is AttackClass.PRIVILEGE_ESCALATION


def test_only_phase_labels_is_excluded():
    # saldırıya ait ama türü belli değil: ne normal ne bir sınıf
    assert to_class(["foothold"]) is None


def test_unknown_label_fails_loudly():
    # yeni senaryoda beklenmedik bir etiket çıkarsa sessizce yutmayalım
    with pytest.raises(ValueError):
        to_class(["crack_passwords"])
