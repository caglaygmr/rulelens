from rulelens.analyzer import Analysis, RuleStats, classify, static_checks
from rulelens.engine.decoders import Decoder, DecoderSet
from rulelens.rules.parser import Condition, Rule


def rule(rid, level=5, parents=(), decoded_as=None, match=None, groups=()):
    conds = [Condition("match", match)] if match else []
    return Rule(rid, level, f"kural {rid}", "t.xml", groups=list(groups), if_sid=list(parents),
                decoded_as=decoded_as, conditions=conds)


def test_static_checks():
    rules = {
        1: rule(1, 0, decoded_as="sshd"),
        2: rule(2, parents=[1], match="a"),
        3: rule(3, parents=[1], match="a"),        # 2 ile birebir aynı
        4: rule(4, parents=[99], match="b"),       # ebeveyn yok
        5: rule(5, 0, decoded_as="olmayan"),
    }
    decoders = DecoderSet([Decoder("sshd")])
    s = static_checks(rules, decoders)
    assert s["orphan"] == [(4, [99])]
    assert s["missing_decoder"] == [(5, "olmayan")]
    assert s["duplicate"] == [[2, 3]]


def test_classify_noisy_shadowed_never_useful():
    rules = {
        1: rule(1, 0, decoded_as="sshd"),
        2: rule(2, parents=[1], match="gürültü"),
        3: rule(3, parents=[1], match="gölge"),
        4: rule(4, parents=[1], match="hiç"),
        5: rule(5, parents=[1], match="iyi"),
    }
    stats = {
        1: RuleStats(path_hits=200, final_hits=0),
        2: RuleStats(normal_alerts=50, attack_alerts=1, path_hits=51, final_hits=51),
        3: RuleStats(),
        5: RuleStats(attack_alerts=40, normal_alerts=1, path_hits=41, final_hits=41),
    }
    stats[3].shadowed_by[2] = 7
    a = Analysis(rules, stats, normal_days=10, lines={}, decoders_seen={"sshd"}, static={})
    c = classify(a)
    assert [x[0] for x in c["noisy"]] == [2]
    assert [x[0] for x in c["shadowed"]] == [3]
    assert c["never"] == [(4, False)]
    assert [x[0] for x in c["useful"]] == [5]
