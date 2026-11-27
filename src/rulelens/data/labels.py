"""AIT ham etiketlerini modelin 8 sınıfına çevirir.

Bir satırın birden fazla etiketi olabilir. Sınıf seçerken "en tehlikeli kazanır":
PRIORITY listesinde önce gelen sınıf seçilir.
"""

from __future__ import annotations

from enum import IntEnum


class AttackClass(IntEnum):
    NORMAL = 0
    DIRB = 1
    WPSCAN = 2
    DNS_SCAN = 3
    NETWORK_SCAN = 4
    WEBSHELL = 5
    PRIVILEGE_ESCALATION = 6
    DNS_EXFILTRATION = 7


# AIT etiketi → sınıf
LABEL_TO_CLASS: dict[str, AttackClass] = {
    "dirb": AttackClass.DIRB,
    "wpscan": AttackClass.WPSCAN,
    "dns_scan": AttackClass.DNS_SCAN,
    "service_scan": AttackClass.NETWORK_SCAN,
    "network_scan": AttackClass.NETWORK_SCAN,
    "traceroute": AttackClass.NETWORK_SCAN,
    "webshell_upload": AttackClass.WEBSHELL,
    "webshell_cmd": AttackClass.WEBSHELL,
    "attacker_change_user": AttackClass.PRIVILEGE_ESCALATION,
    "escalated_command": AttackClass.PRIVILEGE_ESCALATION,
    "escalated_sudo_command": AttackClass.PRIVILEGE_ESCALATION,
    "escalated_sudo_session": AttackClass.PRIVILEGE_ESCALATION,
    "dnsteal": AttackClass.DNS_EXFILTRATION,
    "dnsteal-received": AttackClass.DNS_EXFILTRATION,
    "dnsteal-dropped": AttackClass.DNS_EXFILTRATION,
    "exfiltration-service": AttackClass.DNS_EXFILTRATION,
}

# Saldırı türü değil, sadece saldırının aşamasını söyleyen genel etiketler.
# Tek başına bir sınıf belirlemezler.
PHASE_LABELS = {"foothold", "attacker_http", "escalate", "attacker"}

# En tehlikeliden en aza
PRIORITY = [
    AttackClass.PRIVILEGE_ESCALATION,
    AttackClass.WEBSHELL,
    AttackClass.DNS_EXFILTRATION,
    AttackClass.WPSCAN,
    AttackClass.DIRB,
    AttackClass.DNS_SCAN,
    AttackClass.NETWORK_SCAN,
]


def to_class(labels: list[str] | None) -> AttackClass | None:
    """Bir satırın AIT etiketlerinden sınıfını bulur.

    Etiket yoksa → NORMAL.
    Etiketleri var ama hiçbiri bir sınıfa karşılık gelmiyorsa → None
    (saldırıya ait ama türü belirsiz; veri setine alınmaz, normal de sayılmaz).
    """
    if not labels:
        return AttackClass.NORMAL
    unknown = set(labels) - LABEL_TO_CLASS.keys() - PHASE_LABELS
    if unknown:
        raise ValueError(f"Tanımsız AIT etiketi: {sorted(unknown)}")
    classes = {LABEL_TO_CLASS[label] for label in labels if label in LABEL_TO_CLASS}
    for cls in PRIORITY:
        if cls in classes:
            return cls
    return None
