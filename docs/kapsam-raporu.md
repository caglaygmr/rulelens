# Wazuh Kapsam Raporu: Hangi Saldırılar Görünmez Kalıyor?

> `uv run python -m rulelens.coverage` ile otomatik üretilir. Veri: [CAM-LDS](https://zenodo.org/records/18861762) (AIT, 2026), 869 etiketli saldırı adımı, 97 MITRE ATT&CK tekniği.

## Özet

- Hedef sistemde iz bırakan **637** saldırı adımının yalnızca **46 tanesinde (%7)** Wazuh level ≥ 7 bir host alarmı üretti.
- **296 adımda** saldırı, Wazuh'un zaten okuduğu bir log dosyasına iz bıraktı ama **hiçbir kural tetiklenmedi**. 117 adımda ise sadece düşük seviyeli (3–6), dikkat çekmeyecek alarmlar çıktı.
- Hedefte iz bırakan **95 teknikten 88 tanesi** hiçbir adımda level ≥ 7 alarm almadı.
- **178 adımın** izleri yalnızca Wazuh'un hiç görmediği yerlerde kaldı (toplama açığı): saldırıdan etkilenen 8 makinenin yalnızca 2 tanesinde Wazuh ajanı var.
- **54 adımda** Wazuh ajanının kuyruğu doldu (kural 203/202): yoğun saldırı sırasında olaylar **hiç işlenmeden kayboldu**.

## Bu neden önemli? RuleLens neden gerekli?

Bir SIEM'in değeri, saldırıyı **gördüğü** anda değil, **alarm verdiği** anda ortaya çıkar. Bu ölçümde saldırıların büyük çoğunluğu log bırakıyor ve logların önemli kısmı zaten Wazuh'a ulaşıyor, ama kural seti bunları anlamlı bir alarma çeviremiyor. Sorun verinin eksikliği değil, **kuralların eksikliği**.

Bu açığı elle kapatmak zor:

- Varsayılan Wazuh kural setinde yüzlerce kural var ve hangisinin hangi tekniği kapsadığını gösteren bir harita yok.
- Kaçırılan bir saldırıyı fark etmek için önce o saldırının yaşanmış olması ve birinin loglara geriye dönük bakması gerekiyor.
- Yeni kural yazmak, gürültüyü artırma riski taşıyor. Zaten yoğun saldırıda ajanın kuyruğu dolup olaylar kayboluyor.

RuleLens bu süreci otomatikleştirmeyi hedefliyor: Kural setini Wazuh kurmadan çalıştırıp (eşleştirme motoru, gerçek Wazuh ile ~%89 uyumlu), kaçırılan saldırı adımlarını bulup, ML ile riskli olanları ayırarak **bu açıkları kapatacak Wazuh kurallarını önermek**.

## Yöntem

Her saldırı adımı, hedef sistemlerde bıraktığı loglar ve aynı zaman aralığında Wazuh'un ürettiği alert'lerle birlikte incelendi. Sınıflar:

| Sınıf | Tanım |
|---|---|
| Yakalandı | Wazuh host alert'i, level ≥ 7 |
| Zayıf alarm | Host alert'i var ama en yüksek level 3–6 (çoğu ortamda kimse bakmaz) |
| Kural açığı | Wazuh ajanı olan bir makinede, Wazuh'un okuduğu bir kaynakta log var; alarm yok |
| Toplama açığı | Loglar yalnızca ajanı olmayan makinelerde ya da Wazuh'un okumadığı dosyalarda |
| Host izi yok | Adım hedef sistemde log bırakmamış (ağ tarafının işi) |

Host alert'i sayılmayanlar: Suricata (ağ IDS) kaynaklı alert'ler ve Wazuh'un kendi iç uyarıları (ör. 203 "Agent event queue is full"). Ajan kurulu makineler alert'lerdeki `agent.name` alanından (`inetfw`, `videoserver`, `wazuh`), okunan kaynaklar `location` alanından çıkarıldı: `access.log`, `error.log`, `auth.log`, `audit.log`, `syslog`, `messages`, `daemon.log`, `kern.log`, `cron.log`.

## Genel sonuç

| | Yakalandı | Zayıf alarm | Kural açığı | Toplama açığı | Host izi yok |
|---|---|---|---|---|---|
| **869 adım** | 46 (%5) | 117 (%13) | 296 (%34) | 178 (%20) | 232 (%27) |

## Taktiklere göre

| Taktik | Adım | Yakalandı | Zayıf alarm | Kural açığı | Toplama açığı | Host izi yok |
|---|---|---|---|---|---|---|
| Reconnaissance | 75 | 36 | 0 | 19 | 20 | 0 |
| Initial Access | 37 | 0 | 1 | 26 | 6 | 4 |
| Execution | 230 | 0 | 1 | 81 | 31 | 117 |
| Persistence | 39 | 4 | 3 | 13 | 11 | 8 |
| Privilege Escalation | 36 | 0 | 7 | 16 | 6 | 7 |
| Defense Evasion | 76 | 3 | 27 | 30 | 13 | 3 |
| Credential Access | 33 | 0 | 12 | 11 | 9 | 1 |
| Discovery | 188 | 0 | 63 | 51 | 25 | 49 |
| Lateral Movement | 17 | 0 | 3 | 2 | 6 | 6 |
| Collection | 27 | 0 | 0 | 10 | 17 | 0 |
| Command and Control | 73 | 3 | 0 | 35 | 3 | 32 |
| Exfiltration | 2 | 0 | 0 | 2 | 0 | 0 |
| Impact | 36 | 0 | 0 | 0 | 31 | 5 |

## Hiç yakalanmayan teknikler (88)

Hedefte iz bırakıp hiçbir adımda level ≥ 7 alarm almayan teknikler. Önce **kural açığı** olanlar: log Wazuh'a ulaşıyor, yani doğru bir kuralla yakalanabilirler.

| Teknik | Ad | Taktik | Adım | Zayıf alarm | Kural açığı | Toplama açığı | Host izi yok |
|---|---|---|---|---|---|---|---|
| [T1059](https://attack.mitre.org/techniques/T1059/) | Command and Scripting Interpreter | Execution | 180 | 0 | 67 | 16 | 97 |
| [T1033](https://attack.mitre.org/techniques/T1033/) | System Owner/User Discovery | Discovery | 84 | 36 | 17 | 1 | 30 |
| [T1120](https://attack.mitre.org/techniques/T1120/) | Peripheral Device Discovery | Discovery | 36 | 24 | 10 | 0 | 2 |
| [T1003.008](https://attack.mitre.org/techniques/T1003/008/) | OS Credential Dumping: /etc/passwd and /etc/shadow | Credential Access | 29 | 12 | 10 | 6 | 1 |
| [T1201](https://attack.mitre.org/techniques/T1201/) | Password Policy Discover | Discovery | 22 | 18 | 4 | 0 | 0 |
| [T1057](https://attack.mitre.org/techniques/T1057/) | Process Discovery | Discovery | 22 | 18 | 3 | 1 | 0 |
| [T1083](https://attack.mitre.org/techniques/T1083/) | File and Directory Discovery | Discovery | 23 | 18 | 3 | 2 | 0 |
| [T1016](https://attack.mitre.org/techniques/T1016/) | System Network Configuration Discovery | Discovery | 21 | 18 | 2 | 1 | 0 |
| [T1049](https://attack.mitre.org/techniques/T1049/) | System Network Connections Discovery | Discovery | 20 | 18 | 2 | 0 | 0 |
| [T1082](https://attack.mitre.org/techniques/T1082/) | System Information Discovery | Discovery | 25 | 19 | 0 | 5 | 1 |
| [T1007](https://attack.mitre.org/techniques/T1007/) | System Service Discovery | Discovery | 20 | 18 | 0 | 0 | 2 |
| [T1059.006](https://attack.mitre.org/techniques/T1059/006/) | Command and Scripting Interpreter: Python | Initial Access | 18 | 0 | 18 | 0 | 0 |
| [T1069](https://attack.mitre.org/techniques/T1069/) | Permission Groups Discovery | Discovery | 18 | 18 | 0 | 0 | 0 |
| [T1087](https://attack.mitre.org/techniques/T1087/) | Account Discovery | Discovery | 18 | 18 | 0 | 0 | 0 |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | Initial Access | 19 | 0 | 18 | 1 | 0 |
| [T1497.001](https://attack.mitre.org/techniques/T1497/001/) | Virtualization/Sandbox Evasion: System Checks | Defense Evasion | 18 | 18 | 0 | 0 | 0 |
| [T1518](https://attack.mitre.org/techniques/T1518/) | Software Discovery | Discovery | 18 | 18 | 0 | 0 | 0 |
| [T1592.002](https://attack.mitre.org/techniques/T1592/002/) | Gather Victim Host Information: Software | Reconnaissance | 19 | 0 | 18 | 1 | 0 |
| [T1595](https://attack.mitre.org/techniques/T1595/) | Active Scanning | Reconnaissance | 18 | 0 | 18 | 0 | 0 |
| [T1614](https://attack.mitre.org/techniques/T1614/) | System Location Discovery | Discovery | 18 | 18 | 0 | 0 | 0 |
| [T1615](https://attack.mitre.org/techniques/T1615/) | Group Policy Discovery | Discovery | 18 | 18 | 0 | 0 | 0 |
| [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | Indicator Removal: File Deletion | Defense Evasion | 15 | 3 | 12 | 0 | 0 |
| [T1219](https://attack.mitre.org/techniques/T1219/) | Remote Access Software | Command and Control | 30 | 0 | 13 | 2 | 15 |
| [T1546](https://attack.mitre.org/techniques/T1546/) | Event Triggered Execution | Privilege Escalation | 19 | 3 | 9 | 1 | 6 |
| [T1078.003](https://attack.mitre.org/techniques/T1078/003/) | Valid Accounts: Local Accounts | Privilege Escalation | 21 | 5 | 5 | 10 | 1 |
| [T1098.004](https://attack.mitre.org/techniques/T1098/004/) | Account Manipulation: SSH Authorized Keys | Command and Control | 9 | 0 | 8 | 0 | 1 |
| [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation | 8 | 4 | 4 | 0 | 0 |
| [T1556.003](https://attack.mitre.org/techniques/T1556/003/) | Modify Authentication Process: Pluggable Authentication Modules | Command and Control | 9 | 0 | 8 | 0 | 1 |
| [T1018](https://attack.mitre.org/techniques/T1018/) | Remote System Discovery | Discovery | 12 | 2 | 4 | 6 | 0 |
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | Discovery | 6 | 2 | 4 | 0 | 0 |
| [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Scheduled Task/Job: Cron | Persistence | 15 | 0 | 6 | 6 | 3 |
| [T1056.001](https://attack.mitre.org/techniques/T1056/001/) | Input Capture: Keylogging | Persistence | 10 | 0 | 6 | 2 | 2 |
| [T1056.004](https://attack.mitre.org/techniques/T1056/004/) | Input Capture: Credential API Hooking | Persistence | 9 | 0 | 6 | 1 | 2 |
| [T1041](https://attack.mitre.org/techniques/T1041/) | Exfiltration Over C2 Channel | Credential Access | 5 | 0 | 5 | 0 | 0 |
| [T1059.004](https://attack.mitre.org/techniques/T1059/004/) | Command and Scripting Interpreter: Unix Shell | Execution | 36 | 1 | 4 | 16 | 15 |
| [T1115](https://attack.mitre.org/techniques/T1115/) | Clipboard Data | Collection | 12 | 0 | 5 | 5 | 2 |
| [T1124](https://attack.mitre.org/techniques/T1124/) | System Time Discovery | Discovery | 18 | 0 | 5 | 0 | 13 |
| [T1222.002](https://attack.mitre.org/techniques/T1222/002/) | File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification | Defense Evasion | 14 | 0 | 5 | 6 | 3 |
| [T1566.004](https://attack.mitre.org/techniques/T1566/004/) | Phishing: Spearphishing Voice | Execution | 10 | 0 | 5 | 0 | 5 |
| [T1078.002](https://attack.mitre.org/techniques/T1078/002/) | Valid Accounts: Local Accounts | Initial Access | 6 | 0 | 4 | 2 | 0 |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Brute Force: Password Guessing | Initial Access | 4 | 0 | 4 | 0 | 0 |
| [T1133](https://attack.mitre.org/techniques/T1133/) | External Remote Services | Initial Access | 4 | 0 | 4 | 0 | 0 |
| [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | User Execution: Malicious Link | Initial Access | 8 | 0 | 4 | 0 | 4 |
| [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | User Execution: Malicious File | Command and Control | 4 | 0 | 4 | 0 | 0 |
| [T1053](https://attack.mitre.org/techniques/T1053/) |  | Execution | 6 | 0 | 3 | 0 | 3 |
| [T1068](https://attack.mitre.org/techniques/T1068/) | Exploitation for Privilege Escalation | Privilege Escalation | 3 | 0 | 3 | 0 | 0 |
| [T1176](https://attack.mitre.org/techniques/T1176/) | Browser Extensions | Persistence | 6 | 0 | 3 | 1 | 2 |
| [T1205.001](https://attack.mitre.org/techniques/T1205/001/) | Traffic Signaling: Port Knocking | Defense Evasion | 3 | 3 | 0 | 0 | 0 |
| [T1003](https://attack.mitre.org/techniques/T1003/) | OS Credential Dumping | Credential Access | 2 | 0 | 2 | 0 | 0 |
| [T1005](https://attack.mitre.org/techniques/T1005/) | Data from Local System | Collection | 2 | 0 | 2 | 0 | 0 |
| [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Masquerading: Match Legitimate Name or Location | Defense Evasion | 4 | 2 | 0 | 2 | 0 |
| [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Application Layer Protocol: Web Protocols | Command and Control | 10 | 1 | 1 | 1 | 7 |
| [T1072](https://attack.mitre.org/techniques/T1072/) | Software Deployment Tools | Execution | 7 | 0 | 2 | 3 | 2 |
| [T1074.001](https://attack.mitre.org/techniques/T1074/001/) | Data Staged: Local Data Staging | Collection | 2 | 0 | 2 | 0 | 0 |
| [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Archive Collected Data: Archive via Utility | Collection | 2 | 0 | 2 | 0 | 0 |
| [T1564.001](https://attack.mitre.org/techniques/T1564/001/) | Hide Artifacts: Hidden Files and Directories | Defense Evasion | 8 | 0 | 2 | 4 | 2 |
| [T1599](https://attack.mitre.org/techniques/T1599/) | Network Boundary Bridging | Defense Evasion | 2 | 1 | 1 | 0 | 0 |
| [T1010](https://attack.mitre.org/techniques/T1010/) | Application Window Discovery | Discovery | 4 | 0 | 1 | 3 | 0 |
| [T1014](https://attack.mitre.org/techniques/T1014/) | Rootkit | Persistence | 1 | 0 | 1 | 0 | 0 |
| [T1021](https://attack.mitre.org/techniques/T1021/) |  | Lateral Movement | 1 | 1 | 0 | 0 | 0 |
| [T1021.004](https://attack.mitre.org/techniques/T1021/004/) | Remote Services: SSH | Lateral Movement | 1 | 1 | 0 | 0 | 0 |
| [T1040](https://attack.mitre.org/techniques/T1040/) | Network Sniffing | Credential Access | 5 | 0 | 1 | 3 | 1 |
| [T1070.003](https://attack.mitre.org/techniques/T1070/003/) | Indicator Removal: Clear Command History | Defense Evasion | 4 | 0 | 1 | 3 | 0 |
| [T1210](https://attack.mitre.org/techniques/T1210/) |  | Defense Evasion | 1 | 0 | 1 | 0 | 0 |
| [T1525](https://attack.mitre.org/techniques/T1525/) |  | Defense Evasion | 1 | 0 | 1 | 0 | 0 |
| [T1528](https://attack.mitre.org/techniques/T1528/) | Steal Application Access Token | Credential Access | 1 | 0 | 1 | 0 | 0 |
| [T1550.001](https://attack.mitre.org/techniques/T1550/001/) | Use Alternate Authentication Material: Application Access Token | Defense Evasion | 1 | 0 | 1 | 0 | 0 |
| [T1564](https://attack.mitre.org/techniques/T1564/) | Hide Artifacts | Persistence | 1 | 0 | 1 | 0 | 0 |
| [T1569](https://attack.mitre.org/techniques/T1569/) | System Services | Persistence | 1 | 0 | 1 | 0 | 0 |
| [T1573.001](https://attack.mitre.org/techniques/T1573/001/) | Encrypted Channel: Symmetric Cryptography | Command and Control | 2 | 0 | 1 | 0 | 1 |
| [T1574](https://attack.mitre.org/techniques/T1574/) | Hijack Execution Flow | Persistence | 6 | 0 | 1 | 3 | 2 |
| [T1589.002](https://attack.mitre.org/techniques/T1589/002/) | Gather Victim Identity Information: Email Addresses | Reconnaissance | 1 | 0 | 1 | 0 | 0 |
| [T1610](https://attack.mitre.org/techniques/T1610/) |  | Defense Evasion | 1 | 0 | 1 | 0 | 0 |
| [T1021.005](https://attack.mitre.org/techniques/T1021/005/) | Remote Services: VNC | Lateral Movement | 10 | 0 | 0 | 4 | 6 |
| [T1039](https://attack.mitre.org/techniques/T1039/) | Data from Network Shared Drive | Collection | 6 | 0 | 0 | 6 | 0 |
| [T1080](https://attack.mitre.org/techniques/T1080/) | Taint Shared Content | Lateral Movement | 2 | 0 | 0 | 1 | 1 |
| [T1087.001](https://attack.mitre.org/techniques/T1087/001/) | Account Discovery: Local Account | Discovery | 6 | 0 | 0 | 6 | 0 |
| [T1095](https://attack.mitre.org/techniques/T1095/) |  | Initial Access | 1 | 0 | 0 | 1 | 0 |
| [T1213](https://attack.mitre.org/techniques/T1213/) | Data from Information Repositories | Collection | 6 | 0 | 0 | 6 | 0 |
| [T1485](https://attack.mitre.org/techniques/T1485/) | Data Destruction | Impact | 6 | 0 | 0 | 6 | 0 |
| [T1486](https://attack.mitre.org/techniques/T1486/) | Data Encrypted for Impact | Impact | 12 | 0 | 0 | 12 | 0 |
| [T1489](https://attack.mitre.org/techniques/T1489/) | Service Stop | Impact | 6 | 0 | 0 | 6 | 0 |
| [T1490](https://attack.mitre.org/techniques/T1490/) | Inhibit System Recovery | Impact | 6 | 0 | 0 | 6 | 0 |
| [T1531](https://attack.mitre.org/techniques/T1531/) | Account Access Removal | Impact | 6 | 0 | 0 | 1 | 5 |
| [T1565.001](https://attack.mitre.org/techniques/T1565/001/) | Data Manipulation: Stored Data Manipulation | Impact | 6 | 0 | 0 | 6 | 0 |
| [T1574.008](https://attack.mitre.org/techniques/T1574/008/) | Hijack Execution Flow: Path Interception by Search Order Hijacking | Persistence | 4 | 0 | 0 | 2 | 2 |
| [T1590.002](https://attack.mitre.org/techniques/T1590/002/) | Gather Victim Network Information: DNS | Reconnaissance | 19 | 0 | 0 | 19 | 0 |
| [T1591](https://attack.mitre.org/techniques/T1591/) | Gather Victim Org Information | Reconnaissance | 19 | 0 | 0 | 19 | 0 |

## En az bir kez yakalanan teknikler (7)

| Teknik | Ad | Yakalanan / izi görünen adım |
|---|---|---|
| T1595.002 | Active Scanning: Vulnerability Scanning | 18 / 18 |
| T1595.003 | Active Scanning: Wordlist Scanning | 18 / 18 |
| T1547 | Boot or Logon Autostart Execution | 3 / 4 |
| T1136.001 | Create Account: Local Account | 6 / 9 |
| T1218 | System Binary Proxy Execution | 3 / 9 |
| T1543.002 | Create or Modify System Process: Systemd Service | 1 / 7 |
| T1105 | Ingress Tool Transfer | 3 / 49 |

## Toplama açığı: Wazuh'un görmediği yerler

Saldırıdan etkilenen makinelerden **6 tanesinde Wazuh ajanı yok**: `adminpc`, `client`, `corpdns`, `docker`, `linuxshare`, `reposerver`. Bu makinelerdeki izler kural yazılarak değil, ajan kurularak görünür hale gelir.

| Ajansız makine | Yalnızca orada iz bırakan adım |
|---|---|
| `linuxshare` | 66 |
| `reposerver` | 59 |
| `client` | 45 |
| `corpdns` | 19 |
| `docker` | 5 |

## Olay kaybı

54 adımda Wazuh ajanı "event queue is full" uyarısı verdi. Örneğin Nikto taraması sırasında ~195 bin web isteği Wazuh tarafından hiç işlenmedi (bkz. [not 06](notlar/06-eslestirme-motoru.md)). Bir saldırgan önce gürültülü bir tarama yapıp asıl saldırıyı o sırada gizleyebilir.

Kuyruğun dolduğu adımların hiçbiri "kural açığı" olarak sınıflanmadı; yani kural açığı sonuçları olay kaybından etkilenmiyor.

## Sınırlamalar

- Sonuçlar CAM-LDS test ortamındaki **Wazuh kurulumuna** aittir (kural seti sürümü, auditd kuralları ve hangi dosyaların izlendiği). Farklı bir kurulumda oranlar değişir; ama yöntem aynı kalır.
- Bir adımın alert'leri, adımın zaman aralığına göre eşleştirildi. Aynı anda gerçekleşen başka bir olay yanlışlıkla bir adıma yazılmış olabilir. Bu durum sonucu **iyimser** yönde etkiler.
- CAM-LDS'te normal kullanıcı trafiği yok; bu rapor yanlış alarmları (false positive) ölçmez. Onun için AIT-LDS kullanılıyor.
- Teknik etiketleri saldırı aracının (AttackMate) beyanıdır; bir adım birden çok tekniğe sayılabilir.
