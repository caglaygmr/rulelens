# Wazuh Kural Analizi: Gürültü, Ölü ve Çakışan Kurallar

> `uv run python -m rulelens.analyzer` ile otomatik üretilir. Kural seti: Wazuh v4.9.2, 303 kural (syslog, PAM, SSH, sudo/su, web, Apache, WordPress).

## Özet

- **Gürültülü:** 1 kural normal trafikte günde ≥ 1 alarm üretiyor ve alarmlarının en az yarısı saldırıyla ilgisiz.
- **Gölgelenen:** 3 kuralın koşulları loglara uyduğu halde, aynı ebeveyn altında önce denenen bir kardeş kural **bu veride her seferinde kazandı**.
- **Hiç tetiklenmeyen:** İlgili log türü verimizde olduğu halde 154 kural hiç eşleşmedi (122 tanesinin ebeveyni çalışıyor; yani sorun kuralın kendi koşulunda).
- **İşini iyi yapan:** 9 kural alarmlarının ≥ %90'ını saldırı satırlarında veriyor.

## Veri

- **AIT-LDS** (8 senaryo, satır bazında etiketli): 28,437 normal, 1,717,500 saldırı satırı; normal trafik toplam ~24.9 gün.
- **CAM-LDS** (saldırı adımları): 608,457 satır.

| Kaynak | Log | Etiket | Satır |
|---|---|---|---|
| AIT | `access.log` | normal | 25,518 |
| AIT | `access.log` | saldırı | 1,711,907 |
| AIT | `auth.log` | normal | 2,915 |
| AIT | `auth.log` | saldırı | 94 |
| AIT | `error.log` | normal | 4 |
| AIT | `error.log` | saldırı | 5,499 |
| CAM | `access.log` | saldırı | 373,483 |
| CAM | `auth.log` | saldırı | 964 |
| CAM | `daemon.log` | saldırı | 1,639 |
| CAM | `error.log` | saldırı | 24,673 |
| CAM | `messages` | saldırı | 1,412 |
| CAM | `syslog` | saldırı | 206,286 |

Bir satırın alarmı, motorun o satır için seçtiği **son kurala** yazılır (Wazuh'ta olduğu gibi), alarm eşiği level ≥ 3. Motor gerçek Wazuh ile ~%89 uyumludur ([not 04](notlar/04-eslestirme-motoru.md)).

## 1. Gürültülü kurallar

Normal kullanıcı trafiğinde sık alarm verip saldırıyı ayırt edemeyen kurallar. Bunlar analisti yorar (alert fatigue) ve gerçek alarmları gömer. Çözüm genelde kuralı silmek değil; **koşulu daraltmak** (ör. bilinen iyi kaynakları hariç tutmak) ya da **seviyesini düşürmek**.

| Kural | Level | Açıklama | Normal alarm/gün | Normal | Saldırı | Kesinlik |
|---|---|---|---|---|---|---|
| 31530 | 3 | POST request received. | 7.3 | 181 | 37 | %17 |

## 2. Gölgelenen (çakışan) kurallar

Wazuh kardeş kuralları sırayla dener ve ilk eşleşeni seçer. Aşağıdaki kuralların koşulları log satırlarına uyduğu halde bu veride her seferinde bir kardeşe kaybettiler. İki durum var:

- **Gerçek çakışma:** İki kural aynı şeyi arıyorsa (ör. iki ayrı "SQL injection" kuralı), kaybeden kural fiilen ölüdür. Birleştirilmeli ya da koşulu ayrıştırılmalı.
- **Veri kaynaklı:** Kaybeden kural başka durumlarda kazanabilir (ör. 5716, *var olan* bir kullanıcının yanlış şifresinde seçilir; bu veride tüm denemeler olmayan kullanıcılarla yapılmış).

| Kural | Level | Açıklama | Kazanan kardeş | Kaybettiği satır |
|---|---|---|---|---|
| 31550 | 6 | Anomaly URL query (attempting to pass null te | 31104 (L6) Common web attack. | 390 |
| 5716 | 5 | sshd: authentication failed. | 5710 (L5) sshd: Attempt to login using a non- | 21 |
| 31171 | 6 | SQL injection attempt. | 31103 (L7) SQL injection attempt. | 15 |

## 3. Hiç tetiklenmeyen kurallar

İlgili log türü (decoder) verimizde bol olduğu halde bir kez bile eşleşmeyen kurallar. Bu, kuralın **yanlış olduğu** anlamına gelmez: koruduğu saldırı bu veride hiç yaşanmamış olabilir. Ama ebeveyni çalıştığı halde hiç eşleşmeyen bir kural, ya çok nadir bir durumu ya da artık değişmiş bir log biçimini hedefliyordur; gözden geçirilmeye değer.

| Kural | Level | Açıklama | Dosya | Ebeveyni çalışıyor mu? |
|---|---|---|---|---|
| 31168 | 15 | Shellshock attack detected | `0245-web_rules.xml` | evet |
| 31169 | 15 | Shellshock attack detected | `0245-web_rules.xml` | evet |
| 5707 | 14 | sshd: OpenSSH challenge-response exploit. | `0095-sshd_rules.xml` | evet |
| 31115 | 13 | browsers. Possible attack. | `0245-web_rules.xml` | evet |
| 5108 | 12 | Availability of the system is in risk. | `0020-syslog_rules.xml` | evet |
| 30304 | 12 | Apache: Segmentation fault. | `0250-apache_rules.xml` | evet |
| 5132 | 11 | Unsigned kernel module was loaded | `0020-syslog_rules.xml` | evet |
| 5133 | 11 | Signed but untrusted kernel module was loaded | `0020-syslog_rules.xml` | evet |
| 5720 | 10 | sshd: Multiple authentication failures. | `0095-sshd_rules.xml` | evet |
| 5763 | 10 | sshd: brute force trying to get access to the system. A | `0095-sshd_rules.xml` | evet |
| 31152 | 10 | source ip. | `0245-web_rules.xml` | evet |
| 31162 | 10 | Multiple web server 500 error code (Internal Error). | `0245-web_rules.xml` | evet |
| 30317 | 10 | Apache: Invalid URI, file name too long. | `0250-apache_rules.xml` | evet |
| 5103 | 9 | Ping of death attack. | `0020-syslog_rules.xml` | evet |
| 2833 | 8 | Root's crontab entry changed. | `0020-syslog_rules.xml` | evet |
| 5701 | 8 | sshd: Possible attack on the ssh server (or version gat | `0095-sshd_rules.xml` | evet |
| 5758 | 8 | Maximum authentication attempts exceeded. | `0095-sshd_rules.xml` | evet |
| 5113 | 7 | System is shutting down. | `0020-syslog_rules.xml` | evet |
| 5130 | 7 | Monitor ADSL line is down. | `0020-syslog_rules.xml` | evet |
| 5135 | 7 | RAID disk failure | `0020-syslog_rules.xml` | evet |
| 5138 | 7 | General SATA disk failure | `0020-syslog_rules.xml` | evet |
| 5139 | 7 | General device failure | `0020-syslog_rules.xml` | evet |
| 5713 | 6 | sshd: Corrupted bytes on SSHD. | `0095-sshd_rules.xml` | evet |
| 5731 | 6 | sshd: SSH Scanning. | `0095-sshd_rules.xml` | evet |
| 5747 | 6 | sshd: bad client public DH value | `0095-sshd_rules.xml` | evet |
| 5748 | 6 | sshd: corrupted MAC on input | `0095-sshd_rules.xml` | evet |
| 31106 | 6 | A web attack returned code 200 (success). | `0245-web_rules.xml` | evet |
| 31109 | 6 | MSSQL Injection attempt (/ur.php, urchin.js) | `0245-web_rules.xml` | evet |
| 31164 | 6 | SQL injection attempt. | `0245-web_rules.xml` | evet |
| 31165 | 6 | SQL injection attempt. | `0245-web_rules.xml` | evet |
| 31166 | 6 | Shellshock attack attempt | `0245-web_rules.xml` | evet |
| 31167 | 6 | Shellshock attack attempt | `0245-web_rules.xml` | evet |
| 31170 | 6 | SQL injection attempt. | `0245-web_rules.xml` | evet |
| 30307 | 6 | Apache: Client sent malformed Host header. Possible Cod | `0250-apache_rules.xml` | evet |
| 31501 | 6 | WordPress Comment Spam (coming from a fake search engin | `0270-web_appsec_rules.xml` | evet |
| 31502 | 6 | TimThumb vulnerability exploit attempt. | `0270-web_appsec_rules.xml` | evet |
| 31503 | 6 | osCommerce login.php bypass attempt. | `0270-web_appsec_rules.xml` | evet |
| 31504 | 6 | osCommerce file manager login.php bypass attempt. | `0270-web_appsec_rules.xml` | evet |
| 31505 | 6 | TimThumb backdoor access attempt. | `0270-web_appsec_rules.xml` | evet |
| 31506 | 6 | Cart.php directory transversal attempt. | `0270-web_appsec_rules.xml` | evet |
| 31507 | 6 | MSSQL Injection attempt (ur.php, urchin.js). | `0270-web_appsec_rules.xml` | evet |
| 31508 | 6 | Blacklisted user agent (known malicious user agent). | `0270-web_appsec_rules.xml` | evet |
| 31512 | 6 | Uploadify vulnerability exploit attempt. | `0270-web_appsec_rules.xml` | evet |
| 31513 | 6 | BBS delete.php exploit attempt. | `0270-web_appsec_rules.xml` | evet |
| 31514 | 6 | Simple shell.php command execution. | `0270-web_appsec_rules.xml` | evet |
| 31515 | 6 | PHPMyAdmin scans (looking for setup.php). | `0270-web_appsec_rules.xml` | evet |
| 5301 | 5 | User missed the password to change UID (user id). | `0020-syslog_rules.xml` | evet |
| 5401 | 5 | Failed attempt to run sudo. | `0020-syslog_rules.xml` | evet |
| 5405 | 5 | Unauthorized user attempted to use sudo. | `0020-syslog_rules.xml` | evet |
| 5406 | 5 | Command not allowed. | `0020-syslog_rules.xml` | evet |
| 5702 | 5 | sshd: Reverse lookup error (bad ISP or attack). | `0095-sshd_rules.xml` | evet |
| 5718 | 5 | sshd: Attempt to login using a denied user. | `0095-sshd_rules.xml` | evet |
| 5726 | 5 | sshd: Unknown PAM module, PAM misconfiguration. | `0095-sshd_rules.xml` | evet |
| 5737 | 5 | sshd: cannot bind to configured address. | `0095-sshd_rules.xml` | evet |
| 5738 | 5 | sshd: pam_loginuid could not open loginuid. | `0095-sshd_rules.xml` | evet |
| 30308 | 5 | Apache: User authentication failed. | `0250-apache_rules.xml` | evet |
| 30309 | 5 | Apache: Attempt to login using a non-existent user. | `0250-apache_rules.xml` | evet |
| 30318 | 5 | Apache: PHP Notice in Apache log | `0250-apache_rules.xml` | evet |
| 5109 | 4 | Kernel Input/Output error. | `0020-syslog_rules.xml` | evet |
| 5110 | 4 | IRC misconfiguration. | `0020-syslog_rules.xml` | evet |
| 5403 | 4 | First time user executed sudo. | `0020-syslog_rules.xml` | evet |
| 10100 | 4 | First time user logged in. | `0020-syslog_rules.xml` | evet |
| 5704 | 4 | sshd: Timeout while logging in. | `0095-sshd_rules.xml` | evet |
| 5717 | 4 | sshd: configuration error (moduli). | `0095-sshd_rules.xml` | evet |
| 5728 | 4 | sshd: Authentication services were not able to retrieve | `0095-sshd_rules.xml` | evet |
| 5730 | 4 | sshd: SSHD is not accepting connections. | `0095-sshd_rules.xml` | evet |
| 5739 | 4 | sshd: configuration error (AuthorizedKeysCommand) | `0095-sshd_rules.xml` | evet |
| 5740 | 4 | sshd: connection reset by peer | `0095-sshd_rules.xml` | evet |
| 5741 | 4 | sshd: connection refused | `0095-sshd_rules.xml` | evet |
| 5742 | 4 | sshd: connection timed out | `0095-sshd_rules.xml` | evet |
| 5743 | 4 | sshd: no route to host | `0095-sshd_rules.xml` | evet |
| 5744 | 4 | sshd: port forwarding issue | `0095-sshd_rules.xml` | evet |
| 5745 | 4 | sshd: transport endpoint is not connected | `0095-sshd_rules.xml` | evet |
| 5746 | 4 | sshd: get_remote_port failed | `0095-sshd_rules.xml` | evet |
| 5749 | 4 | sshd: bad packet length | `0095-sshd_rules.xml` | evet |
| 5762 | 4 | sshd: connection reset | `0095-sshd_rules.xml` | evet |
| 31121 | 4 | Web server 501 error code (Not Implemented). | `0245-web_rules.xml` | evet |
| 31123 | 4 | Web server 503 error code (Service unavailable). | `0245-web_rules.xml` | evet |
| 5131 | 3 | Monitor ADSL line is up. | `0020-syslog_rules.xml` | evet |
| 5303 | 3 | User successfully changed UID to root. | `0020-syslog_rules.xml` | evet |
| 5755 | 3 | sshd: Authentication refused due to owner/permissions o | `0095-sshd_rules.xml` | evet |
| 31509 | 3 | CMS (WordPress or Joomla) login attempt. | `0270-web_appsec_rules.xml` | evet |
| 5751 | 1 | sshd: No hostkey alg. | `0095-sshd_rules.xml` | evet |
| 5754 | 1 | sshd: failed to create a session. | `0095-sshd_rules.xml` | evet |
| 1009 | 0 | Ignoring known false positives on rule 1002. | `0020-syslog_rules.xml` | evet |
| 5101 | 0 | Informative message from the kernel. | `0020-syslog_rules.xml` | evet |
| 5102 | 0 | Informative message from the kernel. | `0020-syslog_rules.xml` | evet |
| 5105 | 0 | Invalid request to /dev/fd0 (bug on the kernel). | `0020-syslog_rules.xml` | evet |
| 5106 | 0 | NFS incompatibility between Linux and Solaris. | `0020-syslog_rules.xml` | evet |
| 5107 | 0 | NFS incompatibility between Linux and Solaris. | `0020-syslog_rules.xml` | evet |
| 5111 | 0 | Kernel device error. | `0020-syslog_rules.xml` | evet |
| 5112 | 0 | Kernel usbhid probe error (ignored). | `0020-syslog_rules.xml` | evet |
| 2831 | 0 | Wrong crond configuration. | `0020-syslog_rules.xml` | evet |
| 5306 | 0 | A user has attempted to su to an unknown class. | `0020-syslog_rules.xml` | evet |
| 2935 | 0 | Grouping for the mptscrih rules. | `0020-syslog_rules.xml` | evet |
| 2936 | 0 | Grouping for the mptbase rules. | `0020-syslog_rules.xml` | evet |
| 2942 | 0 | Uninteresting gnome error. | `0020-syslog_rules.xml` | evet |
| 5523 | 0 | PAM: Ignoring events with a user or a password. | `0085-pam_rules.xml` | evet |
| 5552 | 0 | PAM and gdm are not playing nicely. | `0085-pam_rules.xml` | evet |
| 5709 | 0 | sshd: Useless SSHD message without an user/ip and conte | `0095-sshd_rules.xml` | evet |
| 5723 | 0 | sshd: key error. | `0095-sshd_rules.xml` | evet |
| 5724 | 0 | sshd: key error. | `0095-sshd_rules.xml` | evet |
| 5725 | 0 | sshd: Host ungracefully disconnected. | `0095-sshd_rules.xml` | evet |
| 5727 | 0 | sshd: Attempt to start sshd when something already boun | `0095-sshd_rules.xml` | evet |
| 5729 | 0 | sshd: Debug message. | `0095-sshd_rules.xml` | evet |
| 5732 | 0 | sshd: Possible port forwarding failure. | `0095-sshd_rules.xml` | evet |
| 5733 | 0 | sshd: User entered incorrect password. | `0095-sshd_rules.xml` | evet |
| 5734 | 0 | sshd: sshd could not load one or more host keys. | `0095-sshd_rules.xml` | evet |
| 5735 | 0 | sshd: Failed write due to one host disappearing. | `0095-sshd_rules.xml` | evet |
| 5736 | 0 | sshd: Connection reset or aborted. | `0095-sshd_rules.xml` | evet |
| 5750 | 0 | sshd: could not negotiate with client. | `0095-sshd_rules.xml` | evet |
| 5756 | 0 | sshd: subsystem request failed. | `0095-sshd_rules.xml` | evet |
| 5757 | 0 | Bad DNS mapping. | `0095-sshd_rules.xml` | evet |
| 31107 | 0 | Ignored URLs for the web attacks | `0245-web_rules.xml` | evet |
| 31141 | 0 | Ignored 499's on nginx. | `0245-web_rules.xml` | evet |
| 30101 | 0 | Apache: Error messages grouped. | `0250-apache_rules.xml` | evet |
| 30102 | 0 | Apache: Warn messages grouped. | `0250-apache_rules.xml` | evet |
| 30103 | 0 | Apache: Notice messages grouped. | `0250-apache_rules.xml` | evet |
| 30401 | 0 | ModSecurity: Warning messages grouped | `0250-apache_rules.xml` | evet |
| 30402 | 0 | ModSecurity: Access denied messages grouped | `0250-apache_rules.xml` | evet |
| 30403 | 0 | ModSecurity: Audit log messages grouped | `0250-apache_rules.xml` | evet |
| 31511 | 0 | Blacklisted user agent (wget). | `0270-web_appsec_rules.xml` | evet |
| 5714 | 14 | sshd: SSH CRC-32 Compensation attack | `0095-sshd_rules.xml` | hayır |
| 2937 | 12 | Possible Disk failure. SCSI controller error. | `0020-syslog_rules.xml` | hayır |
| 2938 | 12 | SCSI RAID ARRAY ERROR, drive failed. | `0020-syslog_rules.xml` | hayır |
| 2939 | 12 | SCSI RAID is now in a degraded status. | `0020-syslog_rules.xml` | hayır |
| 30104 | 12 | Apache: Segmentation fault. | `0250-apache_rules.xml` | hayır |
| 30119 | 12 | ModSecurity: Multiple attempts blocked. | `0250-apache_rules.xml` | hayır |
| 30120 | 12 | Apache: without resources to run. | `0250-apache_rules.xml` | hayır |
| 5404 | 10 | Three failed attempts to run sudo | `0020-syslog_rules.xml` | hayır |
| 5703 | 10 | sshd: Possible breakin attempt (high number of reverse  | `0095-sshd_rules.xml` | hayır |
| 5705 | 10 | sshd: Possible scan or breakin attempt (high number of  | `0095-sshd_rules.xml` | hayır |
| 5719 | 10 | sshd: Multiple access attempts using a denied user. | `0095-sshd_rules.xml` | hayır |
| 31161 | 10 | Multiple web server 501 error code (Not Implemented). | `0245-web_rules.xml` | hayır |
| 31163 | 10 | Multiple web server 503 error code (Service unavailable | `0245-web_rules.xml` | hayır |
| 30116 | 10 | Apache: Multiple Invalid URI requests from same source. | `0250-apache_rules.xml` | hayır |
| 30117 | 10 | Apache: Invalid URI, file name too long. | `0250-apache_rules.xml` | hayır |
| 30310 | 10 | Apache: Multiple authentication failures with invalid u | `0250-apache_rules.xml` | hayır |
| 5302 | 9 | User missed the password to change UID to root. | `0020-syslog_rules.xml` | hayır |
| 30109 | 9 | Apache: Attempt to login using a non-existent user. | `0250-apache_rules.xml` | hayır |
| 31510 | 8 | CMS (WordPress or Joomla) brute force attempt. | `0270-web_appsec_rules.xml` | hayır |
| 30411 | 7 | ModSecurity: Rejected a query | `0250-apache_rules.xml` | hayır |
| 30107 | 6 | Apache: Code Red attack. | `0250-apache_rules.xml` | hayır |
| 30118 | 6 | ModSecurity: Access attempt blocked. | `0250-apache_rules.xml` | hayır |
| 30105 | 5 | Apache: Attempt to access forbidden file or directory. | `0250-apache_rules.xml` | hayır |
| 30106 | 5 | Apache: Attempt to access forbidden directory index. | `0250-apache_rules.xml` | hayır |
| 30108 | 5 | Apache: User authentication failed. | `0250-apache_rules.xml` | hayır |
| 30110 | 5 | Apache: User authentication failed. | `0250-apache_rules.xml` | hayır |
| 30115 | 5 | Apache: Invalid URI (bad client request). | `0250-apache_rules.xml` | hayır |
| 5305 | 4 | First time (su) is executed by user. | `0020-syslog_rules.xml` | hayır |
| 5752 | 2 | sshd: Client did not offer an acceptable key exchange m | `0095-sshd_rules.xml` | hayır |
| 5753 | 2 | sshd: could not negotiate with client, no matching ciph | `0095-sshd_rules.xml` | hayır |
| 5759 | 2 | sshd: could not negotiate with client, no matching mac. | `0095-sshd_rules.xml` | hayır |
| 30112 | 0 | Apache: Attempt to access an non-existent file (those a | `0250-apache_rules.xml` | hayır |

## 4. İşini iyi yapan kurallar

Karşılaştırma için: AIT-LDS'te alarmlarının ≥ %90'ı saldırı satırlarında olan kurallar.

| Kural | Level | Açıklama | Saldırı | Normal | CAM-LDS |
|---|---|---|---|---|---|
| 31101 | 5 | Web server 400 error code. | 1,605,991 | 0 | 339,158 |
| 31151 | 10 | from same source ip. | 100,435 | 0 | 21,182 |
| 30305 | 5 | Apache: Attempt to access forbidden file or directory. | 2,245 | 0 | 135 |
| 31516 | 6 | Suspicious URL access. | 1,894 | 0 | 255 |
| 31104 | 6 | Common web attack. | 686 | 0 | 5,116 |
| 30306 | 5 | Apache: Attempt to access forbidden directory index. | 339 | 0 | 30 |
| 31153 | 10 | Multiple common web attacks from same source ip. | 56 | 0 | 419 |
| 31122 | 5 | Web server 500 error code (Internal Error). | 50 | 0 | 1 |
| 5402 | 3 | Successful sudo to ROOT executed. | 24 | 0 | 72 |

## 5. Statik kontroller (XML)

- Ebeveyni olmayan kural: **0**
- Var olmayan decoder'a bağlı kural: **5** (2507→`openldap`, 2550→`rshd`, 2900→`dpkg-decoder`, 2962→`perdition`, 9500→`wordpress`)
- Var olmayan gruba bağlı kural (`if_group`): **0**
- Birebir aynı koşullara sahip kural grubu: **0**
- Motorun desteklemediği etiket içeren kural: **0**

Var olmayan decoder uyarıları, bu analizde yalnızca bir kısım decoder dosyası yüklendiği için beklenen bir durumdur; tam Wazuh kurulumunda bu decoder'lar mevcuttur.

## Sınırlamalar

- **Gürültü ölçümü AIT-LDS'in simüle edilmiş normal trafiğine dayanır.** Gerçek bir ortamın normal trafiği daha çeşitlidir; RuleLens'in hedefi bu analizi kullanıcının kendi loglarında çalıştırmaktır.
- Sadece motorun desteklediği log türleri (syslog/auth, Apache access/error) incelendi; auditd ve DNS kuralları bu analizde yok.
- "Hiç tetiklenmeyen" sonucu verinin kapsamına bağlıdır: verideki saldırı türleri sınırlı.
- Gölgeleme analizi korelasyon (`frequency`) ve "ilk kez görüldü" (`if_fts`) kurallarını kapsamaz.
