# ANN Sonuçları: Log Satırı → Risk Skoru

> `uv run python -m rulelens.model` ile otomatik üretilir.

## Özet

Model, **eğitimde hiç görmediği 4 senaryoda** (AIT: wilson, santos; CAM-LDS: 3, 7) saldırı satırlarının **%99.9**'ini yakaladı; alarm verdiği satırların **%100.0**'i gerçekten saldırıydı (eşik 0.46). Normal satırlarda yanlış alarm oranı %0.01 (test senaryolarının ~10 günlük normal trafiğinde günde ~13 yanlış alarm).

Test satırlarının %92'i maskelenmiş haliyle eğitimde birebir görülmüştü (ör. aynı dirb kalıpları). **Eğitimde hiç görülmemiş satırlarda** sonuç: yakalama %84.7, kesinlik %86.2.

## Test sonuçları

| | Saldırı | Normal | Kesinlik % | Yakalama % | F1 % | Yanlış alarm oranı % | ROC-AUC |
|---|---|---|---|---|---|---|---|
| **Tüm test satırları** | 449,280 | 1,047,131 | 100.0 | 99.9 | 100.0 | 0.0 | 1.000 |
| Benzersiz satırlar (her kalıp bir kez) | 426,171 | 42,181 | 100.0 | 100.0 | 100.0 | 0.1 | 1.000 |
| Eğitimde hiç görülmemiş satırlar | 817 | 122,053 | 86.2 | 84.7 | 85.4 | 0.1 | 0.989 |
| Sadece AIT (normal ve saldırı aynı ortamda) | 437,313 | 1,047,131 | 100.0 | 100.0 | 100.0 | 0.0 | 1.000 |

### Log türüne göre

| | Saldırı | Normal | Kesinlik % | Yakalama % | F1 % | Yanlış alarm oranı % | ROC-AUC |
|---|---|---|---|---|---|---|---|
| `access.log` | 436,025 | 869,754 | 100.0 | 100.0 | 100.0 | 0.0 | 1.000 |
| `auth.log` | 308 | 13,110 | 83.1 | 67.2 | 74.3 | 0.3 | 0.755 |
| `error.log` | 1,379 | 236 | 100.0 | 100.0 | 100.0 | 0.0 | 1.000 |
| `syslog` | 11,568 | 164,031 | 99.2 | 99.0 | 99.1 | 0.1 | 1.000 |

### Test senaryosuna göre

| | Saldırı | Normal | Kesinlik % | Yakalama % | F1 % | Yanlış alarm oranı % | ROC-AUC |
|---|---|---|---|---|---|---|---|
| ait:santos | 7,848 | 364,675 | 99.9 | 99.8 | 99.9 | 0.0 | 1.000 |
| ait:wilson | 429,465 | 682,456 | 100.0 | 100.0 | 100.0 | 0.0 | 1.000 |
| cam:3 | 1,275 | 0 | 100.0 | 84.0 | 91.3 | – | – |
| cam:7 | 10,692 | 0 | 100.0 | 99.9 | 100.0 | – | – |

## Veri ve bölme

| Bölüm | Senaryolar | Satır |
|---|---|---|
| Eğitim | geri kalan AIT ve CAM-LDS senaryoları | 165,911 benzersiz (99,072 saldırı, 66,839 normal) |
| Doğrulama | ait:shaw, cam:2 | 19,280 benzersiz |
| Test | ait:santos, ait:wilson, cam:3, cam:7 | 1,496,411 satır (468,352 benzersiz) |

- **Senaryo bazında bölme:** Test senaryolarının hiçbir satırı eğitimde yok. Rastgele satır bölmesi, aynı saldırı oturumunu iki tarafa da koyup sonucu şişirirdi.
- **Tekrar azaltma:** Eğitimde her (senaryo, log türü, etiket) için en fazla 20,000 benzersiz maskelenmiş satır. Testte ise gerçek satır sayıları (tekrarlar dahil) kullanıldı.
- **Maskeleme:** Zaman damgası, makine adı, IP, sayılar ve alan adları silindi; model ortamı değil davranışı öğrensin diye. IP adresi hiçbir şekilde kullanılmadı.

Tüm veri (eğitim + doğrulama + test):

| Log | Normal | Saldırı |
|---|---|---|
| `access.log` | 2,481,573 | 2,085,390 |
| `auth.log` | 56,158 | 1,058 |
| `error.log` | 908 | 30,172 |
| `syslog` | 522,219 | 209,337 |

## Model

- **Girdi:** maskelenmiş satırın 3–5 karakterlik parçaları (char n-gram), 262,144 boyuta hash'lenmiş.
- **Ağ:** 262,144 → 64 (ReLU, dropout 0.2) → 32 (ReLU) → 1 (sigmoid)
- **Eğitim:** Adam (lr 0.001), batch 512, sınıf dengesi için `pos_weight`, doğrulama PR-AUC'sine göre erken durdurma.

| Epoch | Kayıp | Doğrulama PR-AUC |
|---|---|---|
| 1 | 0.0734 | 0.9998 |
| 2 | 0.0055 | 0.9999 |
| 3 | 0.0034 | 1.0000 |
| 4 | 0.0027 | 1.0000 |
| 5 | 0.0021 | 1.0000 |
| 6 | 0.0019 | 1.0000 |
| 7 | 0.0016 | 1.0000 |
| 8 | 0.0015 | 1.0000 |

## Hatalardan örnekler

**En emin yanlış alarmlar** (normal satır, yüksek risk):

- `0.98` syslog: `kernel: [0.0] inet-fw REJECT IN=ens0 OUT= MAC=fa:0:0e:ad:0a:0:fa:0:0e:0:0:0:0:0 SRC=IP DST=IP LEN=0 TOS=0x0 PREC=0x0 TTL=0 ID=0 DF PROTO=TCP SPT=0 DPT=0 WINDOW=`
- `0.97` syslog: `kernel: [0.0] inet-fw REJECT IN=ens0 OUT= MAC=fa:0:0e:ad:0a:0:fa:0:0e:0:0:0:0:0 SRC=IP DST=IP LEN=0 TOS=0x0 PREC=0x0 TTL=0 ID=0 DF PROTO=TCP SPT=0 DPT=0 WINDOW=`
- `0.96` syslog: `kernel: [0.0] inet-fw REJECT IN=ens0 OUT= MAC=fa:0:0e:ad:0a:0:fa:0:0e:0f:0:0:0:0 SRC=IP DST=IP LEN=0 TOS=0x0 PREC=0x0 TTL=0 ID=0 DF PROTO=TCP SPT=0 DPT=0 WINDOW`
- `0.96` syslog: `kernel: [0.0] inet-fw REJECT IN=ens0 OUT= MAC=fa:0:0e:a0:ab:0:fa:0:0e:0:0c:0f:0:0 SRC=IP DST=IP LEN=0 TOS=0x0 PREC=0x0 TTL=0 ID=0 DF PROTO=TCP SPT=0 DPT=0 WINDO`
- `0.91` auth.log: `sudo: pam_unix(sudo:session): session opened for user root by ckhan(uid=0)`
- `0.90` syslog: `systemd: Created slice User Slice of jwilkinson.`
- `0.88` syslog: `systemd: Removed slice User Slice of jwilkinson.`
- `0.84` auth.log: `systemd-logind: New session 0 of user ckhan.`

**En emin kaçırılan saldırılar** (saldırı satırı, düşük risk):

- `0.00` syslog: `systemd-networkd: vethd0ac0: Link DOWN`
- `0.00` syslog: `systemd-networkd: vethd0ac0: Lost carrier`
- `0.00` syslog: `systemd-networkd: vethd0ac0: Link UP`
- `0.00` auth.log: `sshd: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=IP  user=root`
- `0.00` auth.log: `sshd: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=IP `
- `0.00` auth.log: `sshd: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=IP  user=john`
- `0.00` auth.log: `sshd: PAM 0 more authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=IP  user=root`
- `0.00` access.log: `POST /wp-login.php 200`

## Sınırlamalar

- **syslog'da normal ve saldırı farklı veri setlerinden geliyor** (normal: AIT, saldırı: CAM-LDS). Maskelemeye rağmen model kısmen "hangi ortam" farkını öğrenmiş olabilir. "Sadece AIT" satırı, normal ve saldırının aynı ortamda olduğu durumdaki başarıyı gösterir.
- `error.log` için normal veri çok az (birkaç yüz satır, ~30 kalıp).
- Normal trafik simülasyon; gerçek bir ortamda yanlış alarm oranı farklı olacaktır. RuleLens'in hedefi modeli kullanıcının kendi normal loglarıyla ince ayar yapılabilir kılmak.
- CAM-LDS etiketleri adım bazında: bir adımın tüm satırları "saldırı" sayıldı. Bu satırların bir kısmı aslında o sırada çalışan normal sistem işleri olabilir.
