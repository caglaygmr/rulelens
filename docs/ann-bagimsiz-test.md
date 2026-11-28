# ANN Bağımsız Test: Hiç Görmediği Bir Ortam (AIT-LDS v1.1)

> `uv run python -m rulelens.external_test` ile üretilir. Model bu veriyle **yeniden eğitilmedi**, eşik değiştirilmedi (eşik 0.46).

## Neden bu test?

Önceki test senaryoları eğitimle aynı laboratuvardan geliyordu. Bu veri seti farklı bir ortam: **Horde Webmail ve OkayCMS** (eğitimde WordPress), **Debian 9**, 2020 yılı. Saldırıların çoğu da eğitimde yok: **nikto**, **hydra** brute force, **smtp-user-enum**, Horde exploit (CVE-2019-9858), Exim yetki yükseltme (CVE-2019-10149), çerezle webshell (CVE-2019-16885).

## Sonuç

| | Saldırı | Normal | Kesinlik % | Yakalama % | F1 % | Yanlış alarm oranı % | ROC-AUC |
|---|---|---|---|---|---|---|---|
| **Tüm satırlar** | 52,283 | 1,039,719 | 18.3 | 47.4 | 26.4 | 10.7 | 0.732 |
| Benzersiz satırlar | 24,386 | 155,291 | 98.7 | 97.5 | 98.1 | 0.2 | 0.999 |
| `access.log` | 26,143 | 472,721 | 96.9 | 94.2 | 95.5 | 0.2 | 0.991 |
| `auth.log` | 828 | 3,775 | – | 0.0 | 0.0 | 0.0 | 0.017 |
| `error.log` | 140 | 360 | 100.0 | 100.0 | 100.0 | 0.0 | 1.000 |
| `syslog` | 25,172 | 562,863 | 0.0 | 0.0 | 0.0 | 19.5 | 0.474 |

- Normal trafikte yanlış alarm: **110,748 satır** (4 sunucu × 6 gün ≈ günde 4,614 yanlış alarm).
- Test satırlarının %47'i maskelenmiş haliyle eğitimde de görülmüş (çoğu ortak syslog/sistem satırı).
- Saldırı sırasında yazılmış ama saldırıya ait olmayan 5,655 belirsiz satırın %7.4'ine alarm verildi (değerlendirmeye katılmadı).

## Saldırı türüne göre yakalama

| Saldırı (etiket) | Satır | Yakalanan | Oran |
|---|---|---|---|
| `nikto` | 48,820 | 24,761 | %51 |
| `hydra` | 3,287 | 0 | %0 |
| `upload` | 151 | 13 | %9 |
| `webshell-find-null` | 10 | 1 | %10 |
| `webshell-id` | 7 | 1 | %14 |
| `mail-curl` | 4 | 4 | %100 |
| `nmap` | 4 | 0 | %0 |

## Örnekler

**En emin yanlış alarmlar:**

- `1.00` syslog: `augenrules: No rules`
- `1.00` syslog: `augenrules: No rules`
- `1.00` syslog: `augenrules: No rules`
- `1.00` syslog: `augenrules: No rules`
- `1.00` syslog: `augenrules: enabled 0`
- `1.00` syslog: `augenrules: enabled 0`
- `1.00` syslog: `augenrules: enabled 0`
- `1.00` syslog: `augenrules: enabled 0`

**Kaçırılan saldırılar:**

- `0.00` syslog [upload]: `dovecot: imap-login: Login: user=<daryl>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<phgNfAygfN0/AAAB>`
- `0.00` syslog [upload]: `dovecot: imap-login: Login: user=<violet>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<0NEoGgigkJl/AAAB>`
- `0.00` syslog [upload]: `dovecot: imap-login: Login: user=<page>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<fvnbewygdt0/AAAB>`
- `0.00` syslog [upload]: `dovecot: imap-login: Login: user=<violet>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<eWgeGgigjpl/AAAB>`
- `0.00` syslog [upload]: `dovecot: imap-login: Login: user=<lino>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<0mBk0QughLl/AAAB>`
- `0.00` syslog [webshell-id]: `dovecot: imap-login: Login: user=<suzan>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<Hm0DlQugYMp/AAAB>`
- `0.00` syslog [upload]: `dovecot: imap-login: Login: user=<giovanni>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<0wbXlAugUsp/AAAB>`
- `0.00` syslog [webshell-find-null]: `dovecot: imap-login: Login: user=<marcelino>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<hhE0sAugBMt/AAAB>`
- `0.00` syslog [upload]: `dovecot: imap-login: Login: user=<lino>, method=PLAIN, rip=IP, lip=IP, mpid=0, secured, session=<nT0Z0Quggrl/AAAB>`
- `0.00` syslog [upload]: `HORDE: [turba] PHP ERROR: Declaration of Horde_Form_Type_country::init($prompt = NULL) should be compatible with Horde_Form_Type_enum::init($values, $`
