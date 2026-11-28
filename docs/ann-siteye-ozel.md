# ANN: Siteye Özel Eğitim Deneyi

> `uv run python -m rulelens.site_test` ile üretilir.

## Soru

Genel model, tanımadığı sitelerin sıradan sayfalarına alarm veriyordu (not 05). Model, korunacak sitenin **kendi** birkaç günlük normal trafiğiyle eğitilirse o sitede çalışır mı?

## Kurgu

AIT-LDS v1.1'deki 4 web sunucusunun her biri için ayrı model. Eğitim: genel saldırı ve normal örnekler (AIT v2, CAM-LDS) + **o sitenin 29 Şubat – 2 Mart normal trafiği**. Test: aynı sitenin **3–6 Mart** trafiği. Saldırılar 4 Mart'ta; model o siteye yapılan hiçbir saldırıyı görmedi, saldırı araçlarının çoğu (nikto, Horde/Exim exploit'leri) eğitimde yok.

Başarı ölçütleri (deneyden önce belirlendi): yanlış alarm oranı < %0.5 ve saldırı satırlarının > %50'i yakalanmalı.

## Sonuç: ✅ ölçütler karşılandı

| Sunucu | Saldırı | Normal | Yakalama % | Kesinlik % | Yanlış alarm oranı % | Yanlış alarm (satır) |
|---|---|---|---|---|---|---|
| mail.cup.com | 6,633 | 70,776 | 94.8 | 100.0 | 0.00 | 2 |
| mail.insect.com | 6,549 | 77,716 | 82.7 | 100.0 | 0.00 | 0 |
| mail.onion.com | 6,400 | 46,925 | 98.3 | 100.0 | 0.00 | 0 |
| mail.spiral.com | 6,701 | 52,862 | 85.0 | 100.0 | 0.00 | 0 |
| **Toplam** | 26,283 | 248,279 | **90.1** | **100.0** | **0.00** | 2 |

## Saldırı türüne göre yakalama (4 sunucu toplamı)

| Saldırı | Satır | Yakalanan |
|---|---|---|
| `nikto` | 25,314 | 23,681 (%94) |
| `hydra` | 932 | 0 (%0) |
| `upload` | 28 | 12 (%43) |
| `mail-curl` | 4 | 0 (%0) |
| `webshell-find-null` | 3 | 0 (%0) |
| `webshell-id` | 2 | 0 (%0) |

## En sık yanlış alarmlar

- mail.cup.com: `GET /js/syntaxhighlighter/styles/theme.css 200` (1 kez)
- mail.cup.com: `GET /js/syntaxhighlighter/scripts/syntaxhighlighter.js?v=HEX 200` (1 kez)
