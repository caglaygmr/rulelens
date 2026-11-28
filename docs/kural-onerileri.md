# Kural Önerileri: ANN + Karar Ağacı + Korelasyon → Wazuh Kuralı

> `uv run python -m rulelens.rulegen` ile üretilir. Kurallar: [`rules/rulelens_web_rules.xml`](../rules/rulelens_web_rules.xml). Gereksinim: Wazuh 4.3+ (PCRE2).

## Sonuç

Seviye ≥ 7 alarmlar, zaman sırasıyla motorda (gerçek etiketlerle):

| | Saldırgan IP | Varsayılan Wazuh yakaladı | **RuleLens ek olarak yakaladı** | RuleLens'in normal trafikteki alarmı |
|---|---|---|---|---|
| Test (görülmemiş senaryolar) | 4 | 2 | **0** | 0 (günde ~0.0) |
| Bağımsız (AIT-LDS v1.1) | 10 | 4 | **0** | 0 (günde ~0.0) |

Satır bazında:

| | Saldırı satırı | Wazuh alarmı (saldırı) | RuleLens alarmı (saldırı) | Normal satır | RuleLens alarmı (normal) |
|---|---|---|---|---|---|
| Test (görülmemiş senaryolar) | 436,025 | 25,589 | 12 | 864,709 | 0 |
| Bağımsız (AIT-LDS v1.1) | 26,135 | 871 | 24 | 472,714 | 0 |

Korelasyon kuralı bir tarama boyunca her satıra değil, eşik her aşıldığında bir kez alarm verir (sonrasında 60 sn susar). Bu yüzden asıl ölçü "saldırgan IP yakalandı mı".

## 1. Korelasyon kuralı: yönlendirme taraması

Wazuh'un tarama kuralı (31151) aynı IP'den gelen **400** hatalarını sayar. Var olmayan her adresi giriş sayfasına **yönlendiren** (302) uygulamalara (ör. Horde Webmail) yapılan taramalar bu yüzden görünmez. Bu isteklerin tek tek içeriği çoğu zaman masum görünür (`/DEASLog01.nsf`, `/mail1.box`); saldırıyı belli eden şey **hacim**.

Kural (100102, 100103): aynı IP'den 60 saniyede ~16 veya daha fazla **farklı** URL'ye 3xx yanıtı. `different_url` önemli: aynı adresi sürekli isteyen senkronizasyon istemcileri sayılmaz.

**Eşik nasıl öğrenildi?** Eğitimdeki normal trafikte bir IP'nin 60 saniyede ulaştığı en yüksek değer: **8**. Eşik = 8 × 2 ≈ **16**. Bağımsız veri eşik seçiminde kullanılmadı.

Farklı eşiklerde, eşiği aşan 3xx satırı sayısı (kural alarmı değil, ham sinyal):

| Eşik | Eğitim normal | Bağımsız: saldırı | Bağımsız: normal |
|---|---|---|---|
| 10 | 0 | 12,051 / 12,080 | 2,262 |
| 16 ← seçilen | 0 | 12,039 / 12,080 | 1,686 |
| 20 | 0 | 12,031 / 12,080 | 1,404 |
| 30 | 0 | 12,011 / 12,080 | 828 |
| 50 | 0 | 11,971 / 12,080 | 184 |
| 80 | 0 | 11,911 / 12,080 | 0 |
| 100 | 0 | 11,871 / 12,080 | 0 |

Bağımsız verideki normal kullanıcılar eğitimdekilerden daha yoğun (aynı makinede birden çok simüle kullanıcı aynı IP'yi paylaşıyor; gerçek hayatta NAT arkasındaki ofisler gibi). Eşik ne kadar düşükse o kadar çok tarama yakalanır ama yoğun normal kullanıcılar da alarm üretebilir: **eşiği kendi trafiğinize göre ayarlayın.**

## 2. Tek istek kuralları (2)

Karar ağacı, ANN'in riskli bulduğu ama Wazuh'un sessiz kaldığı istekleri, ANN'in normal bulduklarından ayıran koşulları öğrendi. Siteye özgü olmasın diye sadece en az iki farklı ortamın açıklarında geçen URL parçaları kullanıldı. Eğitimde en az %99 kesinlik ve Wazuh'un kaçırdığı en az 5 saldırı satırı yakalayan kurallar tutuldu.

| ID | Koşul | Eğitim: yeni yakalanan / yanlış | Test: yeni / yanlış | Bağımsız: yeni / yanlış |
|---|---|---|---|---|
| 100100 | URL'de `.php` değil, durum 2xx değil, durum 3xx değil, URL'de `.ico`, URL'de `css` | 24 / 0 | 8 / 0 | 0 / 0 |
| 100101 | URL'de `.php` değil, durum 2xx, URL'de `.js` değil, URL'de `.css` değil, URL'de `favicon` değil, URL'de `theme` | 11 / 0 | 4 / 0 | 0 / 0 |

## Sınırlamalar

- Kurallar sadece web erişim logları içindir.
- Eğitimdeki normal trafik birkaç siteden geliyor; eşiği ve kuralları kendi loglarınızla doğrulayın (`python -m rulelens.rulegen` aynı doğrulamayı yapar).
- Korelasyon kuralı aynı IP'yi takip eder; dağıtık (çok IP'li) taramaları yakalamaz.
