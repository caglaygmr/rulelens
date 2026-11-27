# RuleLens 🔍

**Wazuh kural setindeki eksik ve gereksiz kuralları makine öğrenmesiyle tespit edip yeni kural öneren araç.**

> 🚧 Geliştirme aşamasında.

## Problem

[Wazuh](https://wazuh.com) gibi SIEM'ler, ajanlardan gelen logları XML ile yazılmış kurallarla değerlendirir. Kural seti iki yönde yetersiz kalır:

- **Eksik kurallar (coverage gap):** Saldırı log bırakır ama hiçbir kural yeterince yüksek seviyede alarm vermez.
- **Fazla kurallar (noise):** Bazı kurallar sürekli tetiklenip analisti yorar (alert fatigue), bazıları hiç tetiklenmez ya da birbirini tekrar eder.

### Sorun ne kadar büyük?

[CAM-LDS](https://zenodo.org/records/18861762) veri setindeki 869 etiketli saldırı adımında Wazuh'un tepkisini ölçtük. Suricata kaynaklı alert'ler ve Wazuh'un kendi iç uyarıları hariç tutuldu. Ayrıntılar: **[Kapsam Raporu](docs/kapsam-raporu.md)**.

| | |
|---|---|
| Hedef sistemde iz bırakan saldırı adımı | 637 |
| Wazuh'un **level ≥ 7** alarm ürettiği adım | **46 (%7)** |
| Log Wazuh'a ulaştı ama **hiçbir kural tetiklenmedi** | **296 adım** |
| Sadece düşük seviyeli (3–6) alarm | 117 adım |
| Hiç ciddi alarm almayan MITRE tekniği | **88 / 95** |

Kaçırılanlar arasında ransomware (T1486), brute force (T1110.001), rootkit (T1014), kimlik bilgisi çalma (T1003) ve yetki yükseltme açıkları (T1068) var.

Ayrıca saldırıdan etkilenen 8 makinenin sadece 2'sinde Wazuh ajanı vardı (178 adım hiç görülmedi). Yoğun bir Nikto taraması sırasında da ajanın kuyruğu doldu ve ~195 bin web isteği **hiç işlenmedi** (kural 203: *"Events may be lost"*).

**Sorun verinin eksikliği değil, kuralların eksikliği.** RuleLens bu açığı bulup kapatacak kuralları önermek için var.

## Yaklaşım

| Bileşen | Görev |
|---|---|
| **Kural parser'ı** | Wazuh XML kurallarını okuyup ebeveyn-çocuk (`if_sid`) ağacını çıkarır |
| **Eşleştirme motoru** | Bir logun hangi kuralı tetiklediğini Wazuh kurmadan simüle eder (gerçek Wazuh alert'leriyle **%89** uyumlu) |
| **Kural analizörü** | Hiç tetiklenmeyen, gürültülü ve çakışan kuralları raporlar |
| **Risk modeli (ANN)** | Tek bir MLP her log satırının saldırı türünü ve risk skorunu verir; autoencoder bilinmeyen saldırı adaylarını işaretler |
| **Gap tespiti** | Yüksek risk skoru alan ama hiçbir anlamlı kurala takılmayan olayları bulur |
| **Kural üretici** | Karar ağacı ile koşulları çıkarıp Wazuh XML kuralı önerir |

ANN kural yazamaz; bu yüzden riski ANN ölçer, kuralı **yorumlanabilir bir model (karar ağacı)** üretir. Önerilen kurallar asla otomatik uygulanmaz, insan onayına sunulur.

### Benzer çalışmalardan farkı

[Smart-SIEM](https://arxiv.org/abs/2605.13337) (2026) gibi çalışmalar Wazuh olaylarını ML ile **sınıflandırır**. RuleLens ise kural setinin kendisini hedef alır: hangi saldırıların kural tarafından kaçırıldığını ölçer ve bu açığı kapatacak **Wazuh kuralını önerir**. Böylece çıktı, Wazuh'un içinde ML olmadan da çalışır.

## Wazuh ile entegrasyon

RuleLens bir Wazuh eklentisi değil, yanında çalışan bir **yardımcı servistir**:

- Üretilen kurallar `/var/ossec/etc/rules/` altına özel kural dosyası olarak eklenir.
- Gerçek zamanlı skorlama için Wazuh'un `<integration>` mekanizması kullanılabilir.

## Kurulum

```bash
uv sync
uv run python scripts/download_rules.py    # Wazuh kural ve decoder dosyaları
uv run python scripts/download_ait.py      # AIT-LDS: 8 senaryonun etiketli logları (~45 MB)
uv run python scripts/download_cam.py      # CAM-LDS: 883 saldırı adımı + Wazuh alert'leri (~35 MB)
uv run python -m rulelens.rules data/raw/rules
uv run python scripts/validate_engine.py   # motoru gerçek Wazuh alert'leriyle karşılaştır
uv run python -m rulelens.coverage         # kapsam raporunu üret (docs/kapsam-raporu.md)
uv run pytest
```

Büyük zip'lerin tamamı indirilmez: HTTP Range istekleriyle zip içinden yalnızca gereken dosyalar çekilir ve diske gzip'li yazılır (`scripts/remote_zip.py`).

## Veri kaynakları

| Veri seti | Ne sağlıyor | Lisans |
|---|---|---|
| [Wazuh ruleset v4.9.2](https://github.com/wazuh/wazuh/tree/v4.9.2/ruleset/rules) | SSH, PAM, syslog, web, Apache, WordPress kuralları | GPLv2 |
| [AIT Log Data Set V2.0](https://zenodo.org/records/5789064) | Günlerce **normal kullanıcı trafiği** + çok adımlı saldırı, **satır bazında** etiket (DNS, web, auth, audit) | CC BY-NC-SA 4.0 |
| [CAM-LDS](https://zenodo.org/records/18861762) | **81 MITRE tekniği**, 883 saldırı adımı, her adım için **Wazuh alert'leri**; normal trafik yok | CC BY 4.0 |

İki veri seti birbirini tamamlıyor: AIT normal davranışı ve az sayıda saldırı türünü, CAM-LDS ise geniş saldırı çeşitliliğini ve Wazuh'un tepkisini sağlıyor.

**Planlanan:** [SR-BH2020](https://fkie-cad.github.io/COMIDDS/content/datasets/sr_bh_2020) (internete açık gerçek bir WordPress sunucusundan 900 bin HTTP isteği, CC0). Modelin gerçek saldırganlara karşı testi için kullanılacak.

Veri setleri repoya dahil değildir. Kullanırken ilgili makalelere atıf yapılmalıdır (bkz. Zenodo sayfaları).

## Yol haritası

- [x] Proje iskeleti, kural parser'ı, veri indirme (AIT-LDS, CAM-LDS)
- [x] Eşleştirme motoru: Wazuh decoder ve kurallarını Wazuh kurmadan çalıştırma; auth %94, Apache error %92, Apache access %88 uyum (bkz. [not 06](docs/notlar/06-eslestirme-motoru.md))
- [x] [Kapsam raporu](docs/kapsam-raporu.md): MITRE tekniği başına yakalanan / kural açığı / toplama açığı
- [ ] Kural analizörü (gürültülü, hiç tetiklenmeyen, çakışan kurallar)
- [ ] Özellik çıkarımı + çok sınıflı MLP + risk skoru + autoencoder (veri setleri arası test)
- [ ] Kural üretici + üretilen kuralların doğrulanması

## Notlar

Tasarım kararları ve veri analizleri [`docs/notlar/`](docs/notlar/) klasöründe.

## Lisans

Kod [MIT lisansı](LICENSE) ile yayınlanmıştır. Wazuh kural ve decoder dosyaları (GPLv2) ile veri setleri repoya dahil değildir; kendi lisanslarıyla script'ler aracılığıyla indirilir.
