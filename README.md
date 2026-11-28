# RuleLens 🔍

**Wazuh kural setindeki eksik ve gereksiz kuralları makine öğrenmesiyle tespit edip yeni kural öneren araç.**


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
| **Kural analizörü** | Normal trafikte gürültü yapan, kardeşine hep kaybeden ve hiç tetiklenmeyen kuralları raporlar |
| **Risk modeli (ANN)** | Web isteklerine risk skoru verir (0 normal – 1 saldırı); korunan sitenin kendi normal trafiğiyle eğitilir |
| **Kural yazıcı** | ANN'in riskli bulduğu ama Wazuh'un sessiz kaldığı istekler için kural önerir: karar ağacıyla tek istek kuralları, veriden öğrenilen eşikle korelasyon kuralları |

ANN kural yazamaz; bu yüzden riski ANN ölçer, kuralı **yorumlanabilir bir model (karar ağacı)** üretir. Önerilen kurallar asla otomatik uygulanmaz, insan onayına sunulur.

### Benzer çalışmalardan farkı

[Smart-SIEM](https://arxiv.org/abs/2605.13337) (2026) gibi çalışmalar Wazuh olaylarını ML ile **sınıflandırır**. RuleLens ise kural setinin kendisini hedef alır: hangi saldırıların kural tarafından kaçırıldığını ölçer ve bu açığı kapatacak **Wazuh kuralını önerir**. Böylece çıktı, Wazuh'un içinde ML olmadan da çalışır.

## ANN: sonuçlar

Model: maskelenmiş web isteği (`METOT URL DURUM`; IP, zaman, User-Agent, Referer atılır) → karakter n-gram'ları → MLP (262k → 64 → 32 → 1).

**Siteye özel eğitimle çalışıyor.** AIT-LDS v1.1'deki 4 web sunucusunun her biri için model, genel saldırı örnekleri + **o sitenin ilk 3 günlük normal trafiğiyle** eğitildi ve aynı sitenin sonraki 3 gününde test edildi. Saldırılar test günlerindeydi; nikto ve Horde/Exim exploit'leri eğitimde hiç yoktu. ([rapor](docs/ann-siteye-ozel.md))

| | Yakalama | Kesinlik | Yanlış alarm |
|---|---|---|---|
| 4 sunucu toplamı | **%90,1** | **%100** | ~274 bin normal satırda **2** |

| Saldırı | Yakalama |
|---|---|
| nikto taraması (25 bin satır) | %94 |
| webshell yükleme/komut (~37 satır) | ≤ %43 |
| hydra brute force | %0: tek satırda görünmez, korelasyon kurallarının işi |

**Neden siteye özel?** Hazır (genel) model kendi test senaryolarında %99,9 gösteriyordu, ama iki ezber çıktı ve ikisi de giderildi ya da belgelendi ([not 05](docs/notlar/05-ann.md)):

1. **User-Agent ezberi:** Eğitimdeki simüle kullanıcıların hepsi Linux tarayıcısı kullanıyordu; model Windows Chrome'dan gelen her isteği saldırı sayıyordu. User-Agent maskelendi.
2. **Siteye özgü "normal":** Normal trafik birkaç siteden geldiği için model tanımadığı bir sitenin sıradan sayfalarına alarm veriyor. "Normal" her siteye göre değiştiği için model korunan sitenin kendi loglarıyla eğitilmeli. Gerçek web anomali tespit ürünleri de böyle çalışır.

syslog ve auth.log için model bağımsız testte genellenmedi; bu yüzden yalnızca web logları için kullanılır.

## Kural yazıcı: sonuçlar

Kurallar: [`rules/rulelens_web_rules.xml`](rules/rulelens_web_rules.xml) · [rapor](docs/kural-onerileri.md)

- **Korelasyon kuralı:** Wazuh'un tarama kuralı (31151) sadece 4xx hatalarını sayar. Var olmayan her adresi giriş sayfasına **yönlendiren** (302) uygulamalara yapılan taramalar ona görünmez. RuleLens'in kuralı: aynı IP'den 60 saniyede N'den fazla **farklı** URL'ye 3xx. N, eğitimdeki normal trafikten öğrenildi.
- **Tek istek kuralları:** karar ağacından, siteye özgü olmayan URL parçalarıyla.
- **Doğrulama:** 1,3 milyon normal satırda **0 yanlış alarm**; yönlendirme taraması sırasında Wazuh'un sessiz kaldığı yerlerde ek alarm. **Sınırlama:** Bu veride yeni bir saldırgan IP'si ortaya çıkmadı; aynı saldırganlar Wazuh'a başka isteklerinden de takılıyordu. Wazuh'un asıl açıkları web dışı loglarda (kapsam raporu).

## Wazuh ile entegrasyon

RuleLens bir Wazuh eklentisi değil, yanında çalışan bir **yardımcı servistir**:

- Üretilen kurallar `/var/ossec/etc/rules/` altına özel kural dosyası olarak eklenir.
- Gerçek zamanlı skorlama için Wazuh'un `<integration>` mekanizması kullanılabilir.

## Hızlı başlangıç

### Gereksinimler

| | |
|---|---|
| İşletim sistemi | macOS veya Linux (macOS'ta geliştirildi ve test edildi; Windows'ta WSL önerilir) |
| Python | 3.11 veya üstü (`uv` gerekirse 3.12'yi kendisi indirir) |
| Paket yöneticisi | [`uv`](https://docs.astral.sh/uv/) |
| Disk | ~1 GB (veri ~150 MB, Python paketleri ~750 MB, model ~65 MB) |
| İnternet | Veri setleri ilk çalıştırmada Zenodo ve GitHub'dan indirilir (~150 MB) |
| Wazuh | **Gerekmez.** Kurallar Wazuh kurmadan, motorun içinde çalıştırılır |

`uv` kurulu değilse:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

### 1. Kurulum

```bash
git clone https://github.com/caglaygmr/rulelens.git
cd rulelens
uv sync
uv run pytest
```

Testler veri indirmeden çalışır. Gerçek Wazuh kural setini kontrol eden bir test, 2. adımda kurallar indirilene kadar atlanır (`1 skipped`); diğerlerinin hepsi geçmeli.

### 2. Verileri indir

```bash
uv run python scripts/download_rules.py    # Wazuh kural ve decoder dosyaları (~150 KB)
uv run python scripts/download_ait.py      # AIT-LDS v2.0: etiketli + normal loglar (~90 MB)
uv run python scripts/download_cam.py      # CAM-LDS: 883 saldırı adımı + Wazuh alert'leri (~45 MB)
uv run python scripts/download_ait_v1.py   # AIT-LDS v1.1: bağımsız test verisi (~15 MB)
```

Veri setlerinin zip'leri 7–27 GB, ama tamamı indirilmez: HTTP Range istekleriyle zip içinden yalnızca gereken dosyalar çekilir ve diske gzip'li yazılır (`scripts/remote_zip.py`). İndirme yarıda kesilirse komutu tekrar çalıştırmanız yeterli; inen dosyalar atlanır. Her şey `data/raw/` altına gider ve git'e eklenmez.

### 3. Çalıştır

Adımlar sırayla çalıştırılmalı; her biri bir önceki adımın çıktısını kullanabilir. Raporlar `docs/` altına yazılır.

| # | Komut | Ne yapar | Çıktı | Süre* |
|---|---|---|---|---|
| 1 | `uv run python scripts/validate_engine.py` | Motoru gerçek Wazuh alert'leriyle karşılaştırır | ekrana | ~3 dk |
| 2 | `uv run python -m rulelens.coverage` | Wazuh'un hangi saldırı adımlarını kaçırdığını ölçer | `docs/kapsam-raporu.md` | < 1 dk |
| 3 | `uv run python -m rulelens.analyzer` | Gürültülü, gölgelenen ve hiç tetiklenmeyen kuralları bulur | `docs/kural-analizi.md` | ~2 dk |
| 4 | `uv run python -m rulelens.model` | **ANN'i eğitir** (5–9. adımlar için şart) | `models/`, `docs/ann-sonuclari.md` | ~3–6 dk |
| 5 | `uv run python -m rulelens.external_test` | ANN'i hiç görmediği ortamda dener | `docs/ann-bagimsiz-test.md` | ~1 dk |
| 6 | `uv run python -m rulelens.site_test` | Siteye özel eğitim deneyi (4 ayrı model) | `docs/ann-siteye-ozel.md` | ~10 dk (tahmini) |
| 7 | `uv run python -m rulelens.rulegen` | **Kural yazıcı:** kuralları üretir ve doğrular | `rules/rulelens_web_rules.xml`, `docs/kural-onerileri.md` | ~7 dk |

\* M4 MacBook Air'de ölçüldü. İlk çalıştırmada 4. adım ayrıca veriyi okuyup `data/processed/` altına önbelleğe alır (~1 dk); sonraki çalıştırmalar önbellekten okur.

Eğitilmiş model repoda yoktur (`models/` git'e eklenmez). 5, 6 ve 7. adımlardan önce 4. adımı en az bir kez çalıştırın. Aksi halde `models/ann.json` bulunamadı hatası alırsınız.

Kural setinin özetini görmek için:

```bash
uv run python -m rulelens.rules data/raw/rules
```

### 4. Üretilen kuralları Wazuh'a eklemek (isteğe bağlı)

`rules/rulelens_web_rules.xml` doğrudan bir Wazuh kural dosyasıdır. Gereksinim: **Wazuh 4.3+** (kurallarda PCRE2 kullanılır).

```bash
sudo cp rules/rulelens_web_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/rulelens_web_rules.xml
sudo /var/ossec/bin/wazuh-logtest     # bir web log satırı yapıştırıp kuralı deneyin
sudo systemctl restart wazuh-manager
```

- Kural ID'leri **100100**'den başlar (Wazuh'un kullanıcı kuralları aralığı). Kendi özel kurallarınızda aynı ID'ler varsa çakışır; ID'leri değiştirin.
- Korelasyon kuralının eşiği eğitim verisinden öğrenildi. Önce kendi trafiğinizde deneyin, gerekirse `frequency` değerini yükseltin ([rapor](docs/kural-onerileri.md)).
- Kurallar insan onayı için önerilir; gözden geçirmeden üretim ortamına eklemeyin.

### Sorun giderme

| Belirti | Çözüm |
|---|---|
| `FileNotFoundError: .../models/ann.json` | Önce 4. adımı çalıştırın: `uv run python -m rulelens.model` |
| `FileNotFoundError: .../data/raw/...` | İlgili indirme script'ini çalıştırın (2. bölüm) |
| İndirme `IncompleteRead` / bağlantı hatası ile durdu | Komutu tekrar çalıştırın; otomatik yeniden deneme var ve inen dosyalar atlanır |
| Veri değişti ama sonuç aynı | Önbelleği silin: `rm data/processed/samples.pkl.gz` |

## Veri kaynakları

| Veri seti | Ne sağlıyor | Lisans |
|---|---|---|
| [Wazuh ruleset v4.9.2](https://github.com/wazuh/wazuh/tree/v4.9.2/ruleset/rules) | SSH, PAM, syslog, web, Apache, WordPress kuralları | GPLv2 |
| [AIT Log Data Set V2.0](https://zenodo.org/records/5789064) | Günlerce **normal kullanıcı trafiği** + çok adımlı saldırı, **satır bazında** etiket (DNS, web, auth, audit) | CC BY-NC-SA 4.0 |
| [CAM-LDS](https://zenodo.org/records/18861762) | **81 MITRE tekniği**, 883 saldırı adımı, her adım için **Wazuh alert'leri**; normal trafik yok | CC BY 4.0 |
| [AIT Log Data Set V1.1](https://zenodo.org/records/3723082) | **Bağımsız test:** farklı ortam (Horde, OkayCMS, Debian, 2020) ve farklı saldırılar; eğitimde hiç kullanılmaz | CC BY-NC-SA 4.0 |

İki veri seti birbirini tamamlıyor: AIT normal davranışı ve az sayıda saldırı türünü, CAM-LDS ise geniş saldırı çeşitliliğini ve Wazuh'un tepkisini sağlıyor.

Veri setleri repoya dahil değildir. Kullanırken ilgili makalelere atıf yapılmalıdır (bkz. Zenodo sayfaları).

## Yol haritası

- [x] Proje iskeleti, kural parser'ı, veri indirme (AIT-LDS, CAM-LDS)
- [x] Eşleştirme motoru: Wazuh decoder ve kurallarını Wazuh kurmadan çalıştırma; auth %94, Apache error %92, Apache access %88 uyum (bkz. [not 04](docs/notlar/04-eslestirme-motoru.md))
- [x] [Kapsam raporu](docs/kapsam-raporu.md): MITRE tekniği başına yakalanan / kural açığı / toplama açığı
- [x] [Kural analizörü](docs/kural-analizi.md): gürültülü, gölgelenen, hiç tetiklenmeyen ve iyi çalışan kurallar (AIT + CAM-LDS)
- [x] ANN (web): bağımsız test, ezber tespiti, siteye özel eğitimle %90 yakalama / %100 kesinlik
- [x] Kural yazıcı: karar ağacı + korelasyon kuralı, zaman sıralı doğrulama
- [ ] Gerçek Wazuh'ta (`wazuh-logtest`) üretilen kuralların doğrulanması

## Notlar

Tasarım kararları ve veri analizleri [`docs/notlar/`](docs/notlar/) klasöründe.

## Lisans

Kod [MIT lisansı](LICENSE) ile yayınlanmıştır. Wazuh kural ve decoder dosyaları (GPLv2) ile veri setleri repoya dahil değildir; kendi lisanslarıyla script'ler aracılığıyla indirilir.
