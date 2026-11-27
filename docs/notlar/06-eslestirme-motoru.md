# 06 — Eşleştirme motoru: Wazuh'u Wazuh kurmadan çalıştırmak

## Ne yapıyor?

Bir log satırı verilince Wazuh'un hangi kuralı tetikleyeceğini bulur (`src/rulelens/engine/`):

```
log satırı ─► ön çözümleme ─► decoder'lar ─► kural ağacı ─► (kural ID, level)
              (syslog başlığı)  (alanlar: IP,   (kök → çocuk,
                                 URL, kullanıcı) korelasyon)
```

| Dosya | Görev |
|---|---|
| `osregex.py` | Wazuh'un desen dillerini (OS_Match, OS_Regex, PCRE2) Python'a çevirir |
| `decoders.py` | Syslog başlığını ayırır, Wazuh decoder XML'lerini çalıştırır |
| `engine.py` | Kural ağacını dolaşır; korelasyon, `maxsize`, `compiled_rule`, `if_fts` |

## Öğrendiğimiz Wazuh ayrıntıları

Bunların çoğu belgede ya hiç yok ya da dağınık; bir kısmını veriyle doğruladık:

1. **OS_Regex geri dönmez (backtracking yok).** `\.*[` deseni ilk `[` görüldüğü anda durur. Ayrıca `.` gerçek bir nokta, `\.` ise "herhangi bir karakter" demek; normal regex'in tam tersi. Python'da bunu "possessive" niceleyicilerle (`*+`) ve ileri bakışla (`(?!...)`) taklit ettik.
2. **OS_Match ve OS_Regex harfe duyarsız**, PCRE2 duyarlı.
3. **Aynı etiket tekrarlanırsa değerler birleştirilir.** Bazı kuralların sonundaki `...|` işaretinin sebebi bu: iki `<regex>` birleşince "veya" oluşuyor.
4. **Wazuh'un XML'i standart değil.** Tek kök eleman yok, yorumlarda `--` geçebiliyor.
5. **Kardeş decoder'lar:** Aynı adı taşıyan çocuk decoder'lar sırayla çalışır ve her biri bir alan çıkarır (`offset="after_regex"`).
6. **Kural sırası (veriyle seçildi):** Önce level 0 "gruplama" kuralları, sonra yüksek seviyeden düşüğe. Bu sayede sshd'nin "Failed password" satırı, "failed" kelimesini arayan genel 1002 kuralına değil sshd zincirine gider.
7. **Korelasyon:** Kural, `frequency` değerinden **2 fazla** olay biriktiğinde tetiklenir (OSSEC belgesi de bunu söylüyor). Tetiklendikten sonra sayaç **sıfırlanır**. Sıfırlama olmadan "aynı IP'den çok sayıda 400 hatası" kuralı ilk tetiklenmeden sonra her satırda yeniden tetikleniyordu.
8. **Şablon kurallar (id 1–7)** koşulsuzdur ve her şeyle eşleşir. Bu yüzden değerlendirmeye alınmazlar. Ama 31100 gibi kategori kökleri de koşulsuz; aralarındaki fark, kategori köklerinin çocukları olması.
9. **`maxsize`:** Koşul etiketi değil, bir özellik: "log bu uzunluğu aşarsa". İlk sürümde atlamıştık ve "URL çok uzun" kuralı her satırla eşleşti.

## Doğrulama (CAM-LDS'teki gerçek Wazuh alert'leri)

`scripts/validate_engine.py`: Her saldırı adımında Wazuh'un izlediği log dosyaları satır satır motordan geçirildi ve sonuç gerçek alert'lerle karşılaştırıldı.

| Log | Wazuh alert verdi → aynı kural | Wazuh sessiz → motor da sessiz |
|---|---|---|
| auth.log | 407/431 (%94,4) | 112/113 (%99,1) |
| Apache error | 470/512 (%91,8) | 23.730/23.752 (%99,9) |
| Apache access | 153.527/175.163 (%87,6) | *ölçülemez, aşağıya bakın* |
| **Toplam** | | **%89** |

Sıralama seçenekleri (korelasyon eşiği +2 ile):

| Sıralama | Toplam | Apache error |
|---|---|---|
| **önce level 0, sonra yüksekten düşüğe** | **%89,1** | **%91,8** |
| yüksekten düşüğe | %88,9 | %0 |
| dosya sırası | %85,3 | %0 |

Korelasyon eşiği: olay kaybı olmayan error.log'da +2'den sonra sonuç değişmiyor. Web'de eşik büyüdükçe uyum hafifçe artıyor (+4'te %88,3), ama bu Wazuh'un kaybettiği olaylardan kaynaklanan yapay bir etki.

### Neden web'deki "sessiz" satırları saymıyoruz?

Nikto saniyede yüzlerce istek atınca Wazuh ajanının kuyruğu dolmuş: aynı veride Wazuh 242 kez *"Agent event queue is full. Events may be lost"* (kural 203) uyarısı veriyor. Wazuh'un "sessiz" kaldığı ~195 bin web satırının çoğu aslında **hiç işlenmemiş**. Motor bu satırlara "400 hatası" diyor ve bu muhtemelen doğru.

Bu başlı başına bir bulgu: **Yoğun bir taramada Wazuh olayların bir kısmını hiç görmüyor.**

### Kalan farklar

- **Korelasyonun tetiklendiği satır kayıyor** (31151 ↔ 31101): Wazuh olay kaybettiği için sayaçlar birebir aynı ilerlemiyor.
- **"İlk kez görüldü" (`if_fts`) kuralları:** Gerçek Wazuh geçmişi hatırlıyor, motor sıfırdan başlıyor. Bu yüzden `if_fts` varsayılan olarak kapalı.
- CAM-LDS 2025'te üretildi; bizim kural setimiz v4.9.2. Küçük sürüm farkları olabilir.

## Desteklenmeyenler

`<list>` (CDB listeleri), `<time>`/`<weekday>`, `different_*` korelasyonları ve `is_simple_http_request` dışındaki `compiled_rule`'lar. Bu kurallar motorda hiçbir zaman eşleşmez. Şu anki kural setimizde bunlardan hiçbiri kullanılmıyor (`python -m rulelens.rules` raporu).
