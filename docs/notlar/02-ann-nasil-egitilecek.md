# 02 — ANN'i nasıl eğiteceğiz?

> Bu not bir plan. 3. haftada kodlarken güncellenecek.

## Önce temel sorun: etiketimiz yok

Normal bir sınıflandırma problemi şöyle işler: binlerce örnek ver, her birinde "bu riskli / bu değil" etiketi olsun, model öğrensin (**supervised learning**).

Bizim loglarımızda böyle bir etiket yok. Wazuh'un level'ını etiket olarak kullanamayız, çünkü amacımız zaten Wazuh kurallarının **kaçırdığı** şeyleri bulmak. Kuralları etiket diye kullanırsak model sadece kuralları taklit eder ve hiçbir açık bulamaz.

İlk çözüm fikri: **Autoencoder** ile **unsupervised (etiketsiz) öğrenme**.

## Güncelleme: etiketli veri bulduk — AIT Log Data Set

Sorun etiketin **kurallardan** gelmesiydi. **AIT-LDS v2.0** veri setinde etiket **saldırının kendisinden** geliyor. Avusturya Teknoloji Enstitüsü 8 test ortamı kurmuş; 4–6 gün boyunca normal kullanıcı trafiği simüle edip arada saldırılar yapmış. Hangi log satırının saldırıya ait olduğunu da ayrı "ground truth" dosyalarında satır numarasıyla vermiş:

```json
{"line": 1860, "labels": ["attacker_change_user", "escalate"], ...}
```

Etiketler de aslında "etiketleme kuralları" ile üretilmiş. Ama bu kurallar saldırganın ne zaman ne yaptığı bilgisine dayanıyor, Wazuh kurallarına değil. Bu yüzden model Wazuh'u taklit etmiş olmaz.

Bu bize üç şey kazandırıyor:

1. **Supervised model eğitebiliriz:** Bir **MLP sınıflandırıcı**, yani girdiyi alıp "riskli olma olasılığı"nı veren bir sinir ağı.
2. **Normal veri sorunu çözülüyor:** Veri setinde günlerce süren normal trafik de var.
3. **Eksik kuralı ölçebiliyoruz:** Aynı ekip bu logları Wazuh'tan geçirip alert'leri de yayımlamış (**AIT Alert Data Set**). "Etiket saldırı diyor ama Wazuh alert üretmemiş" durumu doğrudan **eksik kural** demek.

Autoencoder'ı yine de tutuyoruz, çünkü iki model farklı şeylerde iyi:

| | MLP sınıflandırıcı (supervised) | Autoencoder (unsupervised) |
|---|---|---|
| Neyi öğrenir? | Etiketli örneklerde gördüğü saldırı türlerini | Normalin neye benzediğini |
| Güçlü yanı | Bilinen saldırılarda genelde daha isabetli | **Hiç görmediği** saldırı türlerini de yakalayabilir |
| Zayıf yanı | Eğitimde olmayan saldırıyı kaçırabilir | Daha çok false positive üretebilir |

İkisini karşılaştırmak projenin ana deneylerinden biri olacak. En ilginç test şu: bir saldırı türünü eğitim setinden bilerek çıkarıp sadece testte kullanmak. Hangi model onu yakalıyor?

### Dikkat edilecekler

- **SSH brute force yok.** Saldırılar: tarama (nmap, WPScan, dirb), webshell (CVE-2020-24186), şifre kırma (John the Ripper, çevrimdışı), privilege escalation, uzaktan komut çalıştırma, veri sızdırma (DNSteal). Bu yüzden kapsamı "SSH brute force"tan **"Linux kimlik doğrulama ve yetki yükseltme"** (`auth.log`: su, sudo, PAM, sshd) olarak genişletmek gerekiyor. Bunlar için gerekli Wazuh kurallarını (syslog, PAM) zaten indirdik.
- **Boyut:** Ortam başına 7–27 GB zip. En küçüğü `russellmitchell`: 7.1 GB zip, 14 GB açılmış hali. Hepsini indirmek yerine zip'in içinden sadece `auth.log` ve etiket dosyalarını çekmeyi deneyeceğiz.
- **AIT-ADS** (Wazuh alert'leri) sadece ~100 MB. Ama içindeki `labels.csv` satır bazında değil, saldırı aşamalarının başlangıç ve bitiş zamanlarını veriyor.
- **Lisans:** AIT-LDS **CC BY-NC-SA 4.0** (ticari olmayan kullanım), AIT-ADS ise **CC BY 4.0**. Veriyi repoya koymuyoruz; sadece indirme script'i ve atıf (makaleleri README'de belirtmek gerekiyor).
- AIT-ADS'teki alert'ler hangi Wazuh sürümüyle üretildi, bunu kontrol etmemiz lazım; bizim kural setimiz v4.9.2.

## Autoencoder sezgisi

Autoencoder, girdisini önce sıkıştırıp sonra tekrar oluşturmaya çalışan bir sinir ağıdır:

```
Girdi (12 sayı) ──► [12 → 6 → 3] ──► darboğaz (3 sayı) ──► [3 → 6 → 12] ──► Çıktı (12 sayı)
                     encoder                                 decoder
```

- Ağa **sadece normal davranış** gösterilir.
- Ağ, normal davranışı 3 sayıya sıkıştırıp geri açmayı öğrenir. Bunu yapabilmek için normalin "kalıplarını" öğrenmek zorundadır.
- Sonra ağa daha önce görmediği türden bir şey verirsen (örneğin bir saldırı) geri oluşturmayı beceremez. Çıktıyla girdi arasındaki fark büyük olur.
- Bu farka **reconstruction error (yeniden oluşturma hatası)** denir. Bizim **risk skorumuz** bu olacak.

Benzetme: Sadece kedi resmi çizmeyi öğrenmiş bir ressama köpek göster. Köpeği kedi gibi çizer; çizimle orijinal arasındaki fark ne kadar büyükse, gösterdiğin şey o kadar "alışılmadık"tır.

## Sinir ağına log veremeyiz, sayı vermeliyiz: özellik çıkarımı

ANN metin anlamaz. Her olayı bir **sayı vektörüne** çevirmemiz gerekiyor.

Tek tek log satırlarına bakmak yerine **zaman penceresi** kullanacağız. Brute force tek bir satır değil, bir davranıştır. Örneğin her kaynak IP için 5 dakikalık pencerede:

| Özellik | Normal kullanıcı | Brute force |
|---|---|---|
| Başarısız giriş sayısı | 0–2 | 40 |
| Farklı kullanıcı adı sayısı | 1 | 25 |
| `Invalid user` oranı | 0 | 0.9 |
| Başarılı giriş var mı | 1 | 0 |
| Başarısızlıktan sonra başarı var mı | 0 | 0 (olursa çok tehlikeli!) |
| Ortalama denemeler arası süre (sn) | 30 | 0.5 |

Log satırlarını gruplamak için **Drain3** kullanacağız. Drain3 binlerce satırı şablonlara ayırır:

```
"Invalid user webmaster from 173.234.31.186"  →  şablon: "Invalid user <*> from <*>"
"Invalid user admin from 5.5.5.5"             →  aynı şablon
```

## Eğitim döngüsü (PyTorch)

Her **epoch**'ta (verinin tamamının bir kez gösterilmesi) şu adımlar tekrarlanır:

1. **Forward pass:** Vektörü ağdan geçir, çıktı al.
2. **Loss:** Çıktı ile girdi arasındaki farkı ölç (MSE: hataların karelerinin ortalaması).
3. **Backpropagation:** Hatanın her ağırlığa ne kadar "suçu" olduğunu hesapla (gradyan).
4. **Optimizer (Adam):** Ağırlıkları hatayı azaltacak yönde biraz değiştir.

Birkaç yüz epoch sonra ağ normali iyi oluşturur hale gelir. Ağ küçük olduğu için MacBook Air'de saniyeler sürer.

## Eşik nasıl seçilir?

Eğitim bittikten sonra normal verilerin hatalarına bakarız. Örneğin bunların %99'u 0.05'in altındaysa, **eşik = 0.05** deriz. Bu eşiğin üstündeki her şey "anomali".

## Veri dengesizliği ⚠️

İlk denediğimiz veri setinde (Loghub OpenSSH, artık kullanılmıyor) 2000 satırda sadece **1** başarılı giriş vardı; neredeyse her şey saldırıydı. Autoencoder'ı eğitecek "normal" veri yoktu. AIT-LDS'te günlerce süren normal trafik olduğu için bu sorun çözüldü. Ama dengesizlik başka bir biçimde sürüyor: web loglarında dirb satırları normal satırlardan ~65 kat fazla (bkz. not 04). Bu, gerçek dünyada da çok sık karşılaşılan bir sorun: **veri dengesizliği (class imbalance)**.

## Değerlendirme

Modelin iyi olup olmadığını anlamak için bir miktar etiketli test verisi gerekecek (elle etiketlenmiş ya da sentetik). Bakacağımız metrikler:

- **Precision:** "Riskli" dediklerinin ne kadarı gerçekten riskli? Düşükse analist boşa yorulur.
- **Recall:** Gerçek risklerin ne kadarını yakaladık? Düşükse saldırı kaçar.

Bir de baseline ile karşılaştıracağız: **Isolation Forest** (klasik ML ile anomali tespiti). ANN onu geçemiyorsa ANN kullanmanın anlamı yok. Dürüst bir proje bunu da raporlar.

## Sonra: ANN → kural

ANN "bu IP riskli" der ama nedenini söylemez. Riskli bulduklarıyla bir **karar ağacı** eğitip şuna benzer kurallar çıkaracağız:

```
EĞER farklı_kullanıcı_sayısı > 10 VE başarılı_giriş == 0 → riskli
```

Bu koşul doğrudan bir Wazuh kuralına çevrilebilir (`frequency`, `timeframe`, `same_source_ip`). Bu kısım 4. haftanın konusu.
