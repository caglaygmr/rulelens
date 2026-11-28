# 05 — ANN: Model gerçekten öğrendi mi?

İlk testte model %99,9 yakaladı ama test senaryoları eğitimle aynı laboratuvardandı. Gerçekten öğrenip öğrenmediğini görmek için modeli, **hiç dokunmadan** (yeniden eğitmeden, eşiği değiştirmeden), tamamen farklı bir ortamda denedik: **AIT-LDS v1.1** (2020; Horde Webmail + OkayCMS, Debian 9; nikto, hydra, Horde/Exim exploit'leri). Sonuçlar: [ann-bagimsiz-test.md](../ann-bagimsiz-test.md).

## Sonuç: bir kısmı öğrenmiş, bir kısmı kopya çekmiş

| Log | Yakalama | Kesinlik | Yanlış alarm oranı |
|---|---|---|---|
| **access.log** | **%99,2** | **%100** | **%0** |
| error.log | %100 | %100 | %0 |
| syslog | %0 | %0 | %5,3 |
| auth.log | %0 | – | %0 |

### ⚠️ Web: ilk bakışta öğrenmiş (sonradan düzeltildi, aşağıya bakın)

Eğitimde hiç görmediği bir uygulamada (WordPress yerine Horde/OkayCMS) ve hiç görmediği bir tarayıcıda (dirb/WPScan yerine **nikto**), web saldırılarının %99'unu tek bir yanlış alarm bile vermeden yakaladı. Model "dirb'ün User-Agent'ı"nı değil, **taramanın kendisini** öğrenmiş: var olmayan dosyalara peş peşe gelen istekler, `/etc/passwd`, `<script>`, `../` gibi parçalar.

### ❌ syslog: kopya çekmiş (veri sızıntısı)

En emin yanlış alarmlar şunlar:

```
augenrules: No rules
augenrules: backlog 0
```

Bunlar sistemin açılışında yazılan sıradan mesajlar. Eğitimde syslog'un **normal** örnekleri hep AIT'den, **saldırı** örnekleri hep CAM-LDS'ten geliyordu. CAM'in test ortamı sık sık yeniden başlatıldığı için bu açılış mesajları sadece "saldırı" tarafında vardı. Model "saldırı nedir"i değil, **"bu mesaj CAM ortamına mı benziyor"**u öğrenmiş.

İlk testte bu sorun görünmedi, çünkü test senaryoları da aynı iki ortamdan geliyordu: ezberlenen fark testte de aynen geçerliydi. Bu, önceden uyardığımız riskin gerçekleşmiş hali. Bunu ancak **tamamen bağımsız bir veri seti** ortaya çıkarabilirdi.

Kaçırılanlar ise eğitimde hiç görülmemiş uygulama mesajları (Horde, dovecot). Model bunlar hakkında bir şey bilmiyor.

### ❌ auth.log: tek satırla öğrenilemeyecek bir şey

Kaçırılan auth saldırılarının hepsi hydra brute force'u:

```
pam_unix(dovecot:auth): authentication failure; ... ruser=daryl rhost=IP
```

Tek başına bu satır **normal**: herkes ara sıra şifresini yanlış girer. Saldırıyı saldırı yapan, aynı kaynaktan dakikada yüzlerce gelmesi. Model satırlara **tek tek** baktığı için bunu göremez. Eğitimdeki auth saldırıları da sadece su/sudo ile yetki yükseltmeydi; model brute force hiç görmedi.

Bu iş için zaten doğru araç var: Wazuh'un **korelasyon kuralları** (`frequency`/`timeframe`, ör. 5712 "brute force").

## Ne öğrendik?

1. **Aynı kaynaktan gelen test, ezberi ortaya çıkaramaz.** Model ancak farklı bir ortamda test edilince gerçek başarısı görülür.
2. **Bir sınıfın örnekleri tek bir ortamdan geliyorsa, model o ortamı öğrenir.** syslog'da normal ve saldırının ikisi de aynı ortamlardan gelmeli.
3. **Tek satıra bakan bir model, hacimle tanımlanan saldırıları göremez** (brute force, tarama hızı). Bunlar korelasyon kurallarının işi.

## Karar seçenekleri

- **ANN'i web loglarıyla sınırlamak:** Model web'de kanıtlanmış şekilde çalışıyor. Kural yazıcı da web logları için kural üretir.
- **syslog'u düzeltmek:** CAM'in syslog'unda saldırı adımı dışında kalan sistem mesajlarını "normal" olarak eklemek ya da syslog'u eğitimden çıkarmak.
- **auth.log:** Tek satırlık ANN yerine Wazuh'un korelasyon kurallarına bırakmak.

## Güncelleme 1: User-Agent ezberi

Web'deki başarı da kısmen ezberdi. Sıradan istekleri farklı tarayıcılarla denediğimizde aynı istek Linux Firefox ile 0.002, Windows Chrome ile 0.999 aldı. Eğitimdeki simüle kullanıcıların hepsi Linux tarayıcıları kullanıyordu. AIT v1.1 de aynı ekibin benzer tarayıcılarıyla üretildiği için bağımsız test bunu yakalayamadı.

Düzeltme: web satırı `METOT URL DURUM` biçimine indirgendi (User-Agent, Referer, IP, zaman ve boyut atıldı). Bağımsız testte web: yakalama %94, kesinlik %97, yanlış alarm oranı %0,17.

## Güncelleme 2: "normal" siteye özgüdür

Düzeltilmiş model hâlâ tanımadığı sitelerin sıradan sayfalarına (`/blog/2024/hello-world`) alarm veriyordu. URL kelimelerini maskelemeyi denedik; yanlış alarmlar azalmadı, sadece başka URL'lere kaydı. Bu yüzden geri aldık.

Sonuç: Web'de "normal" her siteye göre değişir. Model korunan sitenin kendi normal trafiğiyle eğitilmeli. Bunu test ettik ([ann-siteye-ozel.md](../ann-siteye-ozel.md)): AIT v1.1'in 4 sunucusunda, sitenin ilk 3 günüyle eğitip sonraki 3 günde test ettik. Sonuç: yakalama %90,1, kesinlik %100, ~274 bin normal satırda 2 yanlış alarm. Başarının çoğu nikto'dan geliyor (%94); az sayıdaki webshell satırında model hâlâ zayıf (≤ %43), hydra ise tek satırda görünmüyor (%0).

## Ne öğrendik (özet)

1. Aynı kaynaktan gelen test ezberi ortaya çıkaramaz; farklı ortamlarla ve elle hazırlanmış denemelerle sınamak gerekir.
2. Bir sınıfın örnekleri tek bir ortamdan geliyorsa model o ortamı öğrenir (syslog, User-Agent).
3. Web anomali tespiti siteye özgüdür: genel saldırı bilgisi + sitenin kendi normali.
4. Hacimle tanımlanan saldırılar (brute force, tarama hızı) korelasyon kurallarının işidir.
