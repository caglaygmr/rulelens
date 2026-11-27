# 01 — Wazuh kuralları nasıl çalışır?

## Bir log Wazuh'a geldiğinde ne olur?

```
Ham log  ──►  Decoder  ──►  Kurallar  ──►  Alert (ya da sessizlik)
```

1. **Decoder** logu parçalara ayırır: hangi program yazmış (`sshd`), kaynak IP ne, kullanıcı adı ne.
2. **Kurallar** bu parçalara bakar ve "bu olay ne kadar önemli?" sorusunu cevaplar.
3. Kuralın **seviyesi (level)** yeterince yüksekse alert üretilir.

Örnek log:
```
Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186
```

## Kurallar bir ağaçtır

Wazuh kuralları tek tek değil, **zincir halinde** çalışır. Gerçek bir örnek (`0095-sshd_rules.xml`):

```
5700  (level 0)  "Bu bir sshd mesajı"            ← kök: sadece gruplar, alert yok
  └── 5710  (level 5)   "Var olmayan kullanıcı ile giriş denemesi"
        └── 5712  (level 10)  "120 saniyede aynı IP'den 8 kez → brute force"
```

- `<if_sid>5700</if_sid>` → "Bu kural ancak 5700 tetiklendiyse çalışır."
- `<match>illegal user|invalid user</match>` → logda bu metinlerden biri geçiyor mu?
- `<if_matched_sid>5710</if_matched_sid>` + `frequency="8" timeframe="120"` + `<same_source_ip />` → **korelasyon kuralı**. Tek bir loga değil, bir zaman penceresindeki loglara bakar.

Tek bir yanlış şifre denemesi normaldir (level 5). Aynı IP'den 2 dakikada 8 deneme ise saldırıdır (level 10). Kural yazmanın sanatı bu eşikleri doğru belirlemekte.

## Seviyeler (level)

| Seviye | Anlamı |
|---|---|
| 0 | Sessiz. Sadece sınıflandırma için, alert üretmez |
| 2–4 | Düşük öncelikli sistem bildirimleri |
| 5–7 | Kullanıcı hatası, başarısız giriş gibi şeyler |
| 8–11 | Dikkat edilmesi gereken olaylar |
| 12–15 | Yüksek önem; saldırı olma ihtimali çok yüksek |

Kural setimizde 202 kuralın 70'i level 0. Bunlar alert üretmez, diğer kuralların zemini olarak "sınıflandırıcı" görevi görür.

## MITRE ATT&CK

`<mitre><id>T1110.001</id></mitre>` → Bu kural MITRE ATT&CK'teki **T1110.001 Password Guessing** tekniğini yakalıyor demek. MITRE, saldırganların kullandığı tekniklerin ortak bir kataloğu. 202 kuralın sadece 50'sinde bu eşleme var. Hangi tekniklerin hiç kuralı olmadığını bulmak, "eksik kural" analizinin bir parçası olacak.

## Parser'ımız ne yapıyor?

`src/rulelens/rules/parser.py`:

1. XML dosyalarını okur. Wazuh dosyalarında tek bir kök eleman yok, bu yüzden içeriği sahte bir `<root>` ile sarıyoruz.
2. Her `<rule>` için bir `Rule` nesnesi oluşturur: id, level, ebeveynler, koşullar, MITRE.
3. `children_of()` ile ağacı tersine çevirir: "5700'ün çocukları kimler?"

Bu ağaç ilerisi için kritik: bir kural hiç tetiklenmiyorsa bunun sebebi kuralın kendisi olmayabilir, ebeveyni tetiklenmediği için hiç çalışma fırsatı bulamamış olabilir.

## Dikkat edilecek ayrıntılar (eşleştirme motorunda lazım olacak)

- Wazuh'ta `<match>` **büyük/küçük harfe duyarsızdır**. Kuralda `invalid user` yazıyor, logda `Invalid user` geçiyor ve yine eşleşiyor.
- `<match>` içindeki `|` "veya" demek, `^` ise "satır başında" demek. Bu tam bir regex değil, Wazuh'un kendi basit sözdizimi.
- `ignore="60"`: kural tetiklendikten sonra 60 saniye boyunca tekrar alert üretmez (gürültüyü azaltmak için).
