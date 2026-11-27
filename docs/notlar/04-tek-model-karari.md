# 04 — Tek model kararı: çok sınıflı MLP + risk skoru

## Karar

Tek bir ANN (MLP) her log satırı için **hangi saldırı türü olduğunu** (multi-class) tahmin edecek. Bundan bir **risk skoru** türetilecek.

```
Log satırı ──► özellik vektörü ──► MLP ──► softmax ──► [P(normal), P(dirb), ..., P(dns_exfiltration)]
                                                              │
                                     risk = Σ  P(sınıf) × önem(sınıf)
```

**Softmax** ağın ham çıktılarını toplamı 1 olan olasılıklara çevirir. Örneğin `normal %10, webshell %85, dirb %5`.

**Risk skoru neden böyle?** Model "%50 dirb, %50 webshell" diyorsa ikisinin ortalaması alınır ve kararsız ama tehlikeli bir olay yüksek risk alır. Önem değerleri MITRE aşamasına ve Wazuh level'ına göre belirlenir: normal=0, tarama 3–5, webshell 12–14.

> ⚠️ Dikkat: Sinir ağlarının softmax olasılıkları genelde **aşırı özgüvenlidir**; model %99 dese de gerçekte o kadar emin olmayabilir. Risk skoru bu olasılıklara dayandığı için ileride **kalibrasyon** (ör. temperature scaling) kontrol edilecek.

**Autoencoder yedek görevde:** Sadece normal veriyle eğitilir. MLP "normal" deyip autoencoder "bu tuhaf" derse olay **bilinmeyen saldırı adayı** olarak işaretlenir. MLP sadece bildiği sınıfları tanıyabilir; autoencoder bu kör noktayı kapatır.

## Sınıflar

| # | Sınıf | Kaynak etiketler |
|---|---|---|
| 0 | normal | etiketsiz satırlar |
| 1 | dirb | dirb (örneklem alınacak) |
| 2 | wpscan | wpscan |
| 3 | dns_scan | dns_scan |
| 4 | network_scan | service_scan + network_scan + traceroute |
| 5 | webshell | webshell_upload + webshell_cmd (web ve DNS) |
| 6 | privilege_escalation | attacker_change_user + escalated_* (auth + audit) |
| 7 | dns_exfiltration | dnsteal (örneklem alınacak) |

Dışarıda kalanlar: `crack_passwords` (bir log satırı değil, CPU zaman serisi) ve `attacker_vpn` (normal VPN girişinden ayırt edilemiyor).

## İndirilen veri (8 senaryo, doğrulandı)

~45 MB indirildi. Diskte gzip'li olarak **52 MB** tutuyor; açılmış hali ~1 GB olurdu. Okurken `rulelens.data.iter_lines()` dosyayı bellekte açıyor, diske açılmış hali hiç yazılmıyor.

| Kaynak | Toplam satır | Önemli etiketler |
|---|---|---|
| DNS (dnsmasq) | 2.643.371 | dnsteal 372.904 · dns_scan 3.305 · service_scan 1.623 · network_scan 628 · webshell_cmd 78 · traceroute 32 |
| Web access | 1.737.425 | dirb 1.684.118 · wpscan 27.527 · webshell_cmd 154 · service_scan 84 · webshell_upload 24 |
| Web error | 5.503 | dirb 5.355 · wpscan 144 |
| auth.log | 3.009 | escalated_command 64 · attacker_change_user 38 |
| audit.log | 30.124 | escalated_command 83 · attacker_change_user 62 · dnsteal 16 |

Kontrol: Etiketlerdeki tüm satır numaraları ilgili log dosyasının içinde kalıyor.

## Sınıf dağılımı (8 senaryo, etiketli satırlar)

Ham etiketler `src/rulelens/data/labels.py` ile sınıflara çevrildi:

| Sınıf | Satır |
|---|---|
| dirb | 1.689.485 |
| dns_exfiltration | 372.920 |
| wpscan | 27.735 |
| dns_scan | 3.305 |
| network_scan | 2.367 |
| webshell | 256 |
| privilege_escalation | 239 |

Her etiketli satır bir sınıfa düşüyor: tanımsız etiket yok, "türü belirsiz" satır yok.

## Veri setini kurarken dikkat edilecekler

**1. Web'de normal trafik azınlıkta.** 1,74 milyon web satırının 1,68 milyonu dirb; geriye **~25 bin normal satır** kalıyor. Bu yüzden dirb'den örneklem almak zorunlu. Aksi halde model her şeye "dirb" diyerek %97 doğruluk elde eder ve hiçbir şey öğrenmemiş olur. Bu da **accuracy'nin neden yanıltıcı bir metrik olduğunun** klasik örneği. Bunun yerine sınıf bazında precision/recall ve **macro-F1** kullanacağız.

**2. Bir satırın birden fazla etiketi olabiliyor.** Örneğin `["attacker_http", "dirb", "foothold"]`. Etiketlerin çoğu (`foothold`, `attacker_http`, `escalate`, `attacker`) saldırı türünü değil, sadece **saldırının aşamasını** söylüyor; bunları yok sayıyoruz. Geriye kalan etiketler birden fazla sınıfı gösterirse **en tehlikeli olan kazanır**: privilege_escalation > webshell > dns_exfiltration > wpscan > dirb > dns_scan > network_scan.

Ölçtüğümüzde şu anki veride iki farklı sınıfa birden giren satır **çıkmadı**; kural yeni senaryolar için bir emniyet. Kodda beklenmedik bir etiket görülürse hata veriliyor (`ValueError`), sessizce "normal" sayılmıyor.

**3. audit.log'daki 16 `dnsteal` satırı** (veri sızdırma servisinin başlatılması) `dns_exfiltration` sınıfına katıldı.

## Değerlendirme: neden senaryo bazında bölüyoruz?

6 senaryo eğitim, 2 senaryo test. Satırları rastgele bölseydik aynı saldırı oturumunun satırları hem eğitimde hem testte olurdu. Model o oturumu ezberler, sonuç yapay olarak yüksek çıkardı. Senaryo bazında bölmek "**hiç görmediği bir şirket ağında** çalışır mı?" sorusunu test eder.

Bedeli şu: Nadir sınıflar testte çok az örnekle temsil edilecek. Örneğin privilege_escalation tüm veride ~250 satır, senaryo başına ~30. Bu yüzden sonuçları raporlarken örnek sayılarını da vereceğiz.
