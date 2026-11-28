# 03 — CAM-LDS: saldırı çeşitliliği ve Wazuh'un tepkisi

## Neden ikinci bir veri seti?

AIT-LDS'te tüm saldırılar aynı script'in 8 tekrarı: 256 webshell satırı aslında aynı webshell'in 8 kopyası. Bu veriyle eğitilen bir model gerçek dünyada farklı saldırıları kaçırır. CAM-LDS (AIT, Mart 2026) bu eksiği kapatıyor:

- **13 MITRE taktiği, 81 teknik** (etiketlerde alt teknikleriyle birlikte 97 farklı ID), 883 saldırı adımı
- 7 senaryo ve varyantları: ZoneMinder exploit, PwnKit, rootkit, hydra ile brute force, ransomware, Docker container escape, keylogger...
- Her adım için **Wazuh alert'leri** (`alerts.json`) ve Suricata alert'leri (`fast.log`)
- Lisans CC BY 4.0

**Eksikleri:**
- **Normal trafik yok.** Normal davranışı yine AIT'den alıyoruz.
- Etiketler satır bazında değil, **adım bazında** (zaman aralığı). Bir adım klasöründeki logların hepsi o adıma ait sayılır. `manifestations_filtered` sürümünde normal sistem gürültüsü zaten ayıklanmış.

## Ne indirdik?

`manifestations_filtered.zip` (214 MB) içinden sadece `steps/` klasörünü aldık; `techniques/` ve `sequences/` aynı logların farklı gruplanmış kopyaları. İndirilen ~35 MB, diskte 44 MB tutuyor (`scripts/download_cam.py`).

Bir adım klasörü şöyle görünüyor:

```
steps/1_sudo_sshkey-5/
├── attacker/logs/attackmate.json    ← etiket: "techniques": "T1190,T1059.006"
├── videoserver/logs/access.log.1     ← hedefte oluşan loglar
├── videoserver/logs/log/audit/audit.log
├── ...
└── wazuh/logs/alerts/alerts.json     ← Wazuh'un tepkisi (sadece alert varsa bulunur)
```

## Ön ölçüm: Wazuh ne kadarını yakalıyor?

> ⚠️ **Düzeltme:** Bu ön ölçüm Wazuh'un kendi iç uyarılarını (203/202 "ajan kuyruğu doldu") ve Suricata korelasyonlarını (20151/20152) yanlışlıkla tespit saydı. Doğru sonuçlar için [kapsam raporuna](../kapsam-raporu.md) bakın: 46/637 adım (%7) yakalandı.

Suricata'dan Wazuh'a aktarılan alert'ler (`groups: suricata`) hariç, yani sadece Wazuh'un kendi host kuralları:

| | Adım |
|---|---|
| Teknik etiketi olan adım | 869 |
| Hedef sistemde log bırakan | 639 |
| … Wazuh alert'i olan (level ≥ 1) | 167 (%26) |
| … level ≥ 7 | **66 (%10)** |
| … level ≥ 10 | 50 (%8) |

97 tekniğin **73'ünde** Wazuh, hedefte iz bırakılan adımların hiçbirinde level 7 veya üstü vermemiş. Bazı örnekler:

| Teknik | Ne |
|---|---|
| T1486 | Ransomware (veri şifreleme) |
| T1110.001 | Şifre tahmini (hydra ile brute force) |
| T1014 | Rootkit |
| T1003 | Kimlik bilgisi çalma |
| T1068 | Yetki yükseltme açığı istismarı |
| T1053.003 | Cron ile kalıcılık |
| T1098.004 | SSH authorized_keys ile kalıcılık |
| T1070.003/.004 | Komut geçmişini ve dosyaları silerek iz gizleme |

## Dikkat edilecekler

- Bu ölçüm **CAM-LDS'teki Wazuh kurulumuna** ait: hangi logların Wazuh'a gönderildiği ve auditd kuralları sonucu etkiler. Bazı "kaçırmalar" eksik kuraldan değil, Wazuh'a hiç gönderilmemiş bir logdan kaynaklanıyor olabilir. Kapsam raporunda bu ikisini ayırmamız gerekecek: *log Wazuh'a ulaştı ama kural yok* ↔ *log hiç ulaşmadı*.
- CAM-LDS 2025'te üretildi, muhtemelen bizim v4.9.2 kural setimizden daha yeni bir Wazuh sürümüyle. Eşleştirme motorunu bu veride kullanmadan önce sürüm farkını kontrol etmeliyiz.
- Bazı adımlar (keşif, ağ taraması) hedefte hiç log bırakmıyor (230 adım). Bunlar host loglarıyla tespit edilemez; ağ tarafının (Suricata) işi.

## Eski veriler ne olacak?

Hepsi duruyor; hiçbiri gereksiz değil:
- **AIT-LDS:** normal trafik ve satır bazında etiket sağlayan tek kaynağımız.
- **Wazuh kuralları:** eşleştirme motoru ve kural analizörü için gerekli.
