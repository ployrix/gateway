---
title: Doctor
description: "Bir yapılandırma, çalışan bir gateway, sunucu ve genel adlar için salt okunur tanılama; bulgular, kanıtlar ve çözümlerle."
---

Doctor bir denetleyicidir. Yapılandırmanıza, çalışan bir gateway'e, makineye ve genel alan adlarınıza bakar; neyin yanlış, neyin kırılgan ve neyin daha iyi olabileceğini söyler. Her bulgunun bir kanıtı (ne gördüğü) ve somut bir çözümü vardır.

Bir gateway'i yayına almadan önce, bir değişiklikten sonra ve bir şeyler ters gittiğinde çalıştırın. Komut satırı yalnızca okur. Hiçbir zaman bir şey değiştirmez. Sonunda okuyabileceğiniz ya da bir CI işine verebileceğiniz bir rapor elde edersiniz. Doctor vekil sunucunun değil, yönetim programının (`ployrix-gateway-admin`) bir parçasıdır; böylece vekil sunucu programı küçük kalır.

## Çalıştırma

En hızlı denetim kendi dosyanızınkidir:

```bash
ployrix-gateway-admin doctor --config /etc/ployrix-gateway/gateway.json --no-host
```

Headless bir kurulumda `ployrix-gateway-admin` komutu yoktur: kurulum programı yönetim programını sunucuya yalnızca panel ve terminal modunda koyar ve vekil sunucu (`ployrix-gateway doctor`) Doctor'u bu programa devreder. Doctor'u bunun yerine sürüm klasöründen çalıştırın; orada yönetim programı `ployrix-gateway-admin-linux-x86_64` ya da `ployrix-gateway-admin-linux-aarch64` adını taşır:

```bash
./ployrix-gateway-admin-linux-$(uname -m) doctor --config /etc/ployrix-gateway/gateway.json --no-host
```

Bu sayfadaki diğer örnekler de `ployrix-gateway-admin` yerine bu adla aynı şekilde çalışır.

Bu dosya yalnızca headless modda vardır (ya da `--config` ile kendiniz başlattığınız gateway için). Panel ve terminal modunda kurulum programı `gateway.json` yazmaz: gateway, panelin uyguladığı yapılandırmayı sunar ve olmayan bir `--config` dosyasıyla Doctor `3` ile çıkar. Bunun yerine Doctor'u çalışan gateway'e yönetim soketi üzerinden yöneltin. Belirteç dosyasını root ve `ployrix-gateway` grubu okuyabilir; bu yüzden `sudo` kullanın:

```bash
sudo ployrix-gateway-admin doctor --no-host \
  --gateway-admin unix:/run/ployrix-gateway/admin.sock \
  --gateway-token-file /etc/ployrix-gateway/admin-token
```

Bu iki seçenek canlı yapılandırmayı okur (`GET /config`). Belge denetimleri ve `--fix --dry-run`, `--config` ile olduğu gibi çalışır; yalnızca `--probe-upstreams` için `--config` gerekir.

Küçük bir dosya için gerçek çıktı (tablonun ilk satırı önem derecesini, `WARNING`, sonra denetim kimliğini `CFG-003`, konuyu ve bulguyu gösterir):

```text
Ployrix Doctor: config (/c/g.json)

SEVERITY   CHECK     SUBJECT                            FINDING
WARNING    CFG-003   limits.protection                  overload protection is off on public listeners
                     evidence: limits.protection is off; public listeners: web; no total connection, tenant or route limit
                     expected: limits.protection: standard (or adaptive) on a gateway reachable from the internet
                     fix: Set limits.protection to "standard" (CONFIGURATION.md, "Protection profiles").
                     risk: A host that really serves more than 50,000 connections or 2,048 requests in flight on one route must raise those limits explicitly.
                     (a configuration change is proposed: --fix --dry-run)

0 critical, 1 warning, 0 recommendation, 7 passed, 0 unknown (7 passed not shown; --verbose shows them)
```

Önerilen değişikliğin ne olacağını, uygulamadan görmek için:

```bash
ployrix-gateway-admin doctor --config gateway.json --no-host --fix --dry-run
```

```text
Proposed changes (dry run):
~ /limits/protection  (unset) -> "standard"   [CFG-003]
The changed document validates. Nothing was written: apply changes in the panel (versioned, with rollback and audit).
```

`--dry-run` olmadan `--fix` komut satırında reddedilir. Bir çözüm panelde uygulanır; orada geri alabileceğiniz yeni bir yapılandırma sürümü olur.

## Doctor neye bakar

En az bir kaynak vermelisiniz. Kaynakları birleştirebilirsiniz.

| Seçenek | Ne okur | Ağ kullanımı |
|---|---|---|
| `--config <file>` | Belgeyi (en fazla 32 MiB), adlandırdığı sertifika ve anahtar dosyalarını ve ACME'nin sakladığı sertifikaları. | Yok. `--probe-upstreams` ile her upstream target'ına bir TCP bağlantısı açar ve hiçbir şey göndermez. |
| `--gateway-token-file <file>`, `--gateway-admin <addr or unix:/path>` | Çalışan gateway'i: `GET /status`, `GET /providers`, `GET /config`. Varsayılan adres `127.0.0.1:9901`. | Yalnızca yönetim API'si. |
| (sunucu) | Varsayılan olarak açık, `--no-host` atlar. Açık dosya sınırları, cgroup belleği ve CPU'su, dinleyen portlar, boş disk alanı, Docker daemon dosyası, saat eşitleme durumu. | Yok. Yalnızca Linux. |
| `--domain <name>` (en fazla 20) | Adın genel DNS'i, TCP'si, TLS'i ve yönlendirmelerle birlikte `http://` ve `https://` için `GET`. | Sınırlı sayıda dışarı giden istek. |

Diğer seçenekler:

| Seçenek | Anlamı |
|---|---|
| `--security`, `--performance` | Yalnızca o alanın denetimlerini tutar. Üçüncü alan güvenilirliktir. |
| `--json` | Makinenin okuyabileceği bir rapor (`"schema": "ployrix-doctor/1"`). Alanlar yalnızca eklenir. |
| `--verbose` | Geçen denetimleri de listeler. |
| `--ca-bundle <file>` | Genel denetimler için ek bir güvenilen kök sertifika kümesi. |
| `--allow-private` | Özel adreslerin (kendi iç adlarınızın) denetimine izin verir. Metadata adresleri için asla mümkün değildir. |

Yalnızca gateway'in kurulu olduğu bir sunucuda, aynı sürümün yönetim programını çalıştırın. Bir veri klasörüne ya da çalışan bir panele ihtiyaç duymaz.

## Sonucu okuma

Her bulgunun bir önem derecesi vardır:

| Önem derecesi | Anlamı |
|---|---|
| `critical` | Bir şey bozuk ya da bozulmak üzere. Önce bunu düzeltin. |
| `warning` | Geçerli ama riskli ya da kırılgan. |
| `recommendation` | Bir iyileştirme. |
| `passed` | Denetim sorun bulmadı. |
| `unknown` | Doctor'un kanıtı yoktu (örneğin denetim Linux gerektiriyor ya da dosya hesabınız tarafından okunamıyor). |

Bulgu kimliği (`CFG-003`) denetimi adlandırır. Kimlikler bir grupla başlar: `CFG` belge, `TLS` sertifikalar; `LIVE`, `ACME`, `UPS`, `PRV` ve `CACHE` çalışan gateway; `RES` ve `HOST` makine; `DNS`, `NET`, `HTTP`, `SEC`, `PERF` genel adlar. Her birinin ne bulduğunu içeren tam liste [DOCTOR.md](https://github.com/ployrix/gateway/blob/main/docs/DOCTOR.md#checks) dosyasındadır.

### Çıkış durumu

| Durum | Anlamı |
|---|---|
| `0` | Öneri düzeyinin üstünde hiçbir şey yok. |
| `1` | En az bir uyarı, kritik bulgu yok. |
| `2` | En az bir kritik bulgu. |
| `3` | Doctor çalışamadı: hatalı argümanlar ya da okunamayan bir `--config` veya `--ca-bundle`. `--json` ile nedeni `error` alanındadır. |

Doctor hiçbir zaman soru sormaz. Bir CI işi `ployrix-gateway-admin doctor --config gateway.json --no-host --json` çalıştırıp `2` durumunda, ya da `1` durumunda da, başarısız olabilir.

## Sık görülen bulgular ve yapılacaklar

| Kimlik | Ne der | Ne yapmalı |
|---|---|---|
| `CFG-001` | Belge ayrıştırılamıyor ya da doğrulanamıyor. | Kanıtta adı geçen alanları düzeltin. |
| `CFG-003` | Genel bir listener'da aşırı yük koruması kapalı. | `"limits": {"protection": "standard"}` ayarlayın ([Sınırlar](/tr/configure/limits/)). |
| `CFG-004` | Güvenlik başlığı politikası olmayan HTTPS rotaları. | `"security_headers": {"profile": "standard"}` ekleyin ([Güvenlik ayarları](/tr/configure/security/)). |
| `CFG-009` | Bir upstream'in başarısız target'larının nasıl atlandığı. | Bir şey yapmanız gerekmez, bu yerleşiktir. `health_check`, henüz hizmet veremeyen bir target'ı da fark eder ([Upstream'ler](/tr/configure/upstreams/)). |
| `TLS-001` | Bir sertifika dosyası eksik ya da sertifika içermiyor (kritik). Dosya yalnızca Doctor'un çalıştığı hesap tarafından okunamıyorsa (gateway'in kendi `0600` dosyaları, panelden içe aktarılan sertifikalar için), sonuç bir sertifika sorunu değil, `unknown` olur. | Yolu ya da içeriği düzeltin. `unknown` sonucu için Doctor'u gateway'in kullanıcısıyla ya da root olarak çalıştırın; dosyaları başkalarının okuyabileceği hale getirmeyin. |
| `TLS-002` | Bir sertifikanın süresi doldu ya da yakında doluyor. | Yenileyin. ACME için bkz. `ACME-001`. |
| `ACME-001` | Bir ACME sertifikası başarısız oluyor. | DNS'i ve 80. portu denetleyin ([HTTPS rehberi](/tr/guides/https-lets-encrypt/)). |
| `UPS-001` | Bir target sağlıksız. | Uygulamayı başlatın ya da sağlık path'ini düzeltin. |
| `RES-001` | Açık dosya sınırı, bağlantı sınırları için fazla düşük. | Unit dosyasında `LimitNOFILE` değerini yükseltin ya da sınırları düşürün. |
| `HTTP-001` | `http://`, `https://` adresine yönlendirmiyor. | Bir `redirect_https` rotası ekleyin ([Yönlendirmeler](/tr/guides/redirects/)). |

## Panelde ve terminal arayüzünde

Panelde (Doctor) ya da terminal arayüzünde (`9` numaralı ekran) yapılandırılmış bir alan adını seçip aynı denetimleri çalıştırabilirsiniz. Otomatik çözümü olan bir bulgu için önizleme yapın (önceki ve sonraki hali, riskiyle birlikte) ve yeni bir yapılandırma sürümü olarak uygulayın. Önizlemeden sonra yapılandırma değiştiyse (bir çakışma) panel uygulamayı reddeder: taramayı yeniden çalıştırın. CLI'de `ployrix-gateway diagnostics run`, motoru çalışan gateway'e karşı çalıştırır ve kritik bir bulguda `7` ile çıkar.

## Çalıştırmak güvenli mi?

Doctor dosyaları, yönetim API'sindeki `GET` isteklerini ve yoklama `GET` isteklerini okur. Hiçbir zaman yazmaz, hiçbir program çalıştırmaz, yönetim belirtecinizi ya da özel anahtarlarınızı asla yazdırmaz ve yazdırdığı her şeyden denetim karakterlerini temizler. Her adı bir kez çözümler ve siz izin vermedikçe özel ve metadata adreslerini reddeder. Yalnızca verdiğiniz adlarla, çalıştırma başına en fazla 20 tanesiyle ve sabit zaman sınırlarıyla iletişim kurar. Ayrıntılar [DOCTOR.md](https://github.com/ployrix/gateway/blob/main/docs/DOCTOR.md) dosyasındadır.

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| Çıkış `3` | Hatalı bir seçenek ya da okunamayan bir dosya. Mesaj onu adlandırır. |
| `LIVE-001` kritik | Yönetim API'si cevap vermiyor ya da belirteci reddediyor. `--gateway-admin` adresini ve belirteç dosyasını denetleyin. |
| Çok sayıda `unknown` sunucu denetimi | Doctor Linux dışında bir sistemde ya da gateway'in hesabıyla çalışmıyor. |
