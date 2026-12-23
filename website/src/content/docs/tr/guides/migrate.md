---
title: NGINX, Traefik veya Caddy'den geçin
description: Mevcut bir NGINX, Traefik veya Caddy yapılandırmasını geçiş yardımcısıyla bir Ployrix Gateway belgesine çevirin ve geçmeden önce sonucu denetleyin.
---

Geçiş yardımcısı başka bir vekil sunucunun yapılandırmasını okur ve aynı upstream'leri (isteklerin iletildiği arka uç sunucu grupları) ve route'ları (rota) Ployrix Gateway için yazar. Ayrıca neleri çevirmediğini ve nedenini bir raporda yazdırır. Bu rehberde yardımcıyı önizleme modunda çalıştırır, raporu okur, sonucu uygular ve trafiği taşımadan önce eski vekil sunucunuzun yanında denersiniz.

Mevcut yapılandırma dosyanıza ve çalışan bir gateway'e ihtiyacınız var. Yardımcı diğer ürünlerin dosyalarını okuduğu için başka ürünleri adıyla anan tek rehber budur. Yardımcı okuduğu metni asla çalıştırmaz ve izlemez: `include` ile eklenen dosyalar, sertifika dosyaları ve parola dosyaları okunmaz.

## Başlamadan önce

- Girdi en fazla 256 KiB olabilir.
- NGINX: bir `http` bloğu ya da `server` blokları olan bir dosya.
- Traefik: JSON olarak dinamik yapılandırma. YAML'ınız varsa çevirin: `yq -o=json traefik-dynamic.yml > traefik.json`.
- Caddy: JSON. Bir Caddyfile'dan üretin: `caddy adapt --config Caddyfile > caddy.json`.
- HTTPS siteleri için gateway'de önce bir HTTPS listener'ı (dinleyici) ve `acme` bölümü gerekir ([HTTPS rehberi](/tr/guides/https-lets-encrypt/)). Her HTTPS sitesi sonra kendi ACME sertifikasını alır.

## 1. Önizleme

```bash
ployrix-gateway migrate nginx nginx.conf --dry-run
```

`nginx` yerine `traefik` ya da `caddy`, dosya adı yerine kendi dosyanızı yazın. `--dry-run` raporu ve oluşturacağı route'ları yazdırır, hiçbir şey uygulamaz. Yeni route'ların tenant'ını (kiracı) adlandırmak için `--tenant me` ekleyin. Panelde Configuration, Routes, Import yolunu kullanın: kaynağı seçin, metni yapıştırın ya da dosya seçin, önizleyin, sonra uygulayın.

## 2. Raporu okuyun

Rapor iki bölümden oluşur: gözden geçirilecek öğeler (nerede olduklarıyla ve nedenleriyle) ve gateway'in kendi varsayılanlarının zaten karşıladığı ayarlar. İlk bölümü her zaman okuyun. Çevrilenler:

| Kaynak | Neyin neye dönüştüğü |
|---|---|
| NGINX | `upstream` blokları (ağırlıklar, `least_conn`, `ip_hash`, tek değişkenle `hash`), `server_name`, `listen ... ssl`, `location` önekleri ve `=` location'ları, `proxy_pass` (yolla birlikte: önek yeniden yazımı), `return` (durum, HTTPS yönlendirmesi, başka bir origin'e yönlendirme), `root` ve `index`, `try_files ... /index.html`, sabit `proxy_set_header` ve `add_header`, `allow ...; deny all`, `gzip on`, istemci adresi başına `limit_req` |
| Traefik | `Host`, `PathPrefix`, `Path` ve `Method` kuralları, yük dengeleyici servisleri ve `healthCheck` ayarları, `redirectScheme`, www'dan yalın ada `redirectRegex`, `stripPrefix`, özel `headers`, `ipAllowList`, `compress`, `basicAuth` (bcrypt), istemci adresi başına `rateLimit`, `forwardAuth`, `chain` |
| Caddy | host ve yol eşleştiricileri, `reverse_proxy` (`lb_policy` ve aktif sağlık kontrolleriyle), `handle_path`, `redir`, `respond`, `root` ile `file_server`, `encode`, `header`, `basic_auth` (bcrypt) ve 443'teki sunucular için HTTP'den HTTPS'e yönlendirme |

Her zaman raporlanır, asla çevrilmez: düzenli ifadeler, koşullar (`if`), adlandırılmış location'lar, adreslerde ya da başlıklarda değişkenler ve yer tutucular, parola dosyaları, NGINX ve Caddy'deki forward auth ve TCP ile UDP.

## 3. Kendiliğinden hiçbir şey açılmaz

Bir çeviri, kaynağın reddettiği hiçbir şeyi sunmaz. Erişimi kısıtlayabilecek bir şey çevrilemiyorsa, kapsadığı route dışarıda bırakılmaz; `403` (NGINX `internal` location için `404`) yanıtı verir. Karşılığı olmayan bir işleyici `503` yanıtı verir. Yani ilk içe aktarma eski kurulumunuzdan daha sıkı olabilir. Rapor bunun nerede olduğunu söyler. Bu öğeleri elle düzeltin, sonra uygulayın.

## 4. Uygulayın ve karşılaştırın

```bash
ployrix-gateway migrate nginx nginx.conf
```

Route'lar yeni bir yapılandırma sürümü olarak uygulanır; bu yüzden `ployrix-gateway config rollback <version> --yes` içe aktarmayı geri alır. Kimlikleri `import-` ile başlar: aynı dosyayı yeniden içe aktarmak yalnızca önceki içe aktarmanın yaptıklarını değiştirir. Kendi route'larınızdan birinin zaten sunduğu bir host ve yol raporlanır, asla ele geçirilmez.

DNS'i ya da portları değiştirmeden önce yeni gateway'i eski vekil sunucunun yanında başka portlarda deneyin. İkisine de aynı istekleri gönderin ve durum kodlarını ve başlıkları karşılaştırın:

```bash
curl -si -H 'Host: example.com' http://old-proxy/some/path | head -5
curl -si -H 'Host: example.com' http://new-gateway/some/path | head -5
```

## Bilinen farklar

Bunların hiçbiri kaynağın reddettiği bir şeyi açmaz:

| Fark | Ayrıntı |
|---|---|
| HTTPS arka uçlar | Gateway arka ucun sertifikasını her zaman denetler. NGINX bunu yalnızca `proxy_ssl_verify on` ile yapar, Traefik ve Caddy'de denetim kapatılabilir. Özel ya da kendi imzalı sertifika için upstream'de `tls` ayarlayın ([Uygulamaya HTTPS ile bağlanma](/tr/configure/upstreams/#uygulamaya-https-ile-bağlanma)); rapor yerlerini söyler. |
| `Host` başlığı | Gateway, istemcinin `Host` değerini arka uca gönderir. NGINX, `proxy_set_header Host` ayarlı değilse upstream'in adını gönderir. |
| Hız sınırı aşılınca | Gateway `429` yanıtı verir. NGINX'te `limit_req` varsayılanı `503`'tür. |
| Bilinmeyen host | Gateway, hiçbir route'un adlandırmadığı bir host'a `404` yanıtı verir. NGINX'in varsayılan sunucusu ya da Caddy'nin HTTP'den HTTPS'e yönlendirmesi farklı yanıt verirdi. |
| Yanıt başlıkları | Bir route'un başlıkları arka ucun yanıtlarına eklenir; gateway'in kendi retlerine (`403`, `401`, `429`) eklenmez. |
| Önek eşleştirme | NGINX önekleri adların içinde de eşleşir (`/admin`, `/admin.php` dosyasını da kapsar). Gateway tam yol bölümlerini eşleştirir. |
| Çift eğik çizgi | Yönlendirilen bir yoldaki çift eğik çizgi korunur. Traefik onu birleştirir. |
| Hız sınırları | Kaynağın birkaç route için bir kez saydığı bir sınır, route başına sayılır. |

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| Girdi çok büyük diye reddedildi | 256 KiB'ı aşıyor. Site başına bölün. |
| İçe aktarmadan sonra bir site `403` veriyor | Kısıtlayıcı bir kural çevrilemedi. Yol için rapora bakın. |
| Bir site `503` veriyor | Bir işleyicinin karşılığı yoktu (örneğin PHP için `fastcgi_pass`). Bir `php` eylemi kullanın ([Statik siteler ve PHP](/tr/configure/static-php/)). |
| Traefik için hiçbir şey çevrilmiyor | Girdi YAML. Onu JSON'a çevirin. |

## Sonraki adım

- [Yönlendirme](/tr/configure/routing/)
- [Komut satırı (CLI)](/tr/manage/cli/)
