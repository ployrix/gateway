---
title: NGINX, Traefik veya Caddy'den geçin
description: Mevcut bir NGINX, Traefik veya Caddy yapılandırmasını geçiş yardımcısıyla bir Ployrix Gateway belgesine çevirin ve geçmeden önce sonucu denetleyin.
---

Geçiş yardımcısı başka bir vekil sunucunun yapılandırmasını okur ve aynı upstream'leri (isteklerin iletildiği arka uç sunucu grupları) ve route'ları (rota) Ployrix Gateway için yazar. Ayrıca neleri çevirmediğini ve nedenini bir raporda yazdırır. Bu rehberde yardımcıyı önizleme modunda çalıştırır, raporu okur, sonucu uygular ve trafiği taşımadan önce eski vekil sunucunuzun yanında denersiniz.

Mevcut yapılandırma dosyanıza ve çalışan bir gateway'e ihtiyacınız var. Yardımcı diğer ürünlerin dosyalarını okuduğu için başka ürünleri adıyla anan tek rehber budur. Yardımcı okuduğu metni asla çalıştırmaz ve izlemez: `include` ile eklenen dosyalar, sertifika dosyaları ve parola dosyaları okunmaz.

## Başlamadan önce

- Gateway eski vekil sunucuyla aynı sunucuda olabilir; siz geçene kadar başka portlarda çalışır: bkz. [Başka bir web sunucusunun yanında](/tr/guides/install-server/#başka-bir-web-sunucusunun-yanında).
- Girdi en fazla 256 KiB olabilir.
- NGINX: bütün siteleri içeren tek bir dosya. Çoğu sunucuda `nginx.conf` siteleri yalnızca `include` ile ekler; 1. adım hepsini bir araya getirir.
- Traefik: JSON olarak dinamik yapılandırma. YAML'ınız varsa çevirin: `yq -o=json traefik-dynamic.yml > traefik.json`.
- Caddy: JSON. Bir Caddyfile'dan üretin: `caddy adapt --config Caddyfile > caddy.json`.
- HTTPS sitelerinin adları Let's Encrypt'ten sertifika alır, her ad kendininkini; yaklaşık yüz addan sonra bir sitenin adları tek sertifikayı paylaşır. `*` içeren bir ad için önce [DNS doğrulaması](/tr/configure/tls-acme/#joker-adlar-ve-dns-01) kurulmalı ya da kendi sertifikanız olmalıdır; o zamana kadar sitesi dışarıda bırakılır ve raporlanır. Gateway'de otomatik sertifikalar henüz açık değilse Let's Encrypt'in [hizmet koşullarını](https://letsencrypt.org/repository/) kabul etmek için `--agree-tos` ekleyin (panelde: kutuyu işaretleyin); içe aktarma onları açar ve 443 portundaki listener'ı (dinleyici) ekler.

## 1. Önizleme

NGINX için önce ana dosyayı ve eklediği siteleri tek bir dosyada toplayın. Debian ve Ubuntu'da:

```bash
cat /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* > sites.conf
```

Sitelerinizin nerede olduğunu `nginx.conf` içindeki `http` bloğunun `include` satırları gösterir. Bu ikisinden başka bir klasördeyseler komutta o klasörü yazın ve onun `include` satırını `sites.conf` içinden silin: okunmayan bir dosyada erişim kuralları olabileceği için yoksa her site `403` yanıtı verir. Klasörlerden birinde böyle bir dosya olmadığını söyleyen bir ileti sorun değildir. Ana dosya başta durur; böylece kuralları (adres listeleri, sınırlar) ardındaki siteler için de geçerli olur.

```bash
ployrix-gateway migrate nginx sites.conf --agree-tos --dry-run
```

`nginx` yerine `traefik` ya da `caddy`, dosya adı yerine kendi dosyanızı yazın. `--dry-run` raporu ve oluşturacağı route'ları yazdırır, hiçbir şey uygulamaz. Kaynakta HTTPS sitesi yoksa ya da gateway'inizde otomatik sertifikalar zaten açıksa `--agree-tos`'u yazmayın. `--tenant me` yeni route'ların sahibini (tenant, kiracı) adlandırır; yazmazsanız ilk route'unuzun sahibi ya da `default` olur. Panelde **Routes**, sonra **Import…** yolunu kullanın: kaynağı seçin, metni yapıştırın ya da dosya seçin, önizleyin, sonra uygulayın.

## 2. Raporu okuyun

Rapor iki bölümden oluşur: gözden geçirilecek öğeler (nerede olduklarıyla ve nedenleriyle) ve gateway'in kendi varsayılanlarının zaten karşıladığı ayarlar. İlk bölümü her zaman okuyun. Parolalar rapora yazılmaz: başlıklar, değişkenler ve koşullar değerleri olmadan (`…`), adresler de içlerindeki kullanıcı adı ve parola olmadan (`***`) gösterilir. Çevrilenler:

| Kaynak | Neyin neye dönüştüğü |
|---|---|
| NGINX | `upstream` blokları (ağırlıklar, `least_conn`, `ip_hash`, tek değişkenle `hash`), `server_name`, `listen ... ssl`, `location` önekleri, `=` ve düzenli ifadeli location'lar, `proxy_pass` (yolla birlikte: önek yeniden yazımı), `return` (durum, HTTPS yönlendirmesi, başka bir origin'e yönlendirme), `root` ve `index`, `try_files ... /index.html`, sabit `proxy_set_header` ve `add_header`, `proxy_hide_header`, `allow ...; deny all`, `gzip on`, istemci adresi başına `limit_req`; ziyaretçinin nasıl (`$scheme`, `$server_port`, `$http_x_forwarded_proto`) ya da hangi adla (`$host`) geldiğini soran `if`, `map` ve `set` üzerinden de; `stream` bloğundan TCP ve UDP sunucuları ile `ssl_preread` map'leri |
| Traefik | `Host`, `PathPrefix`, `Path`, `PathRegexp` ve `Method` kuralları, yük dengeleyici servisleri ve `healthCheck` ayarları, `redirectScheme`, HTTP'den HTTPS'e ya da www'dan yalın ada `redirectRegex`, `stripPrefix`, `stripPrefixRegex`, `addPrefix`, `replacePath`, `replacePathRegex`, özel `headers`, `ipAllowList`, `compress`, `basicAuth` (bcrypt), istemci adresi başına `rateLimit`, `forwardAuth`, `chain`; TCP ve UDP router'ları (önce entry point'in adıyla bir listener ekleyin) |
| Caddy | host, `path` ve `path_regexp` eşleştiricileri, `reverse_proxy` (`lb_policy` ve aktif sağlık kontrolleriyle), `handle_path`, `redir`, `respond`, `root` ile `file_server`, `encode`, `header`, `basic_auth` (bcrypt) ve Caddy'nin açtığı her yerde HTTPS ile yönlendirmesi |

Her zaman raporlanır, asla çevrilmez: yeniden yazma ve host adlarındaki düzenli ifadeler, öteki koşullar (`if`), adlandırılmış location'lar, adreslerde ya da başlıklarda değişkenler ve yer tutucular, parola dosyaları, NGINX ve Caddy'deki forward auth ve Caddy'deki TCP ile UDP. Kimin bağlanabileceğine dair kuralı olan bir TCP ya da UDP sunucusu dışarıda bırakılır; onun bağlantılarını alacak daha geniş olanlar da. Değişken ya da yer tutucudan oluşan bir istek başlığı kaldırılır; böylece uygulama, ziyaretçinin o başlıkta gönderdiğine inanmaz.

## 3. Çevrilemeyen kapalı kalır

Çeviri, kaynağın reddettiği şeyi sunmayacak biçimde yapılır. Erişimi kısıtlayabilecek bir şey çevrilemiyorsa, kapsadığı route dışarıda bırakılmaz; `403` (NGINX `internal` location için `404`) yanıtı verir. Karşılığı olmayan bir işleyici `503` yanıtı verir. İçe aktarmanın tanımadığı bir NGINX yönergesi (örneğin bir giriş modülününki) içinde bulunduğu bloğu kapatır. Caddy'nin `forward_auth` ayarının arkasındaki route'lar, siz onlara elle `forward_auth` ekleyene kadar `403` yanıtı verir. Yani ilk içe aktarma eski kurulumunuzdan daha sıkı olabilir. Rapor bunun nerede olduğunu söyler. Bu öğeleri elle düzeltin, sonra uygulayın ve kapalı kalması gereken sayfaları ziyaretçileri taşımadan önce deneyin.

TCP ve UDP'de hata sayfası olmadığı için dışarıda bırakılanın hiç route'u olmaz. Yalnızca tek bir adreste dinleyen bir sunucu, bütün adresleri dinleyen bir listener'a konmaz.

Eski vekil sunucunuzun yalnızca HTTPS ile sunduğu bir şey düz HTTP ile sunulmaz. Böyle bir adı `https://` yazmadan açan ziyaretçi HTTPS'e yönlendirilir (`308`). `auto_https disable_redirects` ayarlı Caddy sunucuları bu yönlendirme olmadan kalır.

Bu sunucunun önünde başka bir vekil sunucu ya da CDN varsa, onun ziyaretçinin nasıl geldiğini bildirdiği başlığa (`X-Forwarded-Proto` ve benzerleri) bakan NGINX koşulları, hem HTTP hem HTTPS için bu başlığı isteyen route'lara dönüşür. Traefik ve Caddy'nin bu başlığa bakan kuralları çevrilmez; rapor, gateway'in onların yerine ne yaptığını söyler. Bu başlığı bir ziyaretçi de gönderebilir: vekil sunucunun adreslerini listener'ın [`trusted_proxies`](/tr/configure/security/#güvenilen-proxyler) ayarına yazın ve porta yalnızca onun ulaşmasını sağlayın. Kendi route'larınızın olduğu bir host'ta onlar sundukları yolları korur.

## 4. Uygulayın ve karşılaştırın

```bash
ployrix-gateway migrate nginx sites.conf --agree-tos
```

Route'lar yeni bir yapılandırma sürümü olarak uygulanır; bu yüzden `ployrix-gateway config rollback <version> --yes` içe aktarmayı geri alır. Kimlikleri `import-` ile başlar. Aynı dosyayı yeniden içe aktarmak hiçbir şeyi değiştirmez, yalnızca yeni olanı ekler. İçe aktarılmış route'ları artık dosyadaki gibi olmayan bir host (siz ya da dosya o zamandan beri değiştiği için) elindekileri korur: eklediğiniz parola ya da adres listesi kalır, eksik olan bir düz HTTP route'u da eklenmez, çünkü onu siz silmiş olabilirsiniz. Rapor bunları adlandırır. Dosyadakini almak için host'un içe aktarılmış route'larının hepsini silip yeniden içe aktarın. Kendi route'larınızdan birinin zaten sunduğu bir host ve yol raporlanır, asla ele geçirilmez.

DNS'i ya da portları değiştirmeden önce yeni gateway'i eski vekil sunucunun yanında başka portlarda deneyin. İkisine de aynı istekleri gönderin ve durum kodlarını ve başlıkları karşılaştırın:

```bash
curl -si -H 'Host: example.com' http://old-proxy/some/path | head -5
curl -si -H 'Host: example.com' http://new-gateway/some/path | head -5
```

Eski vekil sunucuyla aynı sunucuda kurulum programı gateway'i başka portlara koyar; siz [80 portuna geçene kadar](/tr/guides/install-server/#başka-bir-web-sunucusunun-yanında) adresi `http://127.0.0.1:8080` olur. Orada içe aktarma iki bölümde olur. Düz HTTP'li siteler hemen gelir. HTTPS'li olanlar raporda `needs a listener for HTTPS` diye görünür, çünkü Let's Encrypt sertifikaları için 80 portuna sorar. Host adı olan bir panelde de böyledir: sitelerinizin ziyaretçileri panelin portuna gelmez. Geçişten sonra aynı dosyayı yeniden içe aktarın:

```bash
ployrix-gateway migrate nginx sites.conf --agree-tos
```

Bu, 443 portundaki listener'ı, sertifikaları ve HTTPS'li siteleri ekler. Eski vekil sunucu durduğu andan sertifikaları gelene kadar bu siteler yanıt vermez: sakin bir saat seçin. `ployrix-gateway certificate list` geldiklerini gösterir.

## Bilinen farklar

| Fark | Ayrıntı |
|---|---|
| İstek gövdesi | Kaynaktaki sınır alınır. Traefik ve Caddy'nin kendiliğinden bir sınırı yoktur; gateway 100 MiB'ta durur. Daha büyük yüklemeler bekliyorsanız `limits.max_request_body_bytes` değerini, hepsi için ya da tek bir route için yükseltin. |
| HTTPS arka uçlar | Gateway arka ucun sertifikasını her zaman denetler. NGINX bunu yalnızca `proxy_ssl_verify on` ile yapar, Traefik ve Caddy'de denetim kapatılabilir. Özel ya da kendi imzalı sertifika için upstream'de `tls` ayarlayın ([Uygulamaya HTTPS ile bağlanma](/tr/configure/upstreams/#uygulamaya-https-ile-bağlanma)); rapor yerlerini söyler. |
| `Host` başlığı | Gateway, istemcinin `Host` değerini arka uca gönderir. NGINX, `proxy_set_header Host` ayarlı değilse upstream'in adını gönderir. İçe aktarma bunu sabit bir `Host`, `$proxy_host` ve başka bir siteye giden `proxy_pass https://` için korur; Traefik'in `passHostHeader: false` ayarını da. Arka ucun bu ada yaptığı yönlendirmeler yeniden yazılmaz. |
| Hız sınırı aşılınca | Gateway `429` yanıtı verir. NGINX'te `limit_req` varsayılanı `503`'tür. |
| Bilinmeyen host | Gateway, hiçbir route'un adlandırmadığı bir host'a `404` yanıtı verir. NGINX'in varsayılan sunucusu ya da Caddy'nin HTTP'den HTTPS'e yönlendirmesi farklı yanıt verirdi. HTTPS sitelerinizin adları için içe aktarma bu yönlendirmeyi kurar. |
| Yanıt başlıkları | Bir route'un başlıkları arka ucun yanıtlarında ayarlanır; gateway'in kendi retlerinde (`403`, `401`, `429`) ayarlanmaz. Arka ucun da gönderdiği bir başlığın yerine geçer, NGINX ise ikisini de gönderir; `Set-Cookie`, `Link`, `Vary`, `Server-Timing`, `Cache-Control` ve `Content-Security-Policy` arka ucunkilerin yanına eklenir. |
| Önek eşleştirme | NGINX ve Traefik önekleri adların içinde de eşleşir (`/admin`, `/admin.php` dosyasını da kapsar). Gateway tam yol bölümlerini eşleştirir; bu yüzden kısıtlı bir önek, aynı yolları kapsayan bir yol ifadesine dönüşür. |
| Joker adın yanındaki bir ad | `*.example.com` yanında kendi sunucusu olan `a.example.com`, kendi sunucusunda karşılığı olmayan yollara `404` yanıtı verir. Joker adın sunucusu araya girmez. |
| Kendi route'larınızın olduğu host'lar | Kısıtlı bir önek burada önek olarak kalır; böylece route'larınızdan hiçbir şey almaz. Rapor, bakmanız gereken öteki yazımları söyler (`/admin` için `/admin.php`). |
| Bir ad için birden çok sunucu | Kaynakta her portta ayrı bir sunucu olabilir. Bunlardan biri çevrilir, önce 80 ya da 443'teki; diğerlerini rapor söyler. |
| Büyük/küçük harf | Caddy yollarda büyük/küçük harfe bakmaz: `/Shop` ile `/shop` orada aynıdır. Gateway bir yolu yazıldığı gibi sunar; erişimi kısıtlayan bir yol ise her yazılışı kapsar. |
| Çift eğik çizgi | Yönlendirilen bir yoldaki çift eğik çizgi korunur. Traefik onu birleştirir. |
| Hız sınırları | Kaynağın birkaç route için bir kez saydığı bir sınır, route başına sayılır. |

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| `no server block found` | Dosya siteleri yalnızca `include` ile ekliyor ve eklenen dosyalar okunmaz. Onları ana dosyanın ardına, tek bir dosyaya koyun (1. adım). |
| Rapor, dosyalarını metne koyduğunuz `include` satırlarını da sayıyor | Yardımcı onların içeriğini aramadığı için bu satırlar yine de raporlanır. Eksik bir şey yoktur. |
| Girdi çok büyük diye reddedildi | 256 KiB'ı aşıyor. Site başına bölün. |
| Girdi çok fazla iş diye reddedildi | Tek dosyada çok fazla ad, location ya da ifade var. Site başına bölün. |
| İçe aktarmadan sonra bir site `403` veriyor | Kısıtlayıcı bir kural ya da içe aktarmanın tanımadığı bir NGINX yönergesi çevrilemedi. Yeri için rapora bakın. Yönerge erişimi kısıtlamıyorsa metinden çıkarıp yeniden içe aktarın. |
| Bir site `503` veriyor | Bir işleyicinin karşılığı yoktu (örneğin PHP için `fastcgi_pass`). Bir `php` eylemi kullanın ([Statik siteler ve PHP](/tr/configure/static-php/)). |
| Traefik için hiçbir şey çevrilmiyor | Girdi YAML. Onu JSON'a çevirin. |

## Sonraki adım

- [Yönlendirme](/tr/configure/routing/)
- [Komut satırı (CLI)](/tr/manage/cli/)
