---
title: Sorun giderme
description: Belirti, olası neden, nasıl kontrol edilir ve nasıl düzeltilir; gateway ve kurulum programının gerçekten yazdığı mesajlarla.
---

Bir şey çalışmadığında bu sayfayı kullanın. Belirtiyi uyan bölümde bulun, kontrolü çalıştırın, çözümü uygulayın. Cevap burada yoksa Doctor'u çalıştırın ([Doctor](/tr/operate/doctor/)) ve sayfanın sonundaki [Yardım isterken](#yardım-isterken) bölümüne bakın.

Üç alışkanlık sorunların çoğunu çözer:

1. Önce dosyayı denetleyin: `ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json`. `ok` ya da sorunun tam yolunu yazar.
2. Günlüğü okuyun: `sudo journalctl -u ployrix-gateway -n 50 --no-pager`. Tek bir isteğe ne olduğu `/var/log/ployrix-gateway/access.log` dosyasındadır.
3. Uygulamayı gateway'i atlayarak doğrudan deneyin: `curl -i http://127.0.0.1:8080/` (kendi adresinizi yazın).

## Cevabın durum kodu

| Cevap | Anlamı | Kontrol ve çözüm |
|---|---|---|
| Gateway'in kendi sayfasıyla `404` | Host ve path'e uyan rota yok. | `ployrix-gateway route explain example.com /yol` bir isteğin hangi rotaya gittiğini gösterir. Host yazımını, rotanın `listeners` alanını ve path'i kontrol edin. IP adresiyle ya da bilinmeyen adla gelen istek her zaman bunu alır. |
| `%3B`, `%2F`, `%5C`, `%61` gibi yazımlar, `.` veya `..` segmentleri olan path için `400` | Gateway iki şekilde okunabilecek path'leri reddeder. | Düz yazımı isteyin. Bkz. [Yönlendirme](/tr/configure/routing/#gateway-pathleri-nasıl-okur). |
| Belirsiz host için `400` | Adres ile `Host` başlığı uyuşmuyor ya da host geçerli bir ad değil. | İstemciyi düzeltin. |
| `CONNECT` veya `TRACE` için `405` | Gateway bu method'ları asla iletmez. | Başka method kullanın. |
| `408` | İstemci istek gövdesini göndermekte çok yavaştı. | [Sınırlar](/tr/configure/limits/) sayfasında `request_body_idle_timeout_ms`, `min_request_body_rate` ve `request_body_timeout_ms`'e bakın. |
| `414` | Adres (URI) çok uzun. Sınır sabittir. | URL'yi kısaltın. |
| `421` | TLS'te host, bağlantının SNI'sine ait sertifikaya uymuyor. | Bağlantı için doğru host adını kullanın. |
| `429` | Bir hız sınırı ya da giriş koruması isteği reddetti. | `rate_limit`, `login_guard` ve istemci adresini kontrol edin ([Rotayı hız sınırına alma](/tr/guides/rate-limit/)). |
| `431` | İstek başı (satır ve başlıklar) `limits.max_request_head_bytes` değerinden büyük. | Çerezleri ve başlıkları azaltın ya da sınırı yükseltin. |
| `502` | Upstream'in iki ya da daha fazla hedefi denendi, hiçbiri cevap vermedi. | Her hedefi deneyin: `curl http://hedef/`. `ployrix-gateway upstream list` çıktısına bakın. |
| `503` | Upstream'in tek hedefi reddediyor ya da sağlıksız; veya bir aşırı yük sınırına ulaşıldı. Ayrıca: kullanılabilir hedefi olmayan upstream'li rota. "this route needs a module that is not in this build" metniyle: AI Gateway'i olmayan bir derlemeye geçtikten sonra bir AI rotası. | Uygulamanın çalıştığını ve o adreste dinlediğini kontrol edin. Sağlık kontrolü path'inin `2xx` ya da `3xx` döndüğünü doğrulayın. |
| `504` | Hedef isteği kabul etti ama zamanında cevap vermedi. | Uygulama yavaş ya da takılı. Yavaşlık beklenen bir şeyse `timeouts.response_header_ms` değerini yükseltin. Varsayılan 60 saniyedir. |

Aynı sorun için neden `502` veya `503`: tek hedefle denenecek başka bir şey yoktur; gateway `503` döner. İki ya da daha fazla hedefle önce başkasını dener ve hepsi başarısız olunca `502` döner.

## Gateway başlamıyor

| Mesaj veya belirti | Neden | Çözüm |
|---|---|---|
| `Address already in use` | Başka bir program portu kullanıyor. | `sudo ss -ltnp 'sport = :80'` hangisi olduğunu gösterir. Durdurun (`sudo systemctl stop <servis>`) ya da listener'ın `address` değerini değiştirin. |
| `<dosya>: 1 configuration error; routes[0].action.upstream: unknown upstream 'app'` | Rota var olmayan bir upstream'i gösteriyor. | Upstream'i ekleyin ya da adı düzeltin. |
| `<dosya>: 1 configuration error; certificates: an https listener needs at least one certificate` | `https` listener'ı var ama sertifika ve `acme` bölümü yok. | `certificates` ya da `acme` bölümünü ekleyin ([HTTPS](/tr/guides/https-lets-encrypt/)). |
| `configuration is not valid JSON for the schema: unknown field ...` | Bir anahtar yanlış yazılmış ya da yok. | Mesaj geçerli anahtarları listeler ve `in routes[0].actoin` gibi yerle biter. Yazımı düzeltin. |
| `trusts every peer or most of them` | `trusted_proxies` içinde `0.0.0.0/0` gibi bir aralık var. | Gerçek vekil adreslerini yazın; ya da listener'a yalnızca vekil erişebiliyorsa `trust_all_peers` kullanın ([Güvenlik ayarları](/tr/configure/security/#trust_all_peers)). |
| `--admin <addr> is not a loopback address and needs --admin-token-file` | Yönetim dinleyicisi loopback'te değil ve belirteç yok. | `--admin-token-file` ekleyin ya da loopback'e veya sokete bağlayın. |
| `--admin-tls-* need --admin-token-file` | Karşılıklı TLS belirtecin yerini tutmaz. | Belirteç dosyasını ekleyin. |
| `--admin-tls-cert, --admin-tls-key and --admin-client-ca go together` | Üçünden biri eksik. | Üçünü de verin. |
| Gateway çalışıyor ama eski yapılandırmayla | Bir yeniden yükleme reddedildi. Günlük `reload skipped; previous configuration stays live error=...` der. | Dosyada `--check-config` çalıştırın, adı geçen sorunu düzeltin ve yeniden yükleyin. |

## Upstream'ler ve arka uçlar

| Belirti | Olası neden | Kontrol ve çözüm |
|---|---|---|
| Bir site için hep `503` | Uygulama kapalı ya da başka bir adreste dinliyor. | Sunucuda `curl -i http://127.0.0.1:8080/`. Kapsayıcıdan bakıyorsanız `127.0.0.1` kapsayıcının kendisidir: ortak ağdaki uygulama adını ya da adresini kullanın. |
| Sağlık kontrolü ekleyince `503` | Sağlık path'i hata döndürüyor. Günlükte `target is unhealthy` satırı, sorulan path (`check`) ve nedeniyle (`error`) birlikte yer alır. | `curl -i http://hedef/health`. `2xx` ya da `3xx` olmalı. |
| Kurulum programı gateway'in yönetim paneline yönlendirmediğini söylüyor | Panel loopback portunda yanıt veriyor, ama gateway'in onun için yaptığı sağlık kontrolü yaklaşık 30 sn içinde geçmedi; panelin adresi bu yüzden `503` döndürür. | `journalctl -u ployrix-gateway -u ployrix-gateway-admin`; sunucuda `curl -i http://127.0.0.1:9443/api/v1/health`. |
| Orada hiçbir şey dinlemediği halde bir hedef `unchecked` görünüyor | Upstream'inde sağlık kontrolü yok; bu yüzden kimse onu yoklamadı. | Bir `health_check` ekleyin ([Upstream'ler](/tr/configure/upstreams/#etkin-sağlık-kontrolleri)). |
| Yalnızca bazı istekler çalışıyor | Birkaç hedeften biri kapalı. | `ployrix-gateway upstream list` hedef başına sağlığı gösterir. |
| Yavaş, sonra `504` | Uygulama zaman aşımından uzun sürüyor. | Önce uygulamaya bakın. `timeouts.response_header_ms` değerini yalnızca yavaşlık beklenen bir şeyse yükseltin. |

## HTTPS ve sertifikalar

| Belirti | Olası neden | Kontrol ve çözüm |
|---|---|---|
| Sertifika hiç gelmiyor | DNS sunucuyu göstermiyor ya da 80. porta internetten erişilemiyor. | `dig +short example.com`. 80. portu başka bir makineden deneyin. Güvenlik duvarı engelliyor olabilir. |
| Sertifika yenilenmiyor | Sipariş başarısız. | Yönetim API'sinde `GET /certificates` çıktısındaki `last_error` ve sonraki denemeye bakın ([TLS ve ACME](/tr/configure/tls-acme/)). Hemen yeniden deneyin: `ployrix-gateway certificate renew <ad>`. |
| Kurulumdan hemen sonra tarayıcı sertifika uyarısı veriyor | Tarayıcıların güvenmediği staging otoritesini kullanıyorsunuz. | `directory_url` değerini gerçek otoriteye çevirin. |
| Tarayıcı "çok fazla yönlendirme" diyor (too many redirects) | Bu sunucunun önündeki CDN ya da yük dengeleyici HTTPS'i kendisi bitiriyor ve sunucuya düz HTTP ile soruyor; düz HTTP ile gelen her şey de HTTPS'e yönlendiriliyor. | Sunucuya HTTPS ile sormasını sağlayın (Cloudflare: SSL/TLS şifreleme modu "Full (strict)"). Yalnızca düz HTTP konuşabiliyorsa alan adını HTTPS'siz ekleyin (`ployrix-gateway domain add … --no-https`). Döngüyü `ployrix-gateway diagnostics run --domain <ad>` gösterir. |
| Tarayıcı başka bir sitenin sertifikasını gösteriyor | Ad için henüz sertifika yok. | `ployrix-gateway certificate list`. Adı `acme` sertifikasına ekleyin. |
| Yenilenen dosya kullanılmıyor | Yüklenemeyen değişmiş çift reddedilir, eskisi sunmaya devam eder. | `GET /status` içindeki `certificate_problems`'e bakın. |
| Joker sertifika HTTP-01 ile başarısız | Joker adlar DNS-01 ister. | Bkz. [TLS ve ACME](/tr/configure/tls-acme/). |
| Her şey saat hatasıyla başarısız | Sunucunun saati yanlış. | Zaman servisini kontrol edin: `timedatectl`. |

## Yönetim API'si ve CLI

| Belirti | Neden | Çözüm |
|---|---|---|
| Bir komut `6` ile çıkıyor ya da cevap izin reddedildi diyor | Belirteç bilinmiyor, süresi dolmuş ya da kapsamı yok. | Gereken kapsamla yeni belirteç oluşturun ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)). Yalnızca sahibin yapabildiği değişiklikler, `settings` kapsamlı bir sahip belirteci ister. |
| Bir komut `4` ile çıkıyor ya da panel yapılandırmanın değiştiğini söylüyor | Siz okuduktan sonra başkası bir sürüm uyguladı. | Yeniden okuyun ve üstüne uygulayın. |
| Belirteçsiz yönetim dinleyicisi reddediliyor | Tasarım gereği: yönetim API'si loopback ya da soket üzerinde değilse belirteçsiz kapalıdır. | Belirteç dosyası verin ya da soketi kullanın. |
| `configuration rejected; the previous configuration stays live (...)` | Gateway belgeyi reddetti. | Mesajın adlandırdığı nedeni düzeltin. |
| Her değişiklik `the AI gateway is not included in this build` diyor | Çalışan yapılandırma AI Gateway'i olan bir derlemeyle kaydedilmiş; bu derleme onu o parçalar olmadan sunar ve onları hâlâ içeren değişiklikleri reddeder. | `ployrix-gateway config remove-unavailable --dry-run`, sonra `--yes` (ya da panelde "Remove unavailable parts…"); veya AI Gateway'i olan bir derleme kurun. |
| `config history` bir sürümü `refused` gösteriyor | Her uygulama, gateway'e sorulmadan önce kaydedilir; bu reddedildi ve hiç çalışmadı. | Geri alınacak bir şey yok; nedeni yanında yazar. |
| Live traffic `(no route)` gösteriyor | Hiçbir rotaya uymayan istekler. | `ployrix-gateway route explain <host> <path>`. |
| `release ... is served by the running configuration` | Bir site sürümü kullanımda. | Önce başka bir sürümü yayınlayın, sonra silin. |
| Bir düğüm yönetim sertifikasının yakında dolacağını gösteriyor | | O düğümde `ployrix-gateway-admin node renew`. |
| `no valid invite or renewal for this node` | Davetler tek kullanımlıktır ve 30 dakika sürer. | Yenisini oluşturun. |
| `node list` `5` ile çıkıyor | Bir düğüm başka sürümde çalışıyor. | `ployrix-gateway node sync`. |
| `kill -9` sonrası terminal bozuk | Program terminali geri yüklemedi. | `reset` çalıştırın. |

## Kurulum programı

| Mesaj veya belirti | Neden | Çözüm |
|---|---|---|
| `the installer cannot be run from ... (is that file system mounted noexec? set TMPDIR to a directory where programs may run)` | Geçici klasör program çalıştırmaya izin vermiyor. | `sudo mkdir -p /root/tmp`, sonra `curl -fsSL https://get.ployrix.com/gateway \| sudo env TMPDIR=/root/tmp sh`. |
| `openssl is required (to verify the release's signature) and was not found; install it (...)` | Betik sürümü OpenSSL ile doğrular. | `apt-get install openssl`, `dnf install openssl` ya da `apk add openssl`. |
| `OpenSSL 3.0 or newer is required` | Eski OpenSSL. | Güncelleyin. |
| `run this as root: curl -fsSL https://get.ployrix.com/gateway \| sudo sh` | Root değilsiniz. | `sudo` kullanın. |
| `systemd is not running on this machine ...` | Kapsayıcı ya da systemd'siz sistem. | [Docker](/tr/install/docker/) kullanın ya da programı kendiniz çalıştırın. |
| `there is no terminal for the interactive installer ...` | Terminal yok (cloud-init, boru). | Soru sormadan kurun ([Sunucuya kurulum](/tr/guides/install-server/)). |
| `curl is required ...` | İndirme aracı yok. | `curl` kurun. |
| `Ployrix Gateway is installed on Linux; this is ...` | Başka bir işletim sistemi. | [Docker](/tr/install/docker/) ya da [kaynaktan](/tr/install/from-source/) kurun. |
| `no release for the architecture ...` | x86_64 ya da aarch64 değil. | [Kaynaktan](/tr/install/from-source/) derleyin. |
| `this script is incomplete (the download was cut off); nothing was done. Download it again` | İndirme yarıda kesildi. | Komutu yeniden çalıştırın. |
| `the signature of manifest.json does not verify with this key` | Sürüm klasörü bu betiğin anahtarıyla imzalanmamış. | Klasörü yeniden indirin. Tekrar başarısız olursa durun ve kullanmayın. |
| `<dosya>: SHA-256 X, the manifest says Y` | Bir dosya bozuk ya da değiştirilmiş. | Yeniden indirin. |
| `Ployrix Gateway is installed already; use upgrade, repair or uninstall` | Kurulum zaten var. | `curl -fsSL https://get.ployrix.com/gateway \| sudo sh` onu günceller, `curl -fsSL https://get.ployrix.com/gateway \| sudo sh -s -- repair` onarır. |
| `<yol> exists and is not reused: …` | Devralınamayan bir önceki kurulumun verisi; nedenini mesaj söyler. | Kurulumu `install --fresh` ile yeniden çalıştırın; komutun tamamı mesajdadır. Eski klasörleri kenara taşır (`<klasör>.old-<zaman>`), hiçbir şey silmez. Ya da klasörü kendiniz taşıyın. |
| `release X is older than the installed Y; downgrades are refused (pass --allow-downgrade ...)` | Eski sürüme karşı koruma. | `--allow-downgrade` yalnızca gerçekten istiyorsanız; bkz. [Önceki sürüme dönme](/tr/manage/updates/#önceki-sürüme-dönme). |
| `this release has no module for N part(s) of the stored configuration, which would stop being served ...` | Yeni sürümde, kayıtlı yapılandırmanın kullandığı AI Gateway yok; yükseltme geri alındı. | Önce o parçaları kaldırıp (`ployrix-gateway config remove-unavailable --yes`) yeniden yükseltin ya da `--accept-left-out` ile yükseltin. |
| `Privileges` denetimi: `uid N: run the installer with sudo` | Root değilsiniz. | `sudo` kullanın. |
| `Service manager` denetimi: `systemd is not running; services cannot be installed` | systemd yok. | Yukarıdaki gibi. |
| `Port N (...)` denetimi: `in use by nginx (process 812)` ya da `another program` | Bir port dolu. | O programı durdurun (`sudo systemctl stop <servis>`) ya da başka portlar alın: kurulum programı önerir, yanıt dosyasında `http_port` ve `https_port` ile verilir ([Başka bir web sunucusunun yanında](/tr/guides/install-server/#başka-bir-web-sunucusunun-yanında)). |
| `<server> is running` uyarısı | Bu makinede başka bir web sunucusu çalışıyor. | 80 ya da 443'ü kullanıyorsa durdurun. |
| `the gateway is not healthy: ...` ya da `127.0.0.1:<port>/<path> is not healthy: ...` | Bir servis kurulumdan sonra 15 saniye içinde sağlık kontrolüne cevap vermedi. | Kurulum programı her şeyi geri alır (`Everything the installer changed was undone.`). Nedeni okuyun, düzeltin (çoğunlukla dolu bir port), kurulumu yeniden çalıştırın. `sudo journalctl -u ployrix-gateway` servisin neden başarısız olduğunu gösterir. |
| Kurulum programı çıktı ve hiçbir şey bırakmadı | Kurulum adımına kadar hiçbir şey yazılmaz. | Yeniden çalıştırın. |

## Diskteki siteler ve PHP

| Belirti | Neden | Çözüm |
|---|---|---|
| Dosya var olduğu halde her dosya `404` | Gateway'in hesabı klasörü okuyamıyor. | `ployrix-gateway status` klasörü ve nedeni yazar; headless modda bunu günlük yazar (`document root cannot be opened`). `sudo -u ployrix-gateway ls /srv/docs` ile deneyin, sahibi ya da izinleri düzeltin. Headless modda `/home` altındaki bir site ayrıca [bir systemd drop-in'i](/tr/configure/static-php/#home-altındaki-siteler) ister. |
| `<klasör> is a protected location (system or Ployrix Gateway files)` | Panel ve terminal modu `/home`, `/etc` ve sistemin öteki klasörlerinden hiçbir şey sunmaz. | Sitenin dosyalarını `/srv` ya da `/var/www` altına koyun. |
| `/` için `404`, klasörde de bir `index.php` var | Statik bir site PHP çalıştırmaz. | Siteyi PHP sitesi yapın: `ployrix-gateway app setup domain-shop-example-com wordpress --root /srv/shop --fpm unix:/run/php/php-fpm.sock`. Rotanın adını `ployrix-gateway route list` gösterir. |
| Noktayla başlayan dosya ya da `.env` için `404` | Gizli dosyalar asla sunulmaz. | Tasarım gereği. |
| PHP sitesi `502` ya da `503` veriyor | PHP-FPM çalışmıyor ya da soket yolu yanlış. | `ls -l /run/php/` ve `systemctl status php*-fpm`. |
| PHP sitesi `502` veriyor ve günlükte `cannot reach PHP-FPM` satırı `Permission denied` ile birlikte var | PHP-FPM çalışıyor, ama soketi gateway'in hesabına kapalı. Debian ve Ubuntu'da soket `www-data` grubunundur. | Gateway'in servisine bu grubu verin, `root` grubunu asla vermeyin ([Gateway'in sokete erişmesine izin verme](/tr/configure/static-php/#gatewayin-sokete-erişmesine-izin-verme)). |

## Yardım isterken

Gateway sürümünü (`ployrix-gateway --version`), saat dilimiyle zaman damgasını, `--check-config` çıktısını, ilgili günlük satırlarını ve Doctor bulgusunu ekleyin. Kimlik bilgilerini, çerezleri, özel anahtarları ve iç adresleri silin. Tam yapılandırma dosyalarını kendinizde tutun.

Daha fazlası: [TROUBLESHOOTING.md](https://github.com/ployrix/gateway/blob/main/docs/TROUBLESHOOTING.md).
