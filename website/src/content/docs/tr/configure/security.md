---
title: Güvenlik ayarları
description: Güvenlik başlıkları, giriş koruması, güvenilen proxy'ler, trust_all_peers, basic auth, ülke filtresi ve WAF adımı; varsayılanlar ve yanlış ayarlandıklarında ne bozulduğu.
---

Bu sayfa sitelerinizi koruyan ayarları listeler: tarayıcıları daha güvenli yapan başlıklar, parola tahminine karşı koruma, gateway'in bir istemcinin gerçek adresini nasıl öğrendiği, bir sayfa için parola sorma ve ülkeye göre filtre. Her biri, ihtiyaç duyan route'lar (rota) için açtığınız bir middleware (ara katman) ya da bir listener ayarıdır.

Bir siteyi internete açtığınızda ya da gateway'i başka bir vekil sunucunun veya bir CDN'in arkasına koyduğunuzda okuyun. Sonunda hangi ayarın hangi riske karşılık geldiğini ve hangi hataların onu zayıflattığını bilirsiniz. Burada kullanılan kelimeler [Kavramlar](/tr/start/concepts/) sayfasında açıklanır.

## Tam bir örnek

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http",
     "trusted_proxies": ["10.0.0.0/8"]}
  ],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "security_headers": {"profile": "standard"},
  "routes": [{
    "id": "admin", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "path_prefix": "/admin",
    "middlewares": {
      "ip_allowlist": ["203.0.113.0/24"],
      "basic_auth": [{"username": "admin", "hash": "$2y$10$bYNACGKBox7nLfo5PzzQ..b4m0xkpPgcLSVY4No4Kj/897JcORwd."}],
      "login_guard": {"paths": ["/admin/login"], "max_failures": 10, "window_seconds": 300, "ban_seconds": 900}
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar:

- Gateway, `10.0.0.0/8` adresindeki yük dengeleyicinin ilettiği istemci adreslerine inanır, yalnızca onunkilere.
- Kendi güvenlik başlıkları olmayan her cevap `standard` setini alır.
- `/admin` path'i yalnızca `203.0.113.0/24` için açıktır, bir kullanıcı adı ve parola sorar (örnekteki hash, atılacak `correct horse battery` parolasına aittir: asla yeniden kullanmayın) ve 5 dakika içinde 10 başarısız girişten sonra bir istemciyi 15 dakika engeller.

## Güvenlik başlıkları

Güvenlik başlıkları tarayıcılara daha güvenli davranmalarını söyler. Bir profili tek bir route'ta ya da tüm belge için bir kez ayarlayın:

```json
"security_headers": {"profile": "standard"}
```

| Profil | Başlıklar |
|---|---|
| `disabled` | yok. Bir route bunu belgenin profilinden çıkmak için kullanabilir. |
| `standard` | `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: SAMEORIGIN` ve HTTPS'te `Strict-Transport-Security: max-age=31536000` |
| `strict` | `standard`, alt alan adları dahil iki yıllık HSTS ve `Permissions-Policy: browsing-topics=()` ile |
| `custom` | `frame_options` ve `content_security_policy` gibi alanlarla değiştirilmiş `standard` |

Cevapta zaten olan bir başlık hiçbir zaman değiştirilmez. HSTS yalnızca HTTPS'te gönderilir. Bir route'un kendi ayarı belgeninkini yener.

HSTS bir tarayıcıya siteniz için verilen süre boyunca yalnızca HTTPS kullanmasını söyler ve tarayıcılar başlığı sonradan kaldırsanız bile bunu hatırlar. `strict` kullanmadan önce her alt alan adının HTTPS sunduğundan emin olun. `X-Frame-Options: SAMEORIGIN`, diğer sitelerin sayfanızı bir çerçeve içinde göstermesini engeller. Başka bir siteye gömülmeniz gerekiyorsa `custom` kullanın.

## Giriş koruması

Giriş sayfaları için kaba kuvvet (brute force) koruması. Sayılan bir path'e yapılan her `POST` bir denemedir. Yanlış bir basic auth ya da LDAP parolası da sayılır. Doğru parola, o kullanıcı adının yanlışlarını siler. `ldap` kullanan rotalarda bu koruma her zaman çalışır ve aynı dizini kullanan rotalar tek bir sayacı paylaşır.

```json
"middlewares": {"login_guard": {"paths": ["/login"], "max_failures": 10, "window_seconds": 300, "ban_seconds": 900}}
```

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `paths` | yok | `/login` gibi giriş path'leri. `basic_auth` ya da `ldap` varsa gerekmez. |
| `max_failures` | `10` | Pencere içinde izin verilen deneme. |
| `window_seconds` | `300` | Pencerenin uzunluğu. |
| `ban_seconds` | `900` | Sınıra ulaşan bir istemcinin ne kadar süre reddedileceği. |
| `preset` | yok | `wordpress`, `/wp-login.php` adresini sayar ve reddedilen bir istemciyi `/xmlrpc.php` adresinden de uzak tutar. |

Reddedilen bir istemci `429` alır. Koruma yalnızca başarısız olanları değil, path'e yapılan her `POST` isteğini sayar, çünkü gateway uygulamanızın içini göremez. Parolalar denetlenmeden önce sayılır, bu yüzden aynı anda çok sayıda deneme göndermek işe yaramaz. `max_failures` değerini birkaç kez yanlış yazan normal bir kullanıcıya yetecek kadar yüksek ayarlayın. Bkz. [Giriş sayfasını koruma](/tr/guides/protect-login/).

## Güvenilen proxy'ler

Gateway'in önünde bir yük dengeleyici ya da CDN varsa gateway, dengeleyicinin adresini istemci olarak görür. Dengeleyicinin ilettiği istemci adresine inanmak için dengeleyiciyi listener'ın `trusted_proxies` alanında listeleyin:

```json
{"name": "web", "address": "0.0.0.0:80", "protocol": "http", "trusted_proxies": ["10.0.0.0/8"]}
```

- Gateway `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host` başlıklarına ve bir PROXY protocol başlığına yalnızca bu eşlerden geldiğinde inanır. Diğer herkesten gelenler bağlantının gösterdiğiyle değiştirilir.
- Boş liste: kimseye güvenilmez. İstemciler doğrudan bağlandığında bunu kullanın.
- Dengeleyici PROXY protocol v1 ya da v2 gönderiyorsa `"proxy_protocol": true` ekleyin. Boş olmayan bir `trusted_proxies` gerektirir.
- Öndeki vekil sunucu `X-Forwarded-*` başlıklarının üzerine yazmalı, istemcinin değerlerini aynen geçirmemelidir.

Fazla şey listelerseniz herhangi bir ziyaretçi kendi adresini `X-Forwarded-For` başlığına yazabilir ve izin listelerini ve hız sınırlarını atlatabilir.

### `trust_all_peers`

Her adresi ya da çoğunu kapsayan bir aralık (`0.0.0.0/0`, `::/0`, `/8` değerinden kısa bir IPv4 öneki) reddedilir, çünkü o zaman herhangi bir istemci izin listeleri, hız sınırları ve günlükler için kendi adresini seçebilir. Listener'a yalnızca sizin vekil sunucunuz ulaşabiliyorsa (özel bir arayüz ya da bir güvenlik duvarı kuralı) bunu belirtebilirsiniz:

```json
{"name": "web", "address": "10.0.0.2:80", "protocol": "http",
 "trusted_proxies": ["0.0.0.0/0"], "trust_all_peers": true}
```

Aksi halde vekil sunucunun kendi adreslerini listeleyin. Unuttuğunuzda aldığınız mesaj `trusts every peer or most of them` olur.

## Basic auth

Bir route için tarayıcıda parola sorma.

```json
"middlewares": {"basic_auth": [{"username": "admin", "hash": "$2y$10$..."}]}
```

`hash` bir bcrypt hash'idir (tam 60 karakter, `$2a$`, `$2b$` ya da `$2y$` ile başlar). En fazla 64 kullanıcı. Güvendiğiniz bir araçla bir hash oluşturun. Apache'nin `htpasswd` aracıyla:

```bash
htpasswd -nbB admin 'your password' | cut -d: -f2
```

Çıktı yalnızca hash'tir. Basic auth'u yalnızca HTTPS üzerinden kullanın: tarayıcı parolayı her istekle gönderir.

## Forward auth: route'un önünde bir giriş servisi

`middlewares.forward_auth`, her isteği Authelia, Authentik ya da benzeri bir servise sorar. İstek yalnızca servis izin verirse geçer. Servis çalışmıyorsa route açık değil, kapalı kalır. Adım adım: [Giriş sayfasını koruma](/tr/guides/protect-login/#authelia-ya-da-authentik-ile-tek-oturum-açma-isteğe-bağlı). Tüm alanlar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#forward_auth).

## Client sertifikaları (karşılıklı TLS)

`client_certificate` ile bir route'a yalnızca kendi sertifika otoritenizin verdiği sertifikaya sahip cihazlar ulaşır. Diğer herkes `403` alır.

```json
"middlewares": {
  "client_certificate": {
    "ca": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n",
    "allow": ["warehouse-7", "warehouse-8"],
    "name_header": "X-Client-Name"
  }
}
```

- `ca`, istemci sertifikalarınızı imzalayan otoritenin sertifikasıdır. Gizli değildir. Özel anahtarı asla yapıştırmayın.
- `allow` isteğe bağlıdır. Verilmezse o otoritenin her sertifikası kabul edilir.
- `name_header` uygulamanıza kimin bağlandığını söyler. Ziyaretçi bunu taklit edemez: gateway önce onun gönderdiğini siler.
- Route'un `http3` olmayan bir `https` listener'ı olmalıdır.
- Bir sertifika kayboldu ya da çalındı mı? Parmak izini `deny` listesine yazın, hemen reddedilir. Sertifika kurumunuz iptal listesi yayınlıyorsa onu `crl` alanına yapıştırın. Gateway listeyi kendisi indirmez; yenisi çıkınca değiştirin.

Deneyin:

```bash
curl --cert client.crt --key client.key https://devices.example.com/
```

Bütün alanlar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#client_certificate).

## CORS: başka bir sitenin route'u okumasına izin vermek

Tarayıcı, `https://app.example.com` üzerindeki bir betiğin `https://api.example.com` cevaplarını okumasına, API izin vermedikçe engel olur. Bu izni `cors` verir:

```json
"middlewares": {
  "cors": {
    "allow_origins": ["https://app.example.com"],
    "allow_methods": ["GET", "POST", "PUT", "DELETE"],
    "allow_headers": ["Content-Type", "Authorization"],
    "allow_credentials": true
  }
}
```

- `https://*.example.com` bütün alt alan adlarına izin verir. Tek başına `*` her siteye izin verir, ama `allow_credentials` (çerezler) ile birlikte kullanılamaz.
- Tarayıcının ön isteğini (`OPTIONS`) gateway kendisi cevaplar; bu yüzden kimlik doğrulaması olan route'larda da çalışır.
- Uygulamanın kendi CORS başlıklarının yerine bunlar geçer. Kuralı tek yerde tutun.
- CORS bir koruma değildir. Tarayıcıya kimin okuyabileceğini söyler; başka sitelerden gelen istekler uygulamanıza yine ulaşır.

Bütün alanlar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#cors).

## Ülke filtresi

`middlewares.countries` ülkeye göre izin verir ya da engeller. Bir MaxMind DB ülke veritabanıyla üst düzey `geoip` bölümünü gerektirir. Engellenen istemciler `403` alır. Ayrıntılar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#countries).

## Ağ filtresi

`middlewares.asn` aynısını ağ sahipleri için yapar: AS numarasıyla belirtilen bir internet sağlayıcısı ya da barındırma şirketi. `geoip.asn_database` gerektirir.

```json
"middlewares": {"asn": {"deny": [64496]}}
```

`deny` yerine `allow` yazarsanız yalnızca o ağlar girebilir. Bir ağın numarasını [bgp.tools](https://bgp.tools) sitesinde ya da `whois <adres>` komutuyla bulabilirsiniz. Bir barındırma şirketinin ağında, sitenizi arayan izleme servisleri ve webhook'lar gibi başkalarının sunucuları da bulunur.

## Ziyaretçileri her yerde engelleme

Üst düzey `blocklist`, istemcileri her route'ta, onlar için başka hiçbir şey yapılmadan reddeder. HTTP istemcileri `403` alır; TCP route'larında bağlantı kapatılır, UDP route'larında datagram atılır.

```json
"blocklist": {
  "sources": ["spamhaus-drop"],
  "addresses": ["203.0.113.0/24"],
  "asns": [64496],
  "except": ["203.0.113.7"]
}
```

| Alan | Ne yapar |
|---|---|
| `sources` | Gateway'in güncel tuttuğu listeler. `spamhaus-drop`, Spamhaus'un suç örgütlerinin yönettiği ağlar listesidir ve ücretsizdir. Her satırında bir adres ya da aralık olan bir `https://` adresi (günde bir indirilir) ya da bir dosya (değişince yeniden okunur) da yazabilirsiniz. |
| `addresses` | Kendi adresleriniz ve aralıklarınız. |
| `asns` | Ağ sahipleri. `geoip.asn_database` gerektirir. |
| `except` | Listeler ne derse desin asla reddedilmez. |

Panelde: Settings, Blocked visitors. Her listede kaç kayıt olduğu ve ne zaman güncellendiği de orada görünür. Spamhaus listesi siz açana kadar kapalıdır, çünkü açıldığında gateway onu her gün spamhaus.org'dan indirir. Ziyaretçileriniz hakkında hiçbir şey gönderilmez.

Bir indirme başarısız olursa son sağlam liste kullanılmaya devam eder. İndirilen bir liste özel adresleri asla engellemez. Bütün kurallar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#11a-2-blocklist).

## Web uygulaması güvenlik duvarı

Gateway istekleri kendisi incelemez. `waf` politikası olan bir route, gateway'in yanında kendi kapsayıcısında çalışan bir OWASP Core Rule Set motorundan (Coraza) geçer. Politikası olmayan route'lara dokunulmaz. `"waf": {"mode": "detect"}` ile başlayın ve olaylar yanlış pozitif göstermediğinde `"block"` kullanın. Adım adım: [WAF'ı açın](/tr/guides/waf/).

## Middleware'lerin sırası

Middleware'ler sabit bir sırayla çalışır. Yalnızca erişim denetimlerinin sırası değiştirilebilir. Bkz. [Bir istek nasıl ilerler](/tr/start/request-flow/) ve [MIDDLEWARE_ORDER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MIDDLEWARE_ORDER.md).
