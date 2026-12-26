---
title: Modüller, küme ve ülke veritabanı
description: "Gateway'in isteğe bağlı parçalarını açıp kapatın, birden çok gateway'in sertifika doğrulamasını paylaşmasını sağlayın ve ülke filtrelerinin kullandığı ülke veritabanını tutun."
---

Bu sayfa tek bir route'un (rota) dışında duran üç ayarı anlatır: `modules` (gateway'in hangi isteğe bağlı parçalarının çalıştığı), `cluster` (aynı adlara hizmet veren birden çok gateway'in sertifikalar için nasıl birlikte çalıştığı) ve `geoip` (gateway'e bir adresin hangi ülkeye ait olduğunu söyleyen dosya).

Kullanmadığınız bir özelliği kapatmak istediğinizde, birden çok gateway çalıştırdığınızda ya da ülke filtreleri kullandığınızda okuyun. Sonunda her ayarın ne yaptığını ve nasıl kontrol edileceğini bilirsiniz. Burada kullanılan kelimeler: [tenant](/tr/start/concepts/#tenant-kiracı), [ACME ve HTTP-01](/tr/start/concepts/#acme-http-01-dns-01-ve-joker-sertifikalar).

## Tam bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "geoip": {"database": "/var/lib/ployrix-gateway/geoip/country.mmdb"},
  "cluster": {"challenge_peers": ["10.0.0.7:80"]},
  "modules": {"http_cache": {"enabled": false}},
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {"countries": {"allow": ["DE", "TR"]}},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar: Almanya ve Türkiye'den gelen ziyaretçiler siteye ulaşabilir, HTTP önbellek modülü kapalıdır ve gateway, bilmediği sertifika doğrulama isteklerini `10.0.0.7` düğümüne sorar. Dosyayı kontrol edin:

```bash
ployrix-gateway --check-config gateway.json
```

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
```

Kontrol veritabanı dosyasını açmaz. Dosya yapılandırma uygulandığında okunur ve dosya eksik ya da geçersizse uygulama reddedilir.

## Modüller

Modül, gateway'in bir parçası için bir anahtardır. Kullanılabilen her isteğe bağlı modül varsayılan olarak açıktır; dolayısıyla `modules` içermeyen bir belge, derlemenin içerdiği her şeyi çalıştırır. Kullanmadığınız bir modülün maliyeti yoktur, çünkü görevlerini ve depolamasını yalnızca belge onu kullandığında oluşturur. Hiç çalışmadığından emin olmak için birini kapatın:

```json
"modules": {"api_gateway": {"enabled": false}}
```

| Modül | Kim ihtiyaç duyar | Kapatmak neyi durdurur |
|---|---|---|
| `load_balancing` | Birden çok target'ı (hedef) olan bir upstream, `health_check`, `passive_health`, `fallback`. | Aktif sağlık kontrollerini. |
| `http_cache` | Üst düzey `cache` ve bir route'un `cache` ayarı. | Önbelleği. `/cache/*` uç noktaları `404` cevabı verir. |
| `api_gateway` | `api_gateway`, `api_key`, `jwt`, `introspection`, `oidc`, `ldap`, `quota`. | Consumer'ları, JWKS yenilemesini, kotaları, analitiği. |
| `ai_gateway` | `ai_gateway` ve `ai` eylemi. `api_gateway` gerektirir. Önizleme: beta derlemelerinde yoktur; bu derlemeler `"enabled": true` değerini ve onu kullanan her şeyi reddeder. | AI sağlayıcılarını ve bütçeleri. |
| `waf` | `waf`. `load_balancing` gerektirir. | WAF adımları derlenmez. |
| `advanced_auth` | `basic_auth`, `login_guard`. | Giriş koruması sayaçlarını. |
| `service_discovery` | Ad olarak verilen target'lar, `--docker`, `--consul`, `--nomad`. `load_balancing` gerektirir. | Adların yeniden çözümlenmesini. |
| `cluster` | Üst düzey `cluster`. | Diğer düğümlere sertifika dışa aktarımını. |
| `observability` | `--otlp-endpoint`. | `GET /metrics` `404` cevabı verir. İsteklerin günlüğü yazılmaya devam eder. |
| `core_proxy`, `admin` | Her zaman. | Kapatılamazlar. |

Her biri yolu adlandıran bir mesajla gelen kurallar:

- Bilinmeyen bir modül adı reddedilir ve bilinen adlar listelenir.
- Zorunlu bir modül kapatılamaz.
- Belgenin hâlâ kullandığı kapalı bir modül reddedilir ve her kullanım listelenir. Örneğin `http_cache is disabled but the configuration uses it: cache (the cache settings), routes[0].middlewares.cache (route 'r'); remove these settings or enable the module`. `advanced_auth` modülünü kapatmak korunan bir route'u hiçbir zaman açmaz: önce route'un `basic_auth` ayarını kaldırın.
- Bağımlılığı kapalı olan bir modül reddedilir.
- Bir belge, gateway'in kendi bayraklarının çalıştırdığı bir modülü (`--docker`, `--otlp-endpoint`) kapatamaz: önce bayrak olmadan yeniden başlatın.

Admin API'deki `GET /modules`, her modülü bildirir: bu derlemeye dahil edilip edilmediğini, açık olup olmadığını ve sağlıklı olup olmadığını. Derlemeye dahil edilmemiş bir modül (derlemede cargo özelliği yok) onu kullanan bir belgeyi reddeder.

## Küme

Birden çok gateway aynı adlara hizmet verdiğinde, bir sertifika otoritesinin HTTP-01 doğrulama isteği herhangi birine ulaşabilir; ama cevabı yalnızca sertifikayı sipariş eden düğüm bilir. `cluster.challenge_peers` diğer düğümleri listeler; böylece bir düğüm bilmediği bir doğrulama sorusunu (challenge) onlara sorar.

| Alan | Varsayılan | Kural | Yanlış ayarlanırsa |
|---|---|---|---|
| `challenge_peers` | `[]` | Diğer düğümlerin HTTP listener adresleri (`ip:port`); en fazla 16, unicast, sıfır olmayan port, tekrar yok. | Bu listeyi kim ayarlıyorsa, düğümün hizmet verdiği her ad için otoriteye hangi makinelerin cevap verebileceğine o karar verir. Yalnızca kendi düğümlerinizi listeleyin. |

Yalnızca HTTP-01 denetimleri iletilir. `tls-alpn-01` kullanan sertifikalar varken gateway `challenge_peers` ayarını reddeder; orada `http-01` ya da `dns-01` kullanın.

Nasıl çalışır: bu düğümün bilmediği bir challenge sırayla eşlere sorulur (düz HTTP, her biri için 2 saniye, toplamda 10 saniye). Bir düğümün zaten ilettiği bir istek hiçbir zaman yeniden iletilmez. Bir cevap yalnızca tam olarak beklenen biçimdeyse sayılır. Bir düğüm aynı anda en fazla 32 bilinmeyen challenge sorar.

Bir alternatif, sertifikaları bir düğümün sipariş etmesi ve diğerlerine kopyalamasıdır: `GET /acme/certificates/<name>` admin API'de bir sertifikayı dışa aktarır (`cluster` modülünü gerektirir). Birden çok gateway çalıştırma hakkında daha fazlası: [Birden çok gateway](/tr/manage/nodes/).

## Ülke veritabanı

Ülke filtresi ([Güvenlik ayarları](/tr/configure/security/#ülke-filtresi)) adresleri ülkelerle eşleyen bir veritabanına ihtiyaç duyar. Gateway bir tane ile gelmez: sağlayıcısının lisansı altında bir tane indirin.

| Alan | Varsayılan | Kural |
|---|---|---|
| `asn_database` | yok | Aynısı, ağ sahiplerinin (AS numaraları) veritabanı için; [ağ filtresi](/tr/configure/security/#ağ-filtresi) ve `blocklist.asns` kullanır. Yalnızca bir kural numara belirttiği sürece okunur. |
| `database` | yok | En fazla 128 MiB'lık normal bir MaxMind DB (`.mmdb`) dosyasına giden, en fazla 1.024 baytlık mutlak bir yol. Yolun son parçası sembolik bağsa izlenmez, FIFO hemen reddedilir. Birçok sağlayıcının ülke veritabanları çalışır, şehir veritabanları da. Ülke `country.iso_code` alanından okunur. |

Dosya, belge değişmemiş olsa bile her yapılandırma uygulandığında belleğe okunur; dolayısıyla yeni verileri yüklemek için dosyayı değiştirip yeniden uygulayın. Dosya açılamıyorsa, geçerli bir MaxMind DB değilse ya da ülke kaydı içermiyorsa uygulama reddedilir ve önceki veritabanı çalışmaya devam eder; hata `geoip.database` konumunda bildirilir. Üst düzey `geoip` olmadan `countries` kullanan bir route reddedilir. `geoip` özelliği olmadan derlenmiş bir gateway, `geoip` içeren her belgeyi reddeder. Özellik programa yaklaşık 49 KB ekler.

Yönetim paneliyle, Settings'teki bir ayar ücretsiz DB-IP Lite ülke ve ağ dosyalarını sizin için güncel tutabilir. Panel onları kendi `--geoip-dir` klasöründe tutar (kurulum programınınki `/var/lib/ployrix-gateway-geoip`) ve `geoip.database` ile `geoip.asn_database` değerlerini onlara yöneltir. Panelde ya da `PUT /api/v1/config` ile kaydedilen bir yapılandırma, tam da oradaki bu dosyaları (`dbip-country-lite-YYYY-MM.mmdb` ve `dbip-asn-lite-YYYY-MM.mmdb`, bağ değil) gösterebilir, böylece ülke ve ağ kuralları eklenebilir; o klasördeki başka bir dosya ve aynı dosyanın başka bir anahtarda kullanılması korunan konum (protected location) olarak yine reddedilir.

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| `... is disabled but the configuration uses it` | Route'ların ya da bölümlerin hâlâ kullandığı bir modülü kapattınız. Önce onları kaldırın. |
| `built without country filtering` | Derlemede `geoip` özelliği yok. |
| Bir uygulama `geoip.database` ya da `geoip.asn_database` konumunda reddediliyor | Dosya eksik, okunamıyor ya da böyle bir veritabanı değil. |
| Sertifikalar bazı düğümlerde başarısız oluyor | `challenge_peers` eksik ya da HTTP portundan ulaşılamayan bir düğümü listeliyor. |
