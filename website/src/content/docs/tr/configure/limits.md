---
title: Hız sınırları ve bağlantı sınırları
description: İstemci başına hız sınırı, IP izin listeleri, bağlantı ve istek sınırları, zaman aşımları ve koruma profilleri; varsayılanlar ve bir sınıra ulaşıldığında ne olduğu.
---

Sınırlar arka uçlarınızı, ister gürültü yapan tek bir istemciden, ister bir bottan, ister ani bir kalabalıktan gelsin, aşırı trafikten korur. Gateway'de üç tür vardır: bir route'ta (rota) hız sınırı (istemci başına saniyedeki istek), tüm gateway için bağlantı ve istek boyutu sınırları ve yavaş tek bir arka ucun bütün bağlantıları almasını önleyen aşırı yük sınırları.

Kötüye kullanan istemcileri yavaşlatmak istediğinizde, ziyaretçiler `429` ya da `503` alıp nedenini merak ettiğinizde veya her sayıyı ayarlamadan makul bir koruma istediğinizde bu sayfayı okuyun. Sonunda hangi ayarın hangi durum kodunu verdiğini bilirsiniz. Tek bir hız sınırının kısa anlatımı için bkz. [Bir rotaya hız sınırı koyun](/tr/guides/rate-limit/).

## Tam bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "limits": {
    "protection": "standard",
    "max_connections_per_client": 256,
    "max_request_body_bytes": 10485760
  },
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {
      "rate_limit": {"average": 50, "burst": 100},
      "ip_allowlist": ["203.0.113.0/24", "2001:db8::1"]
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar:

- `standard` koruma profili bir dizi aşırı yük sınırını açar (aşağıya bakın).
- Bir istemci adresi en fazla 256 açık bağlantı tutabilir ve bir istek gövdesi en fazla 10 MiB olabilir (varsayılan 100 MiB'tır).
- Her istemci ortalama saniyede 50 istek yapabilir; kısa patlamalarda 100'e kadar. Fazlası `429` alır.
- Route'u yalnızca listelenen adres aralıkları kullanabilir. Diğer herkes `403` alır.

## Hız sınırı

Bir route'un `rate_limit` ayarı, istemci adresi başına bir jeton kovasıdır. Her `period_seconds` süresinde `average` kadar jetonla dolan ve en fazla `burst` jeton tutan bir kova düşünün. Her istek bir jeton alır. Kova boşken istek `429` alır.

```json
"middlewares": {"rate_limit": {"average": 50, "burst": 100}}
```

| Alan | Varsayılan | İzin verilen değerler | Anlamı |
|---|---|---|---|
| `average` | zorunlu | 1 ile 1.000.000 arası | Dönem başına izin verilen istek. |
| `burst` | zorunlu | 1 ile 1.000.000 arası | En büyük patlama. |
| `period_seconds` | `1` | 1 ile 3.600 arası | Dönemin uzunluğu. |
| `key` | `ip` | `ip`, `consumer`, `api_key`, `subject` | Bir kovayı kimlerin paylaştığı. Route'ta API kimlik doğrulaması yoksa yalnızca `ip` çalışır. |

IPv6 istemcileri /64 ağlarına göre sayılır. Reddedilen bir istek `429 Too Many Requests` alır. Consumer, API anahtarı ya da subject ile anahtarlanmış bir sınır ayrıca `Retry-After` (saniye) ile `RateLimit-Policy` ve `RateLimit` başlıklarını gönderir. İstemci adresine göre varsayılan sınır göndermez.

Tek panele bağlı birkaç gateway varsa sınır hepsi için birlikte geçerlidir: bkz. [Node'lar](/tr/manage/nodes/#hız-sınırları-ve-kotalar).

Birçok ziyaretçi tek bir adresi paylaşıyorsa (bir ofis, bir mobil ağ ya da gerçek adresi gizleyen bir vekil sunucu) tek bir kovayı paylaşırlar. Bir vekil sunucunun arkasında, gateway'in gerçek istemciyi görmesi için `trusted_proxies` ayarlayın: bkz. [Güvenlik ayarları](/tr/configure/security/#güvenilen-proxyler).

## IP izin listesi

```json
"middlewares": {"ip_allowlist": ["203.0.113.0/24", "2001:db8::1"]}
```

Adreslerin ya da aralıkların (CIDR) listesi. Diğer istemciler `403` alır. İstemci adresi `trusted_proxies` ayarına bağlıdır: bkz. [Güvenlik ayarları](/tr/configure/security/).

## IP engelleme listesi

```json
"middlewares": {"ip_denylist": ["198.51.100.7", "203.0.113.128/25"]}
```

Bu istemciler, izin listesinde olsalar bile `403` alır. Tek tek adresleri dışarıda tutmak için kullanın; bütün bir ülke için [ülke filtresi](/tr/configure/security/#ülke-filtresi), bütün route'lar için [engelleme listesi](/tr/configure/security/#ziyaretçileri-her-yerde-engelleme) vardır.

## Bağlantı ve istek sınırları

Bunları üst düzey `limits` nesnesi altında ayarlayın. Tüm gateway'e uygulanırlar.

| Alan | Varsayılan | Anlamı | Ulaşıldığında durum |
|---|---|---|---|
| `max_connections_per_listener` | `10000` | Listener başına açık bağlantı. 1 ile 1.000.000 arası. | Yeni bağlantılar diğerleri kapanana kadar bekler. |
| `max_connections_per_client` | `256` | Bir istemcinin (IPv4 adresi ya da IPv6 /64) açık bağlantıları. `0` kapatır. | Bağlantı hemen kapatılır. |
| `max_requests_per_client` | kapalı | İstemci başına işlemdeki istekler. | `429` |
| `max_request_body_bytes` | 104857600 (100 MiB) | En büyük istek gövdesi. | `413` |
| `request_body_idle_timeout_ms` | `30000` | İstek gövdesinin sonraki parçası için en uzun bekleme. | `408` |
| `min_request_body_rate` | `1024` | İlk 10 saniyeden sonra kabul edilen en düşük ortalama gövde hızı (bayt/sn). `0` kapatır. | `408` |
| `request_body_timeout_ms` | `600000` | Bir istek gövdesinin tamamı için en uzun süre. | `408` |
| `request_header_timeout_ms` | `10000` | İstek başlığının tamamı için tanınan süre. | Bağlantı kapanır. |
| `max_request_headers` | `100` | Başlık sayısı (8 ile 1.000 arası). | İstek reddedilir. |
| `idle_connection_timeout_ms` | `75000` | Boşta duran bir istemci bağlantısı bu süreden sonra kapatılır. Öndeki yük dengeleyicinin boşta bekleme süresinden (çoğunlukla 60 sn) uzun tutun. | Bağlantı kapanır. |
| `max_request_head_bytes` | yok: HTTP/1 için yaklaşık 417.000 bayt | En büyük istek satırı artı başlıklar (8.192 ile 1.048.576 arası). | `431` |

Bir route'un kendi sınırı olabilir: yükleme route'una yazılan `"limits": {"max_request_body_bytes": 1073741824}` yalnızca o route'un 1 GiB'a kadar gövde almasını sağlar. Bu değer buradaki sınırdan büyük ya da küçük olabilir; buradaki sınır diğer bütün route'lar için geçerlidir.

## Koruma profilleri

Tek bir anahtar, normal yükün epey üstünde duran bir dizi aşırı yük sınırını açar; böylece ayar yapmadan koruma elde edersiniz:

```json
"limits": {"protection": "standard"}
```

`protection` değeri `off` (varsayılan), `standard` ya da `adaptive` olur.

- `standard` şunları ayarlar: route başına işlemde 2048 istek (256'lık bir kuyrukla), upstream başına 1024 bağlantı (512'lik kuyruk), tenant başına işlemde 4096 istek, toplamda 50.000 bağlantı ve istemci başına işlemde 256 istek.
- `adaptive`, `standard` artı bellek boşaltmadır: gateway'in belleği neredeyse tükendiğinde yeni istekleri reddeder.
- Kendiniz ayarladığınız bir alan her zaman kazanır.

Bu sınırlardan birine ulaşıldığında gateway `Retry-After` ile `503` cevabı verir. Bir hız sınırı `429` cevabı verir.

## Route başına ve upstream başına sınırlar

Bir route'un `limits` ayarı (`max_in_flight`, `max_queue`, `queue_timeout_ms`) ve bir upstream'in `limits` ayarı (`max_connections`, `max_queue`, `queue_timeout_ms`), yavaş tek bir arka ucun bütün bağlantıları almasını önler. Siz ayarlamadıkça ya da bir profil kullanmadıkça kapalıdırlar.

## Adresleri gizleyen bir ara noktanın arkasında

İstemciler gateway'e adreslerini gizleyen bir şey üzerinden ulaşıyorsa (Docker'ın userland proxy'si ya da PROXY protocol kullanmayan 4. katman bir yük dengeleyici), hepsi tek bir istemci gibi görünür ve tek bir sınırı paylaşır. Belirtiler: trafik arttığında ani `429` ya da reddedilen bağlantılar. Ara noktayı düzeltin ya da `max_connections_per_client` değerini `0` yapın.

Tam liste: [CONFIGURATION.md bölüm 8](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#8-limits).

## Sonraki adım

- [Bir rotaya hız sınırı koyun](/tr/guides/rate-limit/)
- [Giriş sayfasını koruma](/tr/guides/protect-login/)
