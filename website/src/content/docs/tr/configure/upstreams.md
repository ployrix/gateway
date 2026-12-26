---
title: Upstream'ler ve yük dengeleme
description: Target'lar, dengeleme, sağlık kontrolleri, zaman aşımları, yeniden denemeler ve yansıtma; varsayılanlarıyla ve bir değer kötü ayarlanınca neyin ters gittiğiyle.
---

Upstream, aynı istekleri karşılayan bir arka uç grubudur. `forward` eylemli bir rota bir upstream'in adını verir ve gateway istekleri upstream'in target'ları (hedef) arasında paylaştırır.

Bu sayfaya bir uygulamanın birden çok kopyasını çalıştırdığınızda, gateway'in ölü bir kopyayı fark etmesini istediğinizde ya da uygulamanız yavaş olduğu için gateway'in ne kadar bekleyeceğini ayarlamanız gerektiğinde ihtiyaç duyarsınız. Sonunda sağlık kontrolü olan eksiksiz bir upstream'iniz olur ve her zaman aşımının ne yaptığını bilirsiniz. Adım adım anlatım için bkz. [İki arka ucu yük dengeleme](/tr/guides/load-balance/).

[Upstream, target ve sağlık kontrolü](/tr/start/concepts/#upstream-ve-target-hedef) kelimeleri Kavramlar sayfasında açıklanır.

## Eksiksiz bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [
    {"id": "app", "tenant": "me",
     "targets": [{"address": "10.0.0.5:8080", "weight": 2}, {"address": "10.0.0.6:8080"}],
     "balancing": "least_connections",
     "health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 2000},
     "timeouts": {"connect_ms": 3000, "response_header_ms": 30000}},
    {"id": "canary", "tenant": "me", "targets": [{"address": "10.0.0.9:8080"}]}
  ],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "retry": {"attempts": 3, "statuses": [502, 503]},
    "mirror": {"upstream": "canary", "percent": 10},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar:

- `app` iki target içerir. İlkinin ağırlığı 2'dir, bu yüzden ikinciye göre yaklaşık iki kat istek alır. Yeni istekler, ağırlığa göre ölçeklenmiş olarak, o anda en az isteği işleyen target'a gider.
- Gateway her 5 saniyede her target'a `GET /health` sorar. Art arda iki kez başarısız olan bir target trafik almayı bırakır. Bir başarıdan sonra yeniden trafik alır.
- Art arda 5 isteği karşılayamayan (bağlantı reddedildi, zamanında cevap yok) bir target 30 saniye dışarıda bırakılır.
- Gateway bağlanmak için en fazla 3 saniye, yanıt başlıkları için 30 saniye bekler.
- Bir target'tan `502` ya da `503` alan bir istek, gövdesi yoksa ve yöntemi tekrarlanmaya uygunsa toplam 3 denemeye kadar yeniden denenebilir.
- İsteklerin %10'u ayrıca `canary` upstream'ine kopyalanır. Ziyaretçi yalnızca `app` cevabını görür.

## Target'lar

| Alan | Varsayılan | İzin verilen değerler | Kötü ayarlanırsa |
|---|---|---|---|
| `address` | yok, zorunlu | `ip:port`, `[ipv6]:port`, `name:port` ya da `unix:/absolute/path` | Yanlış bir port her istek için `502` ya da `503` verir. Çözümlenemeyen bir ad target'ı adressiz bırakır. |
| `weight` | `1` | 1 ile 1.000 arası | Diğerlerinden çok daha büyük bir ağırlık neredeyse tüm trafiği o target'a gönderir. |

Adlar (`backend:80`) bir belge uygulandığında ve sonra her `resolver.refresh_ms` sürede (varsayılan 5000) yeniden çözümlenir. İstekler yalnızca çözümlenmiş adresleri görür. `resolver` bölümünde ayrıca `timeout_ms` vardır (varsayılan 2000).

Gateway'in hesabı `unix:` soketini açabilmelidir; açamazsa her istek `503` alır. Soket başka bir grubunsa gateway'in servisine o grubu verin; [PHP-FPM](/tr/configure/static-php/#gatewayin-sokete-erişmesine-izin-verme) için yapıldığı gibi.

## Dengeleme

`balancing`, gateway'in yeni bir istek için target'ı nasıl seçeceğini belirler.

| Değer | Davranış | Ne zaman kullanılır |
|---|---|---|
| `round_robin` (varsayılan) | Her target sırayla, ağırlığıyla orantılı olarak. Ağırlıklar eşitse, diğerlerinden belirgin biçimde yavaş olan, hata veren ya da çok isteği bekleten bir target düzelene kadar daha az istek alır. | Neredeyse her zaman. |
| `least_connections` | Ağırlığına göre en az isteği işlemekte olan target. | İsteklerin süreleri çok farklı. |
| `consistent_hash` | Bir istemci adresi ya da `hash_by` ile seçtiğiniz şey, kullanılabilir olduğu sürece tek bir target'ta kalır. | Bir istemcinin aynı kopyada kalmasını istiyorsunuz ve çerez yok, örneğin bir TCP route'unda; ya da her target içeriğinizin bir bölümünü önbelleğinde tutuyor. |
| `strict_round_robin` | Ne kadar yavaş olursa olsun her target sırayla. | Payların tam olarak eşit olmasını istiyorsunuz. |

`consistent_hash` ile `hash_by`, neyin bir arada kalacağını söyler: `"client"` (varsayılan), `"path"`, `"uri"` (yol ve sorgu), `{"header": "X-User"}`, `{"cookie": "sid"}` ya da `{"query": "id"}`. Bu örnek her sayfayı, onu kendi önbelleğinde zaten tutan target'a gönderir:

```json
"balancing": "consistent_hash", "hash_by": "path"
```

Şunlar için bir ayar yapmanız gerekmez:

- Yeni eklenen ya da geri gelen bir target payının onda biriyle başlar, 30 saniye sonra tamamını alır. Böylece yeni açılan uygulama isteklere boğulmaz.
- Bir target'a ulaşılamazsa istek sıradakine gider. Ziyaretçi, form ya da dosya gönderirken bile bunu fark etmez.
- Art arda birkaç kez başarısız olan bir target bir süre dışarıda bırakılır. Bkz. [Pasif sağlık](#pasif-sağlık).

### Ziyaretçiyi tek bir target'ta tutmak

Uygulama oturumları bellekte tutuyorsa `sticky` ekleyin:

```json
{"id": "shop", "tenant": "default", "sticky": {},
 "targets": [{"address": "10.0.0.11:8080"}, {"address": "10.0.0.12:8080"}]}
```

Gateway, ilk cevap veren target'ı belirten bir çerez koyar. O target kullanılabilir olduğu sürece ziyaretçi orada kalır. Target bozulursa ya da kaldırılırsa ziyaretçi başka birine gider ve onun belleğindeki oturum kaybolur.

- `cookie` çerezin adını değiştirir. Uygulamanızın kullandığı bir adı vermeyin.
- `max_age_seconds` çerezi tarayıcı kapandıktan sonra da tutar.

Bütün ayrıntılar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#sticky).

`protocol`, `http1` (varsayılan), `h2c` (TLS'siz HTTP/2, gRPC arka uçları için) ya da `h2` (TLS üzerinden HTTP/2, `https://` target'larla) olur. WebSocket yükseltmeleri `http1` ister.

## Uygulamaya HTTPS ile bağlanma

Uygulama başka bir makinedeyse ya da yalnızca HTTPS konuşuyorsa adresini `https://` ile yazın:

```json
{"id": "app", "tenant": "default", "targets": [{"address": "https://app.example.com"}]}
```

Gateway uygulamanın sertifikasını her zaman denetler. Bu örnek, sertifika herkese açık bir kurumdan alınmışsa ve `app.example.com` içinse çalışır. Diğer sertifikalar için `tls` ekleyin:

| Sertifikanız | `tls` içinde |
|---|---|
| Kendi sertifika kurumunuz imzaladıysa | `"ca": "-----BEGIN CERTIFICATE-----\n..."` |
| Adresteki addan başka bir ad içinse | `"server_name": "app.internal"` |
| Kendi kendini imzalamışsa | `"pins": ["sha256:..."]` |
| Uygulama gateway'den sertifika istiyorsa | `"client_certificate": {"cert_path": "/…/gw.pem", "key_path": "/…/gw.key"}` |

`pins` için parmak izini almak üzere, uygulamanın makinesinde sertifikasının yolunu vererek şunu çalıştırın:

```bash
openssl x509 -in app.pem -outform der | sha256sum
```

Sonucun başına `sha256:` yazın. Uygulama yeni sertifika alacaksa önce onun parmak izini ekleyin; ikisi aynı anda listede durabilir.

`client_certificate` panelde yalnızca owner tarafından ayarlanabilir. Ayarlandıktan sonra o upstream'in nereye gittiğini de yalnızca owner değiştirebilir; böylece başka biri gateway'in sertifikasını başka bir uygulamaya yönlendiremez.

Denetim başarısız olursa ziyaretçiler gateway'in hata sayfasını görür (`502` ya da `503`). Upstream'in sağlık kontrolü varsa panel nedenini target'ın yanında gösterir. Bütün ayrıntılar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#https-targets).

## Etkin sağlık kontrolleri

```json
"health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 2000,
                 "healthy_threshold": 1, "unhealthy_threshold": 2}
```

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `path` | yok, zorunlu | `GET` ile sorulan path. `/` ile başlamalı. |
| `interval_ms` | `5000` | Kontroller arasındaki süre. |
| `timeout_ms` | `2000` | Bundan uzun süren bir kontrol başarısız sayılır. |
| `healthy_threshold` | `1` | Bir target'ın trafik alması için art arda gereken başarılı kontrol sayısı. |
| `unhealthy_threshold` | `2` | Dışarıda bırakılması için art arda gereken başarısızlık sayısı. |
| `host` | target adresi | Kontrolle gönderilen `Host` başlığı. |
| `port` | target'ın portu | Ayrı bir sağlık listener'ı için farklı bir portu denetler. |
| `expect_status` | `200` ile `399` arası | Sağlıklı bir target'ın cevabı: `200`, `"2xx"` ya da `"200-299, 401"`. |
| `expect_body` | her cevap | Cevabın ilk 64 KiB'ında bulunması gereken metin. |

Target başarılı (`2xx`) ya da yönlendirme (`3xx`) durum koduyla cevap verirse kontrol geçer. Bazı uygulamalar hata sayfasını `200` ile gönderir: `expect_body` alanına yalnızca çalışan sayfada bulunan bir metin yazın. Kontroller her zaman HTTP/1.1 kullanır.

Sağlık kontrolü yoksa hiçbir şey target'ları yoklamaz: `GET /status`, `ployrix-gateway upstream list`, panel ve terminal yöneticisi onları `unchecked` (sağlıklı değil) olarak gösterir; ta ki birine giden bir istek başarısız olana kadar. O zaman pasif sağlık onu dışarıda tuttuğu sürece `failing` olur. Eski istemciler için `GET /status` içindeki `healthy`, denetlenmemiş target'lar için `true` kalır; `health` alanını okuyun.

Bir upstream'in sağlık kontrolü varsa, bir target ancak art arda `healthy_threshold` kontrolü geçtikten sonra trafik alır. Sağlık path'iniz giriş istiyorsa ya da `404` dönüyorsa her target ölü görünür ve ziyaretçiler `503` alır. Önce path'i `curl` ile deneyin.

## Pasif sağlık

```json
"passive_health": {"max_failures": 5, "ejection_seconds": 30}
```

Art arda `max_failures` isteği (varsayılan 5; bağlantı reddedildi ya da sıfırlandı, zamanında yanıt başlığı gelmedi) karşılayamayan bir target `ejection_seconds` süre (varsayılan 30) trafik almaz. Sonra tek bir deneme isteği geçer; sonucu belli olana kadar her saniye bir tane daha denenir. Çalışırsa target geri döner. Başarısız olursa iki kat daha uzun süre dışarıda kalır. HTTP durum kodları asla sayılmaz: uygulamanızdan gelen bir `503` onun cevabıdır, bozuk bir target değil. Ziyaretçinin yarıda bıraktığı istek de sayılmaz.

Birden çok target varsa bu, ayar yazmasanız da varsayılan değerlerle açıktır. Yerleşik biçimi son kalan target'ı asla dışarıda bırakmaz. Başka sayılar istiyorsanız ya da bütün target'lar dışarıdayken hemen `503` dönmesini istiyorsanız `passive_health` yazın.

## Zaman aşımları

```json
"timeouts": {"connect_ms": 5000, "response_header_ms": 60000,
             "response_body_idle_ms": 300000, "total_ms": 0}
```

| Alan | Varsayılan | Anlamı | Çok düşükse |
|---|---|---|---|
| `connect_ms` | `5000` | Bağlantıyı açma süresi. | Yavaş bir bağlantının arkasındaki target'lar ölü görünür. |
| `response_header_ms` | `60000` | İsteği göndermekten yanıt başlıklarını almaya kadar geçen süre. | Yavaş sayfalar `504` ile biter. |
| `response_body_idle_ms` | `300000` | Bir gövde gelirken en uzun duraklama. `0` kapatır. | Duraklamalı uzun indirmeler kesilir. |
| `total_ms` | `0` (kapalı) | Tüm denemeler boyunca, başlıklar gelene kadar bütün istek için bir süre bütçesi. | Dar bir bütçe `504` ile biter. |

Bir bütçe dolduğunda ziyaretçi `504` alır.

## Yedek (fallback) upstream

`"fallback": "<upstream id>"`, bu upstream'in hiçbir target'ı trafik alamazken trafiği üstlenir. Aynı tenant'ın bir upstream'i olmalı ve kendi fallback'i bulunmamalıdır. "Özür dileriz" diyen bir arka uç için kullanın.

## Yeniden denemeler

`retry` politikası yoksa gateway bir isteği yalnızca bunun zararı yoksa yeniden gönderir:

- Target'a bağlanamadı. Hiçbir şey gönderilmediği için istek, gövdesi olsa bile, başka bir target'a gider.
- Uygulama, açık tutulan bir bağlantıyı tam sıradaki istek gelirken kapattı. İstek, gövdesi yoksa ve yöntemi tekrarlanmaya uygunsa (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`), yeni bir bağlantıyla aynı target'a bir kez daha gider.

Daha fazla denetim için bir `forward` rotasında `retry` ayarlayın:

```json
"retry": {"attempts": 3, "statuses": [502, 503]}
```

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `attempts` | `2` | İlki dahil toplam deneme. 2 ile 5 arası. |
| `statuses` | yok | Yeniden denenen cevaplar. Yalnızca `429` ve `500` ile `599` arası. |
| `methods` | `GET`, `HEAD`, `OPTIONS` | Yeniden denenebilecek yöntemler. Yalnızca idempotent olanlar (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`). |
| `budget_percent` | `20` | Her 10 saniyede, rotanın isteklerinin payı olarak izin verilen yeniden denemeler. |
| `on_connect_failure` | `true` | Target'a ulaşılamadığında yeniden dener. |

Politika, gövdesi olan bir isteği asla yeniden denemez, çünkü gövde çoktan gitmiş olabilir. Yeniden deneme yalnızca cevabın hiçbir parçası ziyaretçiye ulaşmadan olur. Yazma işlemlerini yeniden denemeyin: bir ödeme iki kez yapılabilir.

## Yansıtma

Yeni bir sürümü gerçek trafikle denemek için isteklerin bir payını ikinci bir upstream'e kopyalayın:

```json
"mirror": {"upstream": "canary", "percent": 10}
```

Ziyaretçi yalnızca birincil cevabı görür. Varsayılan olarak yalnızca `GET` ve `HEAD` istekleri, gövdesiz ve sorgu dizesiz kopyalanır. Kopyalar asla `Authorization`, `Cookie` ya da benzeri kimlik bilgilerini, ziyaretçinin kim olduğunu uygulamaya bildiren başlıkları da taşımaz. WAF arkasındaki bir rotada yansıtma olamaz.

## Duruma bakın

Bir upstream'in target'larını ve sağlığını `ployrix-gateway upstream list` (yönetim API'si) ile ya da yönetim API'sinde `GET /upstreams/<id>` ile inceleyin.

## Sonraki adım

- [İki arka ucu yük dengeleme](/tr/guides/load-balance/)
- [Hız sınırları ve bağlantı sınırları](/tr/configure/limits/)
