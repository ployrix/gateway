---
title: Performans ayarı
description: "Hızı, bellek kullanımını ve kaynak sınırlarını değiştiren belgelenmiş ayarlar; varsayılanları, izin verilen değerleri ve yanlış ayarlanınca ne olduğu."
---

Varsayılanlar güvenli ve hızlı olacak şekilde seçilmiştir. Bu sayfa hızı, bellek kullanımını ve kaynak sınırlarını değiştiren ayarları listeler; böylece bir sebebiniz olduğunda onları ayarlayabilirsiniz: çok yoğun bir gateway, küçük bir makine ya da yavaş arka uçlar. Her seferinde tek bir ayarı değiştirin ve kendi donanımınızda ölçün. Kıyaslama yöntemleri [BENCHMARKS.md](https://github.com/ployrix/gateway/blob/main/docs/BENCHMARKS.md) dosyasındadır.

Sonunda hangi ayarın neyi sınırladığını ve hangi değerlerin güvenli olduğunu bilirsiniz. Burada geçen kelimeler: [upstream](/tr/start/concepts/#upstream-ve-target-hedef), [middleware](/tr/start/concepts/#middleware-ara-katman).

## Eksiksiz bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "limits": {
    "max_connections": 20000,
    "idle_connection_timeout_ms": 75000,
    "client_write_timeout_ms": 60000,
    "memory_shedding": {}
  },
  "resolver": {"refresh_ms": 5000, "timeout_ms": 2000},
  "cache": {"memory_bytes": 268435456},
  "upstreams": [{
    "id": "app", "tenant": "me",
    "targets": [{"address": "127.0.0.1:8080"}],
    "limits": {"max_connections": 500},
    "timeouts": {"connect_ms": 5000, "response_header_ms": 30000}
  }],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {"compress": true, "cache": {"default_ttl_seconds": 60}},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar: toplamda en fazla 20.000 açık bağlantı. Boşta bekleyen istemciler 75 saniye sonra kapatılır, okumayı bırakan istemciler 60 saniye sonra düşürülür. Bellek boşaltma (memory shedding) varsayılan ayarlarıyla açıktır. Arka uç aynı anda en fazla 500 istek alır ve önbelleğin 256 MiB belleği vardır. `ployrix-gateway --check-config` ile denetleyin: `ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)`.

## Açık dosyalar

Vekil sunucudan geçen bir bağlantı iki dosya tanımlayıcısı tutar: istemcinin ve, bir istek sürerken, upstream'in. `2 × limits.max_connections + 256` açık dosya hesaplayın (256 dosyalar, dinleyiciler ve günlükler içindir); `max_connections` 20.000 iken bu 40.256'dır. Gateway açılışta açık dosyalar için yumuşak sınırını sert sınıra yükseltir (günlükte `limit on open files raised from=... to=...` yazar). Bu sayıyı sürecin sınırının altında tutun (birimde `LimitNOFILE`, `ulimit -n` ya da Docker'da `--ulimit nofile`). Doctor bu konuda uyarır (`RES-001`).

## Bağlantı işçileri

| Değişken | Varsayılan | Etkisi |
|---|---|---|
| `GATEWAY_CONNECTION_WORKERS` | çekirdek başına bir | İstemci bağlantılarına kaç tek iş parçacıklı işçinin hizmet vereceği. `0` onları ortak çalışma zamanında (runtime) sunar. Linux'ta her işçinin kendi dinleme soketi vardır; yeni bağlantıya geldiği yerde hizmet verilir. |
| `GATEWAY_HTTP1_FAST` | açık | `0` veya `false`: HTTP/1.1 için gateway'in kendi döngüsü yerine hyper kullanılır. |
| `GATEWAY_HTTP1_FLAT` | açık | `0` veya `false`: her istek genel istek zincirinden geçer. |

Son ikisi, bir sorundan şüphelenirseniz önceki motora dönmenin yollarıdır. Bir yapılandırmanın anlamını asla değiştirmezler. Üçü de açılışta bir kez okunur (servisin ortamında ayarlayıp yeniden başlatın).

## İsteklerin günlüğü

Her istek için bir satır yazmak biraz işlemci zamanı alır. Bunu çok sayıda küçük cevapta fark edersiniz, büyük cevaplarda pek etmezsiniz. Satırları tek bir iş parçacığı biçimlendirip yazar; isteklere hizmet veren iş parçacıkları onları yalnızca teslim eder. Bu yüzden hiçbir istek diski ya da günlüğü okuyanı beklemez.

| İstediğiniz | Nasıl |
|---|---|
| İstekler bir dosyada olsun. Kurulu bir gateway'de böyledir: `/var/log/ployrix-gateway/access.log` | `--access-log-file <file>`. Bu durumda süreç günlüğünde istek satırı olmaz. |
| İstekler süreç günlüğünde olsun. Gateway'i elle ya da bir kapsayıcıda başlattığınızda böyledir | Ayar gerekmez. |
| İkisi birden | `--access-log-file <file>` ve ortamda `RUST_LOG=info`. Her istek iki kez yazılır. |
| Hiçbiri | Ortamda `RUST_LOG=info,access=off`; `--access-log-file` verilmez. Kurulu bir gateway'de ayrıca arkası boş bir `GATEWAY_ACCESS_LOG_FILE=`. |

Yalnızca çok küçük yanıtlar veren bir deneme makinesinde bu satırlar saniyedeki isteklerin %3'üne ve istek başına %4 ile %8 arası ek işlemci süresine mal oldu. [BENCHMARKS.md](https://github.com/ployrix/gateway/blob/main/docs/BENCHMARKS.md) dosyasındaki ölçümler, erişim günlüğünü açıkça belirtenler dışında, bu satırlar olmadan yapılmıştır. Bir satırda ne yazdığı [Günlükler, metrikler ve izleme](/tr/operate/observability/#erişim-günlüğü) sayfasındadır.

## Zaman aşımları ve sınırlar

| Ayar | Varsayılan | İzin verilen | Anlamı | Yanlış ayarlanırsa |
|---|---|---|---|---|
| `limits.idle_connection_timeout_ms` | `75000` | `0` (kapalı) veya 100 ile 86.400.000 arası | Boştaki bağlantıların tuttuğu yerleri boşaltır. | Kapalıyken boştaki istemciler yerleri sonsuza dek tutar. Öndeki yük dengeleyicininkinden (çoğunlukla 60 sn) kısaysa dengeleyici ara sıra `502` döner. |
| `limits.client_write_timeout_ms` | `60000` | `0` (kapalı) veya 100 ile 86.400.000 arası | Okumayı bırakan istemcileri düşürür. | Kapalıyken yavaş okuyanlar belleği işgal eder. |
| `limits.max_connections_per_client` | `256` | 0 (kapalı) ile 1.000.000 arası | Tek bir istemcinin tutabileceği açık bağlantı sayısı. | Bir vekil sunucu ya da NAT arkasında birçok kullanıcı tek adresi paylaşır ve sınıra takılır. |
| `limits.request_header_timeout_ms` | `10000` | 100 ile 600.000 arası | İstek başlığını gönderme süresi. | Çok düşükse yavaş mobil istemciler düşer. |
| `limits.max_request_body_bytes` | 100 MiB | 0 ile 2^40 arası | En büyük istek gövdesi. | Çok düşükse yüklemeler engellenir (`413`). |
| `upstreams[].timeouts` | bağlantı 5 sn, başlıklar 60 sn | bkz. [Upstream'ler](/tr/configure/upstreams/) | Arka uç beklemelerini sınırlar. | Çok yüksekse takılan bir arka uç istekleri bekletir. |
| `upstreams[].limits.max_connections` | yok | | Bir arka uca doğru yoldaki istekleri sınırlar. | Verimi yaklaşık olarak `max_connections` bölü arka ucun cevap süresiyle sınırlar; bu yüzden en yüksek yükünüze eşit ya da üstünde ayarlayın. |
| `resolver` | `refresh_ms` 5000, `timeout_ms` 2000 | | Target adlarının nasıl yeniden çözüldüğü. | Yavaş yenileme ölü adresleri daha uzun tutar. |

`min_response_rate` (varsayılan olarak kapalı), doğrudan internete bakan gateway'lerde yavaş okuyanları yakalar.

## Önbellek ve sıkıştırma

- `cache.memory_bytes` değerini içeriğinize göre boyutlandırın (varsayılan 64 MiB). Daha büyük bir küme için bir `disk` katmanı ekleyin.
- `compress` varsayılan olarak kapalıdır. Sırları yansıtılan girdiyle karıştırmayan metin içerik için rota başına açın (BREACH).
- Brotli ve Zstandard yayınlanan programlarda vardır; ziyaretçi kabul ediyorsa onlar seçilir: geçerken sıkıştırılan cevaplarda Zstandard, sıkıştırılmış hâli saklananlarda Brotli. Kendi derlemenizde `brotli` ve `zstd` özellikleri gerekir, yoksa gzip kullanılır.

Bkz. [Önbellek](/tr/configure/caching/) ve [Başlıklar, sıkıştırma ve hata sayfaları](/tr/configure/headers-errors/).

## Derleme

Program boyutu ve açılış hızı projenin hedefleridir. Bağımlılıklar cargo özelliklerinin (feature) arkasındadır. Daha az özellikle yapılan bir sürüm derlemesi daha küçüktür: bkz. [Kaynaktan](/tr/install/from-source/).

## Bellek koruması

`limits.memory_shedding`, gateway bellek sınırına yaklaştığında yeni istekleri `503` ve `Retry-After: 1` ile reddeder; böylece çekirdek süreci ve onunla birlikte her bağlantıyı öldürmez.

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `enabled` | `true` | `false` ayarları korur ama boşaltmayı kapatır. |
| `high_percent` | `90` | 2 ile 99 arası. Sınırın bu oranında boşaltmaya başlar. |
| `low_percent` | `80` | 1 ile `high_percent` altı arası. Bu oranda yeniden kabul etmeye başlar. |
| `interval_ms` | `1000` | 100 ile 60.000 arası. Ölçümler arasındaki süre. |
| `limit_bytes` | algılanır | cgroup ya da makine sınırı yerine bu değere göre ölçer. |

`"protection": "adaptive"` altında varsayılan ayarlarıyla açıktır. `gateway_memory_shedding` metriğiyle izleyin ([Günlükler, metrikler ve izleme](/tr/operate/observability/)).

## Önce ölçün

Körlemesine ayar yapmayın. Metriklerde `gateway_request_duration_seconds` ve `gateway_connections_active` değerlerine bakın, sonra tek bir ayarı değiştirip karşılaştırın. Darboğaz arka uçsa bu ayarların hiçbiri işe yaramaz.
