---
title: Yapılandırma dosyası
description: Gateway JSON yapılandırmasını nasıl okur ve uygular, hangi bölümleri vardır, bir dosyayı uygulamadan önce nasıl denetlersiniz ve bir şey yanlışsa ne olur.
---

Gateway tek bir JSON belgesiyle yapılandırılır. Bu sayfa belgede ne olduğunu, gateway'in onu nasıl okuduğunu, bir değişikliği uygulamadan önce nasıl denetleyeceğinizi ve nasıl uygulayacağınızı gösterir. Alanların ayrıntıları [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md) dosyasındadır.

Sonunda `gateway.json` dosyasını gönül rahatlığıyla düzenleyebilirsiniz: bir hatanın çalışan bir gateway'i asla bozamayacağını bilirsiniz, çünkü gateway hatalı bir belgeyi reddeder ve eskisini korur.

Yeni bir kelimeyle karşılaşırsanız [Kavramlar](/tr/start/concepts/) sayfasına bakın.

## Eksiksiz bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}],
                 "health_check": {"path": "/health"}}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

Bu ne yapar: gateway 80. portu dinler. `example.com` için gelen istekler `127.0.0.1:8080` adresindeki uygulamaya gider. Gateway her 5 saniyede uygulamaya `GET /health` sorar ve bu çalıştığı sürece trafik gönderir. Uygulamanızda böyle bir sayfa yoksa var olan bir yolu yazın ya da `health_check` alanını çıkarın: yoksa her ziyaretçi `503` alır.

## Belgenin bölümleri

`version` dışındaki her bölüm isteğe bağlıdır. Olmayan bir liste "hiç yok" demektir.

| Anahtar | Ne tutar | Sayfa |
|---|---|---|
| `version` | `1` olmalı. Zorunlu. | bu sayfa |
| `revision` | Sizin seçtiğiniz bir etiket (1 ile 128 arası yazdırılabilir karakter). Gateway onu durumunda gösterir; böylece hangi belgenin canlı olduğunu anlarsınız. | bu sayfa |
| `listeners` | Gateway'in bağlantı kabul ettiği adresler ve portlar. | [Kavramlar](/tr/start/concepts/#listener-dinleyici) |
| `certificates` | Sizin sağladığınız sertifika ve anahtar dosyaları. | [TLS ve ACME](/tr/configure/tls-acme/) |
| `upstreams` | Arka uç grupları, dengeleme, sağlık kontrolleri ve zaman aşımları. | [Upstream'ler](/tr/configure/upstreams/) |
| `routes` | Hangi host ve path'in nereye gittiği, bir de middleware'ler. | [Yönlendirme](/tr/configure/routing/) |
| `tcp_routes` | TCP servisleri için rotalar; TLS burada sonlanır ya da olduğu gibi geçer. | [HTTP/2 ve HTTP/3](/tr/configure/http-protocols/) |
| `udp_routes` | UDP servisleri için rotalar. | [UDP servisleri](/tr/configure/http-protocols/#udp-servisleri) |
| `limits` | Bağlantı, istek ve zaman aşımı sınırları. | [Hız sınırları ve bağlantı sınırları](/tr/configure/limits/) |
| `resolver` | `app:8080` gibi target adlarının adreslere nasıl çevrildiği. | [Upstream'ler](/tr/configure/upstreams/) |
| `acme` | Otomatik sertifikalar. | [TLS ve ACME](/tr/configure/tls-acme/) |
| `cache` | Yanıt önbelleğinin boyutu. | [Önbellek](/tr/configure/caching/) |
| `cluster` | Sertifika doğrulamalarını paylaşan birkaç gateway. | [Düğümler](/tr/manage/nodes/) |
| `geoip` | Ülke ve ağ filtreleri için veritabanları. | [Modüller, küme ve veritabanları](/tr/configure/modules-cluster/) |
| `blocklist` | Hiçbir route'un yanıt vermediği adresler ve ağlar. | [Güvenlik ayarları](/tr/configure/security/#ziyaretçileri-her-yerde-engelleme) |
| `api_gateway`, `ai_gateway` | API anahtarları, JWT, OIDC, LDAP ve AI uç noktası (`ai_gateway` bir önizlemedir: beta derlemelerinde yoktur). | [API ve AI gateway](/tr/configure/api-ai/) |
| `waf` | WAF programının nerede olduğu. | [WAF'ı açın](/tr/guides/waf/) |
| `certificate_watch_interval_ms` | Sertifika dosyalarının değişiklik için ne sıklıkla denetlendiği. Varsayılan `10000`. `0` kapatır. | [TLS ve ACME](/tr/configure/tls-acme/) |
| `error_pages` | Gateway'in kendi hataları için sayfalar. | [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md) |
| `security_headers` | Her rota için varsayılan bir güvenlik başlıkları kümesi. | [Güvenlik ayarları](/tr/configure/security/) |
| `exclusive_hosts` | `true`: bir host adı her HTTP ve HTTPS listener'ında kendi tenant'ına aittir. Başka tenant'ların `*` rotaları o ada yanıt vermez, yalnızca ziyaretçiyi HTTPS'e yönlendirebilir. Varsayılan `false`. | [Yönlendirme](/tr/configure/routing/) |
| `modules` | İsteğe bağlı modülleri kapatır: `{"http_cache": {"enabled": false}}`. | [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md) |

Depoda bir JSON Schema vardır: `schemas/gateway-config.schema.json`. Tamamlama ve anında hata işaretleri için düzenleyicinizi ona yönlendirin.

## Kurallar

- `version` `1` olmalı. Başka her değer reddedilir.
- Bilinmeyen alanlar reddedilir. Yanlış yazılmış bir alan bir hatadır, asla sessizce varsayılana dönmez.
- Doğrulama belgenin tamamını denetler ve her sorunu `routes[2].action.upstream` gibi bir yolla bildirir. Bilinmeyen, eksik ya da yanlış türde bir alan önce ve tek başına bildirilir.
- Doğrulamadan geçmeyen bir belge asla uygulanmaz. Trafik son geçerli yapılandırmayla akmaya devam eder.
- Host adları küçük harfe çevrilir ve sondaki nokta kaldırılır.
- Adlar (`name`, `id`, `tenant`) `a-z`, `0-9`, `.`, `_` ve `-` karakterlerinden 1 ile 128 arası karakter kullanır ve bir harf ya da rakamla başlar.

En fazla 64 listener, 50.000 sertifika, 50.000 upstream, 100.000 rota, 10.000 TCP rotası ve 1.000 UDP rotası. Bütün rotaların host'ları, bulundukları her listener için bir kez sayılarak, en fazla 1.000.000 olabilir. `PUT /config` için bir gövde en fazla 64 MiB olabilir.

## Uygulamadan önce denetleyin

```bash
ployrix-gateway --check-config gateway.json
```

Belgeyi doğrular ve adını verdiği her sertifika dosyasını yükler. Hiçbir port bağlamaz, hiçbir şey yazmaz. `0` (kullanılabilir) ya da `1` (kullanılamaz) ile çıkar.

İyi bir dosya için beklenen çıktı, çıkış kodu `0`:

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
```

Hatalı bir dosyanın yazdıklarına üç örnek (çıkış kodu `1`):

| Hata | Çıktı |
|---|---|
| Bir rota var olmayan bir upstream'i gösteriyor. | `gateway.json: 1 configuration error; routes[0].action.upstream: unknown upstream 'app'` |
| Bir anahtar yanlış yazılmış (`actoin`). | `gateway.json: configuration is not valid JSON for the schema: unknown field`, ardından anahtar, orada izin verilen anahtarların listesi, satır ve yer (`in routes[0].actoin`) |
| Bir `https` listener'ı var ama sertifika yok. | `gateway.json: 1 configuration error; certificates: an https listener needs at least one certificate` |

ACME sertifikaları burada denetlenmez, çünkü ancak verildikten sonra var olurlar. Daha derin denetimler (riskli ayarlar, sertifika dosyaları, zaman aşımları) için Doctor'u kullanın: bkz. [Doctor](/tr/operate/doctor/).

## Dosya nasıl okunur

| Olay | Ne olur |
|---|---|
| `--config <file>` ile başlatma | Dosya okunur ve uygulanır. |
| `--config` dosyası kullanılamıyor | `--state-dir` içindeki son geçerli belge kullanılır. Yoksa gateway bir hatayla çıkar. |
| `--config` olmadan başlatma | Varsa son geçerli belge kullanılır. Yoksa gateway boş başlar ve `PUT /config` üzerinden bir belge bekler. |
| `SIGHUP` | `--config` dosyası yeniden okunur ve uygulanır. Geçersizse yeniden yükleme atlanır ve eski yapılandırma kalır. |
| Yönetim API'sinde `PUT /config` | Belgenin tamamını atomik olarak değiştirir. Kısmi güncelleme yoktur. |

`--state-dir`, `last-known-good.json` dosyasını tutar. Gateway bir belgeyi uygularken her yeni listener'ı bağlayabildiğini de denetler. Bir port doluysa belge reddedilir ve hiçbir şey değişmez: bkz. [Sorun giderme](/tr/operate/troubleshooting/).

## Bir değişikliği uygulama

Gateway'i nasıl kurduğunuza uyan yolu seçin.

**Headless mod ya da elle kurulum (düzenlediğiniz bir dosya):**

```bash
ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json
sudo systemctl reload ployrix-gateway
```

`reload`, `SIGHUP` gönderir. Dosya geçerli değilse günlükte `reload skipped; previous configuration stays live` yazar ve eski yapılandırma hizmet vermeye devam eder. Nedenini `journalctl -u ployrix-gateway -n 20` ile okuyun.

**Panel ya da terminal modu:** paneli, terminal arayüzünü ya da CLI'yi kullanın (sunucuda `sudo` ile, başka yerden bir belirteçle). Düzenlenecek bir dosya yoktur: şu anda çalışanı dışa aktarın, değiştirin ve uygulayın. CLI önce neyin değişeceğini gösterir:

```bash
ployrix-gateway config export --output gateway.json
# gateway.json dosyasını düzenleyin
ployrix-gateway config apply gateway.json --dry-run
ployrix-gateway config apply gateway.json
```

Dosya yapılandırmanın tamamı olur; sıfırdan yazılmış bir dosya bu yüzden diğer bütün siteleri kaldırır. Panele giden yolu (panelin kendi route'larını, onların listener'ını ya da sertifikasını) içermeyen bir dosya reddedilir, çünkü ondan sonra panele kimse ulaşamaz. İstediğiniz buysa `--without-panel` ekleyin. `ployrix-gateway config history` önceki sürümleri listeler, `ployrix-gateway config rollback <sürüm> --yes` birini geri getirir.

Bkz. [CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/).

**Yönetim API'si üzerinden** (loopback üzerinde bir yönetim adresiyle elle başlattığınız bir gateway; bkz. [Yönetim API'si listener'ı](/tr/manage/admin-api/)):

```bash
curl -X PUT --data-binary @gateway.json \
  -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" \
  http://127.0.0.1:9901/config
```

`422` cevabı hataları yollarıyla birlikte listeler. Bu arada başka biri yapılandırmayı değiştirdiyse değişiklik yapılmadan `409` almak için `X-Expected-Generation: <n>` (`GET /status` çıktısındaki `generation`) gönderin.

## Ana bayraklar

| Bayrak | Anlamı |
|---|---|
| `--config <file>` | JSON yapılandırması. `SIGHUP` ile yeniden okunur. |
| `--check-config <file>` | Doğrular ve çıkar. |
| `--state-dir <dir>` | Durum klasörü (`last-known-good.json` dosyasını tutar). |
| `--admin <addr\|off>` | Yönetim API'si adresi. Varsayılan `127.0.0.1:9901`. `off`, TCP listener'ı yok demektir. Loopback olmayan bir adres `--admin-token-file` gerektirir. |
| `--admin-socket <path>` | Yönetim API'sini ayrıca bir Unix soketinde sunar. |
| `--admin-token-file <file>` | Korunan yönetim uç noktaları için Bearer belirteci (en az 32 karakter). |
| `--drain-seconds <n>` | Kapanışta açık bağlantıların bitmesi için ne kadar beklenir. Varsayılan 30. Uzatırsanız servisin `TimeoutStopSec` değerini de yükseltin (birimde 45). |
| `--log-format <text\|json>` | Varsayılan `text`. Filtreyi `RUST_LOG` belirler (varsayılan `info`; erişim günlüğü dosyasıyla `info,access=off`). |
| `--access-log-file <file>` | Süreç günlüğündeki satırın yerine, bu dosyada her istek için bir JSON nesnesi. |
| `--access-log-query` | Bu dosyada sorgu dizelerini tutar. İçlerinde gizli bilgi olabilir. |
| `--access-log-max-mib <n>` | Dosya `n` MiB olunca yeni bir dosyaya geçer. Vermezseniz kapalıdır. |
| `--access-log-keep <n>` | Kaç dolu dosyanın saklanacağı (`access.log.1` en yenisidir). Varsayılan 5. |
| `--healthcheck` | İlk seçenek olarak: çalışan bir gateway'in `/healthz` adresine sorar ve `0` (sağlıklı) ya da `1` ile çıkar. `--ready` ile: `/readyz`. |
| `--version`, `--help` | Sürüm ve kullanım. |

Erişim günlüğünün dosyası ve iki sayısı, kurulu serviste olduğu gibi, ortam değişkenlerinden de gelebilir: [Dosya dolunca yenisi](/tr/operate/observability/#dosya-dolunca-yenisi).

Bayrakların tam listesi [başvuru belgesinde](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#14-command-line-flags) ve `ployrix-gateway --help` çıktısındadır.

## Sinyaller

| Sinyal | Davranış |
|---|---|
| `SIGHUP` | `--config` dosyasını yeniden okur ve uygular. |
| `SIGTERM`, `SIGINT` | Yeni bağlantı kabul etmeyi bırakır. Açık bağlantılar için en fazla `--drain-seconds` bekler. Sonra çıkar. |

## Sonraki adım

- Rota yazın: [Yönlendirme](/tr/configure/routing/).
- Bir şey başarısız oluyor: [Sorun giderme](/tr/operate/troubleshooting/).
