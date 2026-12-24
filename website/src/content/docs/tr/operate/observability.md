---
title: Günlükler, metrikler ve izleme
description: "Gateway'in ne yaptığını görün: süreç günlüğü, JSON erişim günlüğü, Prometheus metrikleri, durum uç noktası ve OpenTelemetry izleri."
---

Gözlemlenebilirlik, çalışan bir programın ne yaptığını görebilmek demektir. Gateway size dört görünüm sunar: süreç günlüğü (programın kendisinin söyledikleri), erişim günlüğü (her istek için bir kayıt), metrikler (grafiğini çizebileceğiniz ve alarm kurabileceğiniz sayılar) ve izler (trace; tek bir isteğin birkaç sistemden geçtiği yol).

"Çalışıyor mu?", "O isteğe ne oldu?" ya da "Beni uyandırmalı mı?" sorularını cevaplamak istediğinizde bu sayfayı kullanın. Sonunda okuyabileceğiniz bir günlüğünüz, betikle kullanabileceğiniz bir durum denetiminiz ve Prometheus için bir metrik uç noktanız olur. Buradaki tüm komutlar gerçek bir gateway'e karşı çalıştırıldı.

## Süreç günlüğü

Süreç günlüğü programın kendi günlüğüdür: nerede dinlediği, uygulanan ya da reddedilen yapılandırmalar, sertifika sorunları. Standart hataya (stderr) yazılır. systemd ile `journalctl` kullanarak okuyun:

```bash
sudo journalctl -u ployrix-gateway -n 50 --no-pager
```

Bir başlangıçtan gerçek satırlar:

```text
INFO ployrix_gateway::server: listening listener=web address=0.0.0.0:80 protocol=Http
INFO ployrix_gateway::control: configuration applied generation=1 revision=None
INFO ployrix_gateway: admin API listening address=0.0.0.0:9901 token=true mtls=false
```

Uyarılar riskli kurulumları bildirir, örneğin `credential file is readable by group or others; make it 0600` ya da `the admin API listens on a non-loopback address without mutual TLS`.

| Ayar | Varsayılan | İzin verilen değerler | Ne ters gidebilir |
|---|---|---|---|
| `--log-format` | `text` | `text`, `json` | `json` günlük toplayıcılara uygundur. Metin bekleyen bir toplayıcı onu ayrıştıramaz. |
| `RUST_LOG` (ortam değişkeni) | `info` | `debug`, `warn`, `info,access=off` gibi bir filtre | `debug` gürültülüdür ve yoğun bir gateway'i yavaşlatır. `warn`, bir yeniden yüklemede hata ayıklarken isteyebileceğiniz `configuration applied` satırlarını gizler. |

```bash
ployrix-gateway --config gateway.json --log-format json
RUST_LOG=info,access=off ployrix-gateway --config gateway.json
```

Kimlik bilgileri hiçbir zaman günlüğe yazılmaz.

## Erişim günlüğü

Varsayılan olarak her istek, süreç günlüğünde listener, karşı taraf adresi, metot, path (sorgu dizesi olmadan), durum, rota, upstream, target ve süre bilgisini içeren bir olaydır.

Her istek için bir JSON nesnesini ayrı bir dosyaya yazmak için bir yol verin:

```bash
ployrix-gateway --config gateway.json --access-log-file /var/log/ployrix-gateway/access.json
```

Bu durumda, `RUST_LOG` açmadıkça süreç günlüğündeki istek satırları kapanır. Arka ucuna ulaşamayan bir istek için o dosyanın bir satırı:

```json
{"StartUTC":"2026-12-19T10:49:12.680047561Z","RequestMethod":"GET","RequestHost":"example.com","RequestPath":"/","RequestProtocol":"HTTP/1.1","DownstreamStatus":503,"Duration":10709758,"DownstreamContentSize":24,"RequestContentSize":0,"ClientAddr":"192.168.172.1:57248","ClientHost":"192.168.172.1","ClientPort":"57248","RouterName":"site","ServiceName":"app","entryPointName":"web"}
```

| Alan | Anlamı |
|---|---|
| `StartUTC` | İsteğin başladığı an. |
| `DownstreamStatus` | Ziyaretçinin aldığı durum kodu. Cevabı kimin verdiğini bulmak için arka ucun kendi günlüğüyle karşılaştırın. |
| `Duration` | Nanosaniye cinsinden süre. |
| `RouterName`, `ServiceName` | Rota kimliği ve upstream kimliği. |
| `ClientAddr` | Gateway'in kullandığı istemci adresi (bkz. [Güvenlik ayarları](/tr/configure/security/#güvenilen-proxyler) içindeki `trusted_proxies`). |
| `entryPointName` | Listener adı. |

Klasör var olmalı ve gateway'in hesabı tarafından yazılabilmelidir. Dosyayı her zamanki aracınızla döndürün (rotate) ve ardından gateway'in silinmiş bir dosyaya değil yeni dosyaya yazdığını kontrol edin. Sorgu dizesi günlüğe yazılmaz; böylece adreslerdeki belirteçler günlüğün dışında kalır. Bir araç sorguya ihtiyaç duyuyorsa, örneğin saldırı aramak için, `--access-log-query` ekleyin ve dosyayı gizli bilgi gibi koruyun.

## Canlı istek izleme

Biri "hata alıyorum" dediğinde, isteğine olduğu anda bakın. Panelde **Live requests** sayfasını açın ya da terminalde şunu çalıştırın:

```bash
sudo ployrix-gateway traffic requests --host shop.example.com
```

Her satır saati, durum kodunu, uygulamanın cevaba başlamasının ne kadar sürdüğünü, ziyaretçinin adresini, isteği ve rotayı gösterir. Gateway'in reddettiği bir istekte hangi kuralın reddettiği de yazar, örneğin `over the route's rate limit` (rotanın hız limiti aşıldı) ya da `on the route's deny list` (rotanın engelleme listesinde).

| Yalnızca şunları göster | Seçenek |
|---|---|
| Gateway'in reddettiği ya da iletemediği istekler | `--refused` |
| Tek bir durum kodu ya da bir sınıf | `--status 404`, `--status 5xx` |
| Yavaş cevaplar | `--slow 500` (milisaniye) |
| Tek bir ziyaretçi ya da bir ağ | `--client 203.0.113.7`, `--client 203.0.113.0/24` |
| Tek bir rota ya da rotasız istekler | `--route shop`, `--unmatched` |
| Yolun bir parçası | `--path /api/` |
| Bu panele bağlı başka bir gateway | `--node eu-2` |

Ctrl-C ile durdurun.

- Şu andan sonraki istekleri görürsünüz, öncekileri değil. Onlar için erişim günlüğünü kullanın.
- Kimse bakmıyorken gateway hiçbir şey tutmaz; sorgu dizesini, başlıkları ve gövdeleri hiçbir zaman göstermez.
- Listede ziyaretçilerin adresleri vardır. Operator ya da daha yüksek bir rol veya `requests` kapsamlı bir belirteç gerekir; kimin izlediği denetim kaydına yazılır.

## Durum

Yönetim API'sindeki `GET /status` ya da `ployrix-gateway status`, neyin canlı olduğunu gösterir. Düğüme `--node-id` ile bir ad verin.

```bash
curl -s -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" http://127.0.0.1:9901/status
```

Gerçek çıktı (kısaltılmış):

```json
{"node_id":"edge1","generation":1,"revision":null,"applied_at_unix":1797677350,"last_rejected":null,"listeners":[{"name":"web","address":"0.0.0.0:80"}],"routes":1,"certificates":0,"upstreams":[{"id":"app","targets":[{"address":"127.0.0.1:9","healthy":true,"responses":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0}}]}],"open_connections":0}
```

`generation` her uygulanan yapılandırmayla artar. `last_rejected`, gateway'in reddettiği son yapılandırmayı açıklar. Belirteç olmadan `401` alırsınız. Kurulu bir gateway'de yönetim API'si bir sokettir: `curl` komutuna `--unix-socket /run/ployrix-gateway/admin.sock` ekleyin ve host olarak `http://localhost` kullanın.

## Sağlık uç noktaları

Üç uç nokta, yönetim listener'ının kullandığı her adreste belirteç olmadan cevap verir:

| Uç nokta | Cevap | Ne için kullanılır |
|---|---|---|
| `/healthz` | `ok` | "Süreç canlı mı?" Başarısız olursa yeniden başlatın. |
| `/readyz` | Bir yapılandırma uygulandıktan sonra `ready`, aksi halde `503` | "Trafik gönderebilir miyim?" Bir yük dengeleyicide kullanın. |
| `/metrics` | Prometheus metni | Metrik toplama (scrape). |

Yönetim portunu internete açmayın.

## Metrikler

Prometheus metrikleri yönetim listener'ındadır:

```bash
curl -s http://127.0.0.1:9901/metrics | head
```

Gerçek örnekler:

```text
gateway_requests_total{listener="web",route="site",code="5xx"} 1
gateway_request_duration_seconds_bucket{le="0.0005",listener="web",route="none"} 0
```

Temel metrikler `gateway_requests` (listener, rota ve durum sınıfına göre), `gateway_request_duration_seconds` (bir histogram), `gateway_upstream_errors`, `gateway_upstream_target_healthy`, `gateway_connections_active`, `gateway_config_reloads`, `gateway_config_generation` ve bellek göstergeleridir. Bir özellik kullanıldığında (ACME, WAF, önbellek, ülkeler, ağlar, engelleme listesi) daha fazlası görünür. Etiket değerleri istek verisinden değil yalnızca yapılandırmanızdan gelir; bu yüzden bir saldırgan seri sayısını artıramaz. `route="none"`, hiçbir rotaya uymayan istekleri sayar.

Alarm kurmaya değer sayaçlar:

| Metrik | Anlamı |
|---|---|
| `code="5xx"` ile `gateway_requests_total` | Ziyaretçilerin gördüğü hatalar. Hız üzerine alarm kurun. |
| `gateway_overload_rejections_total` | Aşırı yük sınırlarınca reddedilen istekler, `kind` değerine göre. |
| `gateway_upstream_errors_total` | `kind` değerine göre upstream hataları (örneğin `timeout`). |
| `gateway_upstream_target_healthy` | Sağlık kontrolünden geçemeyen bir target için `0`. |
| `gateway_acme_certificate_failing` | Bir sertifika siparişi başarısız olurken `1`. |
| `gateway_certificate_file_reloads_total` | Sertifika dosyası yeniden yüklemeleri, `reloaded` veya `refused`. |
| `gateway_memory_shedding` | Bellek boşaltma (shedding) etkinken `1`. |

En küçük Prometheus işi (loopback üzerinde TCP yönetim listener'ı olan bir gateway):

```yaml
scrape_configs:
  - job_name: ployrix-gateway
    static_configs:
      - targets: ["127.0.0.1:9901"]
```

Kurulum programıyla kurulduğunda yönetim API'sinin TCP portu yoktur, bu yüzden Prometheus'un ulaşabileceği bir şey yoktur. Aynı makineden metrik toplamak istiyorsanız gateway'i ek bir loopback adresiyle başlatın ya da soketi okuyan yerel bir exporter kullanın.

## İzleme

Bir iz (trace), tek bir isteği birkaç sistem boyunca izler; örneğin gateway, uygulamanız ve bir veritabanı. İz aktarımı bir derleme seçeneğidir (`otel` özelliği, varsayılan olarak kapalı) ve OTLP'yi HTTP üzerinden gönderir:

```bash
ployrix-gateway --config gateway.json \
  --otlp-endpoint http://collector:4318/v1/traces --otlp-sample 0.1
```

| Bayrak | Varsayılan | Anlamı |
|---|---|---|
| `--otlp-endpoint <url>` | kapalı | İzlerin gönderileceği yer. |
| `--otlp-sample <ratio>` | `1` | Kaydedilen yeni izlerin oranı, 0 ile 1 arası. `0.1` onda birdir. İstemcinin zaten başlattığı bir iz kendi kararını korur. |
| `--otlp-service-name <name>` | `ployrix-gateway` | İzleme aracınızdaki servis adı. |
| `--otlp-headers-file <file>` | yok | Toplayıcıya (collector) gönderilen `Name: value` satırları (kimlik bilgileri). Dosyayı `0600` izniyle tutun. |

Span'ler sorgu olmadan istek path'ini, host'u, istemci adresini, rotayı ve upstream'i taşır. Gateway W3C iz bağlamını arka uca aktarır; böylece arka ucun span'leri aynı ize katılır. İzleri yalnızca güvendiğiniz bir toplayıcıya gönderin. Bu özellik olmadan derlenen bir program `--otlp-endpoint` bayrağını reddeder.

:::note
OTLP üzerinden yalnızca izler gönderilir. Günlükler ve metrikler gönderilmez.
:::

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| `/metrics` adresine `curl` reddediliyor | Yönetim listener'ı kapalı (`--admin off`) ya da bir sokette. `--unix-socket` kullanın. |
| `/status`, `401` cevabı veriyor | Belirteç eksik ya da yanlış. Belirteç, belirteç dosyasının içeriğinin tamamıdır. |
| Erişim günlüğü dosyası boş kalıyor | Klasör yok ya da hesap ona yazamıyor. Süreç günlüğü nedenini söyler. |
| `/metrics`, `404` cevabı veriyor | `modules` içinde `observability` modülü kapatılmış. |
