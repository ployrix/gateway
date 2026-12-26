---
title: Günlükler, metrikler ve izleme
description: "Gateway'in ne yaptığını görün: süreç günlüğü, JSON erişim günlüğü, Prometheus metrikleri, durum uç noktası ve OpenTelemetry izleri."
---

Gözlemlenebilirlik, çalışan bir programın ne yaptığını görebilmek demektir. Gateway size dört görünüm sunar: süreç günlüğü (programın kendisinin söyledikleri), erişim günlüğü (her istek için bir kayıt), metrikler (grafiğini çizebileceğiniz ve alarm kurabileceğiniz sayılar) ve izler (trace; tek bir isteğin birkaç sistemden geçtiği yol).

"Çalışıyor mu?", "O isteğe ne oldu?" ya da "Beni uyandırmalı mı?" sorularını cevaplamak istediğinizde bu sayfayı kullanın. Sonunda okuyabileceğiniz bir günlüğünüz, betikle kullanabileceğiniz bir durum denetiminiz ve Prometheus için bir metrik uç noktanız olur. Buradaki tüm komutlar gerçek bir gateway'e karşı çalıştırıldı.

## Süreç günlüğü

Süreç günlüğü programın kendi günlüğüdür: nerede dinlediği, uygulanan ya da reddedilen yapılandırmalar, sertifika sorunları. Standart çıktıya (stdout) yazılır: gateway'i systemd çalıştırıyorsa sistem günlüğünde (journal), bir kapsayıcıda çalışıyorsa `docker logs` çıktısındadır.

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
| `RUST_LOG` (ortam değişkeni) | `info`; erişim günlüğü dosyası varsa `info,access=off` | `debug`, `warn`, `info,access=off` gibi bir filtre | `debug` gürültülüdür ve yoğun bir gateway'i yavaşlatır. `warn`, bir yeniden yüklemede hata ayıklarken isteyebileceğiniz `configuration applied` satırlarını gizler. |

```bash
ployrix-gateway --config gateway.json --log-format json
RUST_LOG=info,access=off ployrix-gateway --config gateway.json
```

Kimlik bilgileri hiçbir zaman günlüğe yazılmaz.

## Erişim günlüğü

Erişim günlüğünde her istek için bir satır vardır. Nerede olduğu, gateway'in nasıl başlatıldığına bağlıdır:

| Nasıl başlatıldı | İstekler nerede |
|---|---|
| Kurulum programıyla | Kendi dosyalarında: `/var/log/ployrix-gateway/access.log`. Sistem günlüğünde yalnızca gateway'in kendi söyledikleri kalır. |
| Elle ya da bir kapsayıcıda | Süreç günlüğünde: listener, karşı taraf adresi, metot, path (sorgu dizesi olmadan), durum, rota, upstream, target ve süre. |

```bash
sudo tail -F /var/log/ployrix-gateway/access.log
```

Gateway'i kendiniz başlatıyorsanız ve istekler ayrı bir dosyaya yazılsın istiyorsanız dosyanın yolunu verin:

```bash
ployrix-gateway --config gateway.json --access-log-file /var/log/ployrix-gateway/access.log \
  --access-log-max-mib 100
```

Bu durumda süreç günlüğünde istek satırı olmaz; ikisini birden istiyorsanız `RUST_LOG=info` verin. Dosyanın her satırı bir JSON nesnesidir. Arka ucuna ulaşamayan bir isteğin satırı:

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
| `request_id` | Gateway'in hata sayfasındaki kimlik. Yalnızca orada olur; uygulamanızın verdiği bir cevapta yoktur. |

Satır, cevap sonuna kadar gönderildiğinde yazılır; uzun bir indirme bittiğinde görünür. Bir WebSocket'in satırı ise açıldığında yazılır: ne kadar açık kaldığı ve içinden ne kadar veri geçtiği satırda yoktur. Okunamayan bir isteğin (örneğin bozuk başlıklar) metodu `-` olur, host'u ve path'i boş kalır.

Sorgu dizesi günlüğe yazılmaz; böylece adreslerdeki belirteçler günlüğün dışında kalır. Bir araç sorguya ihtiyaç duyuyorsa, örneğin saldırı aramak için, `--access-log-query` ekleyin ve dosyayı gizli bilgi gibi koruyun.

### Dosya dolunca yenisi

Gateway yeni bir dosyaya kendisi geçebilir; böylece günlük diski doldurmaz:

| Bayrak | Değişken | Varsayılan | Anlamı |
|---|---|---|---|
| `--access-log-file <file>` | `GATEWAY_ACCESS_LOG_FILE` | yok | Dosyanın kendisi. |
| `--access-log-max-mib <n>` | `GATEWAY_ACCESS_LOG_MAX_MIB` | hiçbir zaman | Dosya `n` MiB olunca yeni bir dosyaya geçer. Dolan dosya `access.log.1` olur, ondan önceki `access.log.2` olur ve böyle devam eder. |
| `--access-log-keep <n>` | `GATEWAY_ACCESS_LOG_KEEP` | `5` | Kaç dolu dosyanın saklanacağı. En eskisi silinir. |

Kurulu serviste değişkenler vardır, değerleri `100` ve `5`'tir: günlük en fazla yaklaşık 600 MiB yer tutar. Başka sayılar için `sudo systemctl edit ployrix-gateway` komutunu çalıştırın, istediğinizi oraya yazın ve servisi yeniden başlatın. Güncellemeler buna dokunmaz:

```ini
[Service]
Environment=GATEWAY_ACCESS_LOG_KEEP=20
```

logrotate kullanıyorsanız boyutu vermeyin. Kurulu serviste bunun için `Environment=GATEWAY_ACCESS_LOG_MAX_MIB=` yazın ve arkasını boş bırakın. Gateway, dosyasının taşındığını 5 saniye içinde görür ve sinyal beklemeden yeni bir dosyada devam eder.

### Neye ihtiyacı var

- **Klasör** var olmalı ve gateway'in hesabı ona yazabilmelidir. Yoksa gateway başlamaz ve nedenini söyler. Kurulum programı bunu kendisi ayarlar.
- **Dolu bir disk** gateway'i durdurmaz: istekler, yeniden başlatmadan sonra bile, karşılanır; yer açılınca günlük devam eder. O zamana kadar satırların ilk 256 KiB'ı (yaklaşık 800 satır) bekler, sonrakiler kaybolur. Gateway kapanırken hâlâ bekleyenler de kaybolur. Süreç günlüğü dosyanın yazılamadığını hemen, ardından kaç satırın beklediğini ve kaçının eksik olduğunu dakikada bir söyler.
- **Hiçbir istek günlüğü beklemez.** Yazılabilenden fazlası gelirse istekler değil satırlar kaybolur. Süreç günlüğü kaç satırın kaybolduğunu en çok dakikada bir söyler, `gateway_log_lines_lost_total` metriği de onları sayar.
- **Her istekte yinelenen bir hata dakikada on kez yazılır.** PHP-FPM, forward-auth hizmeti, LDAP dizini ya da giriş sağlayıcısı çalışmıyorken her ziyaretçi bir uyarı doğururdu. Her site ya da hizmet için dakikanın ilk on uyarısı yazılır; sonraki uyarı, kaç tanesinin atlandığını `not_logged` alanında söyler. PHP betiklerinin hata çıktısına yazdıkları için sınır, site başına dakikada 100 satırdır.
- **Kim okuyabilir:** dosyada ziyaretçilerinizin adresleri vardır. Kurulu bir gateway'de onu yalnızca root ve gateway'in hesabı açabilir; panel de bu klasörü sunacak bir rotayı reddeder.

### Başka bir programın okuması

Kendi hesabıyla çalışan bir günlük toplayıcıya (burada `shipper`) izni bir ACL ile verin (`acl` paketi). Her yeni dosyada olması için izin klasöre de gerekir. İkinci komut şu anda var olan dosyalar içindir; adlarını yalnızca root görebildiği için tırnak içindedir:

```bash
sudo setfacl -m u:shipper:rx,d:u:shipper:r,d:g::- /var/log/ployrix-gateway
sudo sh -c 'setfacl -m u:shipper:r /var/log/ployrix-gateway/access.log*'
```

Dosyayı başka bir gruba vermek kalıcı olmaz: sonraki dosyada o grup yoktur. Hesabı `ployrix-gateway` grubuna eklemeyin: o zaman gateway'i yönetebilir.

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
| `gateway_log_lines_lost_total` | Bir günlükte eksik kalan satırlar; `log` (`access`, `process`) ve `reason` değerine göre: `queue_full` (yazılabilenden fazlası geldi) ya da `write_failed` (örneğin disk dolu). |

En küçük Prometheus işi (loopback üzerinde TCP yönetim listener'ı olan bir gateway):

```yaml
scrape_configs:
  - job_name: ployrix-gateway
    static_configs:
      - targets: ["127.0.0.1:9901"]
```

Kurulum programıyla kurulduğunda yönetim API'sinin TCP portu yoktur, bu yüzden Prometheus'un ulaşabileceği bir şey yoktur. Aynı makineden metrik toplamak istiyorsanız gateway'i ek bir loopback adresiyle başlatın ya da soketi okuyan yerel bir exporter kullanın.

## İzleme

Bir iz (trace), tek bir isteği birkaç sistem boyunca izler; örneğin gateway, uygulamanız ve bir veritabanı. İz aktarımı yayınlanan programlarda vardır, siz bir toplayıcı (collector) yazana kadar kapalıdır ve OTLP'yi HTTP üzerinden gönderir:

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
| Sistem günlüğünde isteklerimin satırları yok | Kurulu bir gateway'de istekler `/var/log/ployrix-gateway/access.log` dosyasındadır. |
| `cannot open the access log` yazıyor ve gateway başlamıyor | Klasör yok ya da gateway'in hesabı ona yazamıyor. `--access-log-max-mib` ile dosyanın adı bir bağ (link) da olamaz. |
| `the access log cannot be written; its lines wait` yazıyor | Disk dolu. Yer açın; bekleyen satırlar yazılır. |
| Bir indirme erişim günlüğü dosyasında yok | Hâlâ sürüyor. Satırı bitince yazılır. |
| `/metrics`, `404` cevabı veriyor | `modules` içinde `observability` modülü kapatılmış. |
