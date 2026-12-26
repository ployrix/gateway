---
title: HTTP/2 ve HTTP/3
description: "İstemcilerin ve arka uçların hangi protokolleri konuştuğu, HTTP/3'ün nasıl açılacağı, gRPC arka uçlarına nasıl ulaşılacağı ve TLS gateway'de sonlanarak ya da olduğu gibi geçerek TCP ve UDP servislerinin nasıl iletileceği."
---

Protokol, bir istemci ile bir sunucunun konuşmak için kullandığı dildir. Tarayıcılar HTTP/1.1, HTTP/2 ve giderek daha çok HTTP/3 konuşur. Arka uçlarınız başka bir şey konuşabilir, örneğin gRPC (HTTP/2 üzerinde çalışır). Gateway aralarında durur ve çevirir; böylece her taraf kendisine uyanı kullanır.

Hangi protokollerin kurulum gerektirmeden çalıştığını, HTTP/3'ün nasıl açılacağını, bir gRPC arka ucuna nasıl ulaşılacağını ve gateway'in hiç okumaması gereken trafiğin (veritabanları ya da başka bir yerde sonlandırmak istediğiniz TLS) nasıl iletileceğini öğrenmek için bu sayfayı okuyun. Sonunda HTTP/2 ile HTTPS sunan, bir gRPC arka ucuna ulaşan ve ham TCP ileten bir yapılandırmanız olur.

## İstemcilerin konuştukları

| Listener | Protokoller | Yapmanız gereken |
|---|---|---|
| `http` | HTTP/1.1 ve istemci sunucunun konuştuğunu biliyorsa h2c (TLS'siz HTTP/2). | Hiçbir şey. |
| `https` | ALPN `h2` ve `http/1.1` ile TLS. Tarayıcı ve gateway, ikisi de yapabiliyorsa HTTP/2'de anlaşır. | Hiçbir şey. Bir sertifika gerekir. |
| `http3` ile `https` | Ayrıca aynı port numarasında, UDP üzerinden QUIC ile HTTP/3. | `http3` nesnesini ekleyin, `443/udp` portunu açın. |

Bir HTTP/2 bağlantısı aynı anda en fazla 100 istek taşır. Bir istemcinin neyi müzakere ettiğini kontrol edin:

```bash
curl -skI --resolve example.com:443:127.0.0.1 https://example.com/ | head -1
```

```text
HTTP/2 200
```

## Arka uçların konuştukları

Bir upstream varsayılan olarak HTTP/1.1 konuşur ve orada WebSocket yükseltmeleri çalışır. gRPC sunucuları gibi TLS'siz HTTP/2 konuşan arka uçlar için `"protocol": "h2c"`, bunu TLS üzerinden konuşanlar için `"protocol": "h2"` ayarlayın (`https://` target'lar). İkisi de yükseltmeleri desteklemez. gRPC gibi HTTP/2'ye gerçekten ihtiyaç duyan bir uygulama değilse HTTP/1.1'de kalın. Tarayıcılar her durumda gateway'den HTTP/2 alır; gateway ile uygulama arasında ise HTTP/2 yalnızca daha çok bellek ve işlemci harcar. Bkz. [Uygulamaya HTTPS ile bağlanma](/tr/configure/upstreams/#uygulamaya-https-ile-bağlanma).

Tam bir örnek: tarayıcılara HTTP/2 ile HTTPS, normal bir arka uç ve bir gRPC arka ucu (sertifika dosyaları mevcut olmalıdır):

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "certificates": [{
    "name": "site", "hosts": ["example.com"],
    "cert_path": "/etc/ployrix-gateway/tls/site.pem",
    "key_path": "/etc/ployrix-gateway/tls/site.key"
  }],
  "upstreams": [
    {"id": "web-app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]},
    {"id": "grpc", "tenant": "me", "protocol": "h2c", "targets": [{"address": "127.0.0.1:50051"}]}
  ],
  "routes": [
    {"id": "app", "tenant": "me", "listeners": ["websecure"], "hosts": ["example.com"],
     "action": {"type": "forward", "upstream": "web-app"}},
    {"id": "rpc", "tenant": "me", "listeners": ["websecure"], "hosts": ["rpc.example.com"],
     "action": {"type": "forward", "upstream": "grpc"}}
  ]
}
```

Bu ne yapar: tarayıcılar `example.com` adresine HTTPS üzerinden ulaşır ve HTTP/2 kullanır. gRPC istemcileri `rpc.example.com` adresine HTTPS üzerinden ulaşır ve gateway, 50051 portundaki gRPC sunucusuyla düz HTTP/2 (h2c) konuşur. Kontrol: `ployrix-gateway --check-config gateway.json` komutu `ok (2 listeners, 2 routes, 2 upstreams, 1 certificates)` yazar.

Bir gRPC çağrısı bir HTTP hatasıyla başarısız oluyorsa upstream'de muhtemelen `"protocol": "h2c"` eksiktir.

## Tarayıcıdan gRPC (gRPC-Web)

Tarayıcıdaki bir betik gRPC konuşamaz. Onun tarayıcılar için hazırlanmış biçimi olan **gRPC-Web**'i konuşur. Gateway, `"protocol": "h2c"` ya da `"h2"` olan her upstream için ikisi arasında kendisi çevirir. Açılacak bir ayar yoktur, ek bir proxy de gerekmez.

Sayfa ile gRPC sunucusunun adları farklıysa (`app.example.com`, `rpc.example.com`'u çağırıyorsa) tarayıcı ayrıca izin ister. Bu izni route'taki `cors` verir:

```json
{"id": "rpc", "tenant": "me", "listeners": ["websecure"], "hosts": ["rpc.example.com"],
 "middlewares": {"cors": {
   "allow_origins": ["https://app.example.com"],
   "allow_methods": ["POST"],
   "allow_headers": ["content-type", "x-grpc-web", "x-user-agent", "grpc-timeout", "authorization"]
 }},
 "action": {"type": "forward", "upstream": "grpc"}}
```

- Kendi metadata adlarınızı `allow_headers`'a, betiğin cevaptan okuduklarını `expose_headers`'a ekleyin. Çağrının nasıl bittiği (`grpc-status`, `grpc-message`) için kayıt gerekmez: cevabın içindedir.
- İki biçim de çalışır: ikili (`application/grpc-web+proto`) ve metin (`application/grpc-web-text`). Sunucudan gelen akışlar mesaj mesaj ulaşır. Tarayıcı sunucuya akış gönderemez; bu gRPC-Web'in sınırıdır.
- `"protocol": "http1"` olan bir upstream çağrıları geldiği gibi alır; gRPC-Web'i kendisi konuşan sunucular içindir.
- Route'taki web uygulama güvenlik duvarı tarayıcının gönderdiğini görür. Metin biçiminde bu base64'tür.

## HTTP/3

HTTP/3 yayınlanan programlarda ve imajlarda hazır gelir, her listener için ayrı açılır. Bir `https` listener'ına `http3` ekleyin:

```json
{"name": "websecure", "address": "0.0.0.0:443", "protocol": "https", "http3": {}}
```

| Alan | Varsayılan | Anlamı | Yanlış ayarlanırsa |
|---|---|---|---|
| `http3` | yok | HTTP/3'ü açan bir nesne. Yalnızca `https` listener'larında. | `http3` özelliği olmadan yaptığınız kendi derlemeniz belgeyi reddeder. |
| `http3.advertise_port` | listener'ın portu | Farklı olduğunda (örneğin bir port eşlemesinin arkasında) istemcilerin kullanması gereken UDP portu. `0` olamaz. | İstemciler hiçbir şeyin dinlemediği bir portu dener ve HTTP/2'ye geri döner. |

Kurallar:

- HTTP/3 aynı port numarasında UDP üzerinden sunulur. Güvenlik duvarınızda `443/udp` portunu açın.
- TCP üzerindeki HTTPS cevapları bunu bir `Alt-Svc` başlığıyla duyurur; böylece tarayıcılar geçiş yapabileceklerini öğrenir.
- HTTP/3 kullanamayan bir istemci HTTP/2 kullanmaya devam eder. Hiçbir şey bozulmaz.

## TCP servisleri

Bazı trafik HTTP değildir: bir veritabanı, bir mesaj kuyruğu ya da arka uçta sonlandırmak istediğiniz TLS (gateway o zaman onu okuyamaz). `tcp_routes` içeren bir `tcp` listener'ı bağlantının baytlarını iletir.

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "db-in", "address": "0.0.0.0:5432", "protocol": "tcp"}
  ],
  "upstreams": [{"id": "db", "tenant": "me", "targets": [{"address": "10.0.0.9:5432"}]}],
  "tcp_routes": [{"id": "db", "tenant": "me", "listeners": ["db-in"], "upstream": "db",
                  "idle_timeout_seconds": 3600}]
}
```

Bu ne yapar: 5432 portuna gelen her bağlantı bayt bayt `10.0.0.9:5432` adresine gönderilir. Kontrol: `ok (2 listeners, 1 routes, 1 upstreams, 0 certificates)`.

| Alan | Varsayılan | Anlamı | Yanlış ayarlanırsa |
|---|---|---|---|
| `id`, `tenant` | zorunlu | Adlar, TCP route'ları arasında benzersiz. | |
| `listeners` | zorunlu | Var olan en az bir `tcp` listener'ı. | Bir HTTP route'u bir `tcp` listener'ına bağlanamaz, tersi de olmaz. |
| `upstream` | zorunlu | Aynı tenant'a ait bir upstream. | |
| `sni` | `[]` | Bir route seçmek için bağlantının ilk baytlarından okunan TLS sunucu adları. En fazla 256. | Boş liste, listener için her şeyi yakalayan route'tur. Her ad (ve her şeyi yakalayan) listener başına yalnızca bir route tarafından alınabilir. |
| `tls` | yok | `{}`, TLS'yi gateway'de sonlandırır (aşağıya bakın). İçindeki `alpn`, arka ucun konuştuğu protokol adlarını listeler. | |
| `send_proxy_protocol` | yok | `v1` ya da `v2`: arka uca istemcinin kim olduğunu söyler. | Arka uç bunu anlamalıdır, yoksa anlamsız veri görür. |
| `idle_timeout_seconds` | `3600` | 1 ile 86.400 arası. İki yönde de bu süre boyunca hiç bayt geçmezse bağlantıyı kapatır. | Çok düşükse sessiz veritabanı bağlantılarını keser. |

### TLS passthrough

`sni` adlarıyla gateway, route'u seçmek için TLS ClientHello mesajını okur. `tls` yoksa **o TLS'yi hiçbir zaman sonlandırmaz**: arka uç kendi sertifikasını gösterir.

```json
{"id": "db", "tenant": "me", "listeners": ["db-in"], "sni": ["db.example.com"], "upstream": "db"}
```

Böyle bir listener'daki bağlantılar bir TLS ClientHello ile başlamalıdır. Ham TCP, HTTP middleware'leriyle korunmaz: bir güvenlik duvarı ya da arka uçta kimlik doğrulama kullanın.

### TLS'yi gateway'de sonlandırma

Kendi TLS'si olmayan bir arka uç, örneğin aynı makinedeki bir PostgreSQL sunucusu, TLS'yi gateway'den alabilir:

```json
{"id": "db", "tenant": "me", "listeners": ["db-in"], "sni": ["db.example.com"],
 "upstream": "db", "tls": {"alpn": ["postgresql"]}}
```

Gateway `db.example.com` sertifikasını gösterir (`certificates` ya da ACME'den) ve içindekini arka uca gönderir. Adı doğrulayan bir istemciyle kontrol edin:

```bash
psql "host=db.example.com user=app sslmode=verify-full sslrootcert=system"
```

- Yapabiliyorsanız protokolü `alpn` içinde adlandırın. Yalnızca başka bir protokol öneren istemciler reddedilir; böylece kimse bir tarayıcının HTTPS isteğini veritabanınıza yönlendiremez. Hiç protokol önermeyen istemciye hizmet verilir.
- PostgreSQL istemcileri olduğu gibi çalışır. MySQL ve STARTTLS kullanan protokoller çalışmaz, çünkü TLS olmadan başlarlar: bunları TLS'si olan bir arka uca olduğu gibi geçirin.
- `https://` target'larda gateway arka uca kendi TLS bağlantısını açar.
- `tls` olan ve olmayan route'lar, her biri kendi adları için, aynı listener'ı paylaşabilir.

## UDP servisleri

DNS, oyun sunucuları, VoIP ve WireGuard UDP kullanır: tek tek datagramlar, bağlantı yok. Bir `udp` listener'ının tek route'u olur:

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "game", "address": "0.0.0.0:27015", "protocol": "udp"}
  ],
  "upstreams": [{"id": "game", "tenant": "me", "targets": [{"address": "10.0.0.7:27015"}]}],
  "udp_routes": [{"id": "game", "tenant": "me", "listeners": ["game"], "upstream": "game"}]
}
```

İki yönden birinde datagram geçtiği sürece istemci aynı target'ta kalır; `idle_timeout_seconds` (varsayılan 60) boyunca hiç geçmezse unutulur. Bir target'ta artık dinleyen yoksa istemcileri başka birine geçer. Takılıp kalan bir target için upstream'e, orada HTTP ya da TCP ile cevap veren bir şeyin `port` değeriyle `health_check` ekleyin.

- Arka uç istemcinin değil, gateway'in adresini görür.
- Datagramların gönderen adresi sahte olabilir ve UDP'de bunu anlamanın yolu yoktur. Bir cevaptan sonra yeniden göndermemiş istemciler en fazla 30 saniye tutulur ve yer gerektiğinde ilk onlar çıkarılır. Sahte adreslerden gelen bir sel yine de gerçek bir istemciyi kısa süre dışarıda bırakabilir; o istemci bir sonraki datagramıyla yeniden başlar. Çok sayıda adresten göndermeyi sürdüren bir sel, sürdüğü sürece yeni istemcileri dışarıda bırakabilir. `max_connections` sınırının dörtte biri web siteleriniz için boş kalır. Selleri gateway'in önünde süzün.
- Küçük bir soruya büyük cevap veren servisleri (herkese açık bir DNS çözücü gibi) bütün internete açmayın: başkalarına saldırmak için kullanılırlar.
- Bir UDP route'unun target'ı, aynı adres ve portla bir `udp` listener'ının istemcisi olamaz: ikisi birbirine sonsuza dek cevap verebilirdi.
- Güvenlik duvarınızda portu UDP için açın. Docker'da `-p 27015:27015/udp` ile yayınlayın.

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| gRPC çağrıları başarısız oluyor | Upstream'de `"protocol": "h2c"` yok ya da arka uç TLS konuşuyor: o zaman `"protocol": "h2"` ve `https://` target kullanın. |
| HTTP/3 hiç kullanılmıyor | Derlemede özellik yok, `443/udp` kapalı ya da istemci henüz `Alt-Svc` görmedi. |
| Bir TCP route'u reddediliyor | Listener'ının protokolü `tcp` değil ya da iki route aynı SNI adını istiyor. |
