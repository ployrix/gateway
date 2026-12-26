---
title: Yönetim API'si listener'ı
description: "Gateway'in kendi yönetim API'si: nerede dinlediği, belirteci, sağlık ve metrik uç noktaları, TLS ve karşılıklı TLS; gerçek çağrılarla."
---

Gateway'in kendine ait küçük bir yönetim API'si vardır. Durumu bildirir, yeni bir yapılandırma alır ve sağlık kontrollerini cevaplar. Panel ve komut satırı onu kullanır; betikleriniz ve izleme sisteminiz de kullanabilir.

Bir gateway'i bir betikten denetlemek, bir yük dengeleyicinin sağlık kontrolünü ona yöneltmek ya da uzaktaki bir gateway'i yönetmek istediğinizde bu sayfayı okuyun. Sonunda API'yi bir belirteçle, bir portta ya da bir Unix soketinde çağırabilirsiniz. Burada geçen kelimeler: [yönetim API'si ve yönetim belirteci](/tr/start/concepts/#yönetim-apisi-yönetim-belirteci-ve-panel).

## Nerede dinler

| Bayrak | Varsayılan | Anlamı | Yanlış ayarlanırsa |
|---|---|---|---|
| `--admin <addr>` | `127.0.0.1:9901` | API için bir TCP adresi (düz HTTP). `--admin off` TCP listener'ını kapatır. | Loopback olmayan bir adres `--admin-token-file` ister; yoksa gateway başlamayı reddeder. |
| `--admin-socket <path>` | yok | Ayrıca (ya da onun yerine) bir Unix soketinde dinler. | Klasör gateway tarafından yazılabilir ve çağıranlar tarafından erişilebilir olmalı. |

Kurulum programı TCP portu değil, bir soket kullanır: `/run/ployrix-gateway/admin.sock`. Bu durumda `curl` komutuna `--unix-socket` ekleyin (adresteki host adının önemi yoktur):

```bash
sudo curl --unix-socket /run/ployrix-gateway/admin.sock \
  -H "Authorization: Bearer $(sudo cat /etc/ployrix-gateway/admin-token)" http://localhost/status
```

## Belirteç

Korunan uç noktalar `Authorization: Bearer <token>` ister. Belirteç, `--admin-token-file` ile verilen dosyanın içeriğidir. En az 32 karakter olmalı; dosya da en fazla 64 KiB boyutunda, `0600` kipinde düz bir dosya olmalıdır. Bir tane oluşturun:

```bash
(umask 077; openssl rand -hex 32 > /etc/ployrix-gateway/admin-token)
ployrix-gateway --config gateway.json --state-dir /var/lib/ployrix-gateway \
  --admin 127.0.0.1:9901 --admin-token-file /etc/ployrix-gateway/admin-token
```

| Durum | Cevap |
|---|---|
| Belirteç ayarlanmamış | Korunan uç noktalar `403` ile cevap verir. |
| Yanlış ya da eksik belirteç | `401`. |
| Grup ya da başkaları tarafından okunabilen bir belirteç dosyası | Günlükte bir uyarı: `credential file is readable by group or others; make it 0600`. |

## Uç noktalar

| Uç nokta | Kimlik doğrulama | Döndürdüğü |
|---|---|---|
| `GET /healthz` | yok | `ok` |
| `GET /readyz` | yok | Bir yapılandırma uygulandıysa `ready`, yoksa `503` |
| `GET /metrics` | yok | Prometheus metni ([Günlükler, metrikler ve izleme](/tr/operate/observability/)) |
| `GET /status` | belirteç | Gateway durumu |
| `GET /config` | belirteç | Canlı yapılandırma |
| `PUT /config` | belirteç | Yapılandırmayı değiştirir |
| `POST /explain` | belirteç | Bir isteğin hangi rotayı izleyeceği |
| `POST /folder` | belirteç | Gateway'in bir klasörü açıp açamadığı ve içinde hangi başlangıç sayfasının olduğu |
| `POST /requests` | belirteç | Son sorudan bu yana cevaplanan istekler ([Canlı istek izleme](/tr/operate/observability/#canlı-istek-izleme)) |
| `GET /certificates` | belirteç | Sunulan sertifikalar ve durumları |
| `POST /cache/purge` | belirteç | Önbelleği temizler |

Diğer uç noktalar (önbellek, API gateway, AI gateway (önizleme: beta derlemelerinde yok), site içeriği yüklemeleri) [CONFIGURATION.md bölüm 15](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#15-admin-api) içindedir.

Gerçek çağrılar ve cevaplar:

```bash
curl -s http://127.0.0.1:9901/healthz
curl -s http://127.0.0.1:9901/readyz
curl -s -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" http://127.0.0.1:9901/status
curl -s -X POST -H "Authorization: Bearer $(cat /etc/ployrix-gateway/admin-token)" \
  -H 'Content-Type: application/json' -d '{"host":"example.com","path":"/a"}' http://127.0.0.1:9901/explain
```

```text
ok
ready
{"node_id":"edge1","generation":1,"revision":null,"applied_at_unix":1797677350,"last_rejected":null,"listeners":[{"name":"web","address":"0.0.0.0:80"}],"routes":1,"certificates":0,"upstreams":[{"id":"app","targets":[{"address":"127.0.0.1:9","healthy":true,"responses":{"1xx":0,"2xx":0,"3xx":0,"4xx":0,"5xx":0}}]}],"open_connections":0}
{"generation":1,"host":"example.com","listeners":[{"acme_challenge":false,"listener":"web","protocol":"http","route":"site","tenant":"me"}],"method":"GET","path":"/a"}
```

`/healthz`, `/readyz` ve `/metrics`, listener'ın bağlı olduğu **her adreste belirteç olmadan** cevap verir. Portu dışarıya açmayın.

:::note
Docker ya da Kubernetes sağlayıcı rotaları yapılandırmayı yönetirken `PUT /config` `409` ile reddedilir. Bunun yerine dosyayı değiştirip yeniden yükleyin.
:::

### Komut satırından sağlık kontrolü

Kapsayıcı imajında kabuk yoktur; bu yüzden gateway kendine sorabilir:

```bash
ployrix-gateway --healthcheck [--ready] [--admin <addr> | --admin-socket <path>]
```

`/healthz` 200 ile cevap verirse `0`, aksi halde `1` ile çıkar. `--ready` ile `/readyz` adresine sorar: bir yapılandırma uygulandı mı? Bkz. [Docker ve Compose](/tr/install/docker/#sağlık-kontrolü).

## TLS ve karşılıklı TLS

Başka bir makineden erişim için üç bayrağın hepsini ekleyin:

```bash
ployrix-gateway ... --admin 10.0.0.2:9901 --admin-token-file /etc/ployrix-gateway/admin-token \
  --admin-tls-cert admin.pem --admin-tls-key admin.key --admin-client-ca clients-ca.pem
```

Listener bu durumda TLS 1.3 konuşur ve yalnızca o sertifika otoritesinden sertifikası olan istemcileri kabul eder. Belirteç yine gereklidir: karşılıklı TLS ona eklenir, onun yerini almaz. Loopback olmayan bir adreste TLS olmadan gateway başlar ama uyarır: `the admin API listens on a non-loopback address without mutual TLS: the bearer token travels in clear`.

Üç bayrak birlikte kullanılır ve `--admin-token-file` gerektirir. Unutursanız gelen mesajlar: `--admin-tls-* need --admin-token-file` ve `--admin-tls-cert, --admin-tls-key and --admin-client-ca go together`. Bir TLS listener'ı `--healthcheck` ile yoklanamaz: `--admin-socket` kullanın.

Uzak düğümler bu şekilde yönetilir: bkz. [Birden çok gateway](/tr/manage/nodes/).

## Çalışmazsa

| Belirti | Olası sebep |
|---|---|
| `--admin <addr> is not a loopback address and needs --admin-token-file` | Belirteç dosyasını ekleyin ya da loopback'e veya bir sokete bağlayın. |
| `401` | Belirteç yanlış. Belirteç dosyanın tüm içeriğidir; satır sonu sorunu olmamalı: onu `openssl rand -hex 32` ile oluşturun. |
| `403` | Gateway'de hiçbir belirteç ayarlanmamış. |
| Connection refused | `--admin off` verilmiş ya da gateway bir soket kullanıyor. |
