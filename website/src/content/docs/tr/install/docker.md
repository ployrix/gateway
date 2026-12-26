---
title: Docker ve Compose
description: "Gateway'i kapsayıcı olarak çalıştırın, diğer kapsayıcıları etiketlerle yönlendirin, güvenilmeyen kapsayıcıları dışarıda tutun, Swarm kullanın ve sağlığı denetleyin."
---

Kapsayıcı (container), sunucunun geri kalanından yalıtılmış çalışan, paketlenmiş bir programdır. Docker kapsayıcıları çalıştırır, Compose ise birkaçını tek bir dosyada tarif eder. Bu sayfa gateway'in kendisini kapsayıcı olarak nasıl çalıştıracağınızı ve gateway'in diğer kapsayıcılarınızı etiketleri (bir kapsayıcıya iliştirdiğiniz küçük notlar) okuyarak nasıl bulup trafiği yapılandırma dosyası olmadan onlara nasıl yönlendirebileceğini gösterir.

Uygulamalarınız zaten Docker'da çalışıyorsa bunu kullanın. Sonunda, etiketli bir uygulamanın önünde HTTPS sunan bir gateway kapsayıcınız olur. Burada geçen kelimeler: [route (rota)](/tr/start/concepts/#host-path-ve-route-rota), [upstream](/tr/start/concepts/#upstream-ve-target-hedef). Bunu kurulum programının sizin yerinize yapmasını istiyorsanız bkz. [Sunucuya kurulum](/tr/guides/install-server/).

## Eksiksiz bir Compose dosyası

Bu dosya gateway'i, salt okunur bir Docker soket vekilini ve bir uygulamayı başlatır. `you@example.com` adresini, host adlarını ve vekilin özetini (digest) değiştirin (bkz. [Docker erişimi](#docker-erişimi)).

```yaml
services:
  gateway:
    image: ghcr.io/ployrix/gateway:0.1.0-beta.2
    command: ["--docker", "tcp://docker-proxy:2375", "--docker-network", "web",
              "--docker-allow-host", "*.example.com",
              "--email", "you@example.com", "--state-dir", "/var/lib/ployrix-gateway"]
    ports: ["80:80", "443:443"]
    cap_add: [NET_BIND_SERVICE]
    volumes: ["gateway-state:/var/lib/ployrix-gateway"]
    networks: [web, docker-api]
  docker-proxy:
    image: tecnativa/docker-socket-proxy@sha256:1f5038b54f06c3e18422902cf00ba21803d1c97805aae032e5e6673d532d3459  # v0.5.0
    environment: { CONTAINERS: 1, NETWORKS: 1, EVENTS: 1, POST: 0 }
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]
    networks: [docker-api]
  app:
    image: your-app:1.0   # HTTP sunan herhangi bir kapsayıcı
    labels:
      ployrix.gateway.enable: "true"
      ployrix.gateway.hosts: app.example.com
    networks: [web]
networks:
  web: { name: web }
  docker-api: { internal: true }
volumes:
  gateway-state: {}
```

Ağın adı bilerek `web` verildi: aksi halde Compose ağ adına proje adını ekler (`myproject_web`) ve `--docker-network web` gerçek adla eşleşmelidir, yoksa gateway hiçbir kapsayıcı bulamaz. Bu ne yapar: gateway çalışan kapsayıcıları vekil üzerinden okur, `app` kapsayıcısının `app.example.com` istediğini görür, bunun için bir Let's Encrypt sertifikası alır ve HTTP'yi HTTPS'e yönlendirir. `docker compose up --scale app=3` ile çoğaltın; kopyalar trafiği paylaşır. `docker-api` ağı iç ağdır, bu yüzden vekile dışarıdan ulaşılamaz. Gateway'in ne bulduğunu kontrol edin.

Rotalar ve reddedilen her kapsayıcı, nedeniyle birlikte, yönetim API'sinde `GET /providers` altında listelenir. Yönetim API'si gateway kapsayıcısının loopback adresindedir ve `/providers` bir belirteç ister: `--admin-token-file` olmadan `403` cevabı verir. Komuta `"--admin-token-file", "/run/admin-token"` ekleyin, dosyayı bağlayın (`./admin-token:/run/admin-token:ro`, `65532` kullanıcısı okuyabilmeli) ve [Yönetim API'si](/tr/manage/admin-api/) sayfasında anlatıldığı gibi oluşturun. İmajda `curl` ya da kabuk yoktur; bu yüzden API'yi, gateway'in ağ ad alanını paylaşan ikinci bir kapsayıcıdan çağırın:

```bash
docker run --rm --network container:<gateway container> -v "$PWD/admin-token:/t:ro" \
  curlimages/curl -s -H "Authorization: Bearer $(cat admin-token)" http://127.0.0.1:9901/providers
```

## İmaj

Her sürümün `linux/amd64` ve `linux/arm64` için bir imajı vardır: `ghcr.io/ployrix/gateway:<version>`. Kendiniz derlemek isterseniz deponun `gateway/` klasöründen:

```bash
docker build -f Dockerfile.source -t ployrix-gateway .
```

İmaj `FROM scratch` ile başlar. İçinde program ve ACME için CA paketi vardır. `65532` kullanıcısıyla çalışır ve 80 ile 443 portlarını açar. HTTP/3 için UDP portunu da yayınlayın: `-p 443:443/udp`. Varsayılan komutu şudur:

```text
--config /etc/ployrix-gateway/gateway.json --state-dir /var/lib/ployrix-gateway --admin 127.0.0.1:9901
```

Özellikleri bir derleme argümanıyla ekleyin (varsayılanlara eklenirler):

```bash
docker build -f Dockerfile.source --build-arg FEATURES=release,kubernetes -t ployrix-gateway .
```

## Çalıştırma

```bash
docker run -d --name gateway -p 80:80 -p 443:443 --cap-add NET_BIND_SERVICE \
  -v /etc/ployrix-gateway:/etc/ployrix-gateway:ro -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version>
```

- Yeniden yükleme: `docker kill -s HUP gateway`.
- Bağlantıların boşalmasına süre tanıyarak durdurma: `docker stop -t 45 gateway`.

Yapılandırma dosyası olmadan ilk siteyi denemek için imaja dosya yerine hızlı başlangıç bayraklarını verin. İmaj ACME hesabını ve sertifikaları `/var/lib/ployrix-gateway` içinde tutar; kapsayıcı yeniden oluşturulduğunda kaybolmasınlar diye oraya bir birim (volume) bağlayın:

```bash
docker run -d --name gateway -p 80:80 -p 443:443 --cap-add NET_BIND_SERVICE \
  -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version> \
  --proxy example.com=<uygulamanızın host:port değeri> --email ops@example.com --acme-staging
```

`example.com` yerine kendi alan adınızı yazın; çalıştığını görünce, tarayıcıların güvendiği bir sertifika almak için `--acme-staging` bayrağını kaldırın. Kapsayıcı içinde `127.0.0.1` kapsayıcının kendisidir: uygulamanın kapsayıcısını adıyla yazın (ikisi aynı Docker ağında olmalı), makinedeki bir program için `host.docker.internal:<port>` kullanın (Linux'ta `--add-host host.docker.internal:host-gateway` ile). Hangi uygulamanın yanıt vermediğini günlük başlangıçta söyler.

Bir klasördeki dosyalar için uygulamaya hiç gerek yoktur. Klasörü bağlayın ve adını yazın:

```bash
docker run -d --name gateway -p 8080:8080 -v "$PWD/public:/srv/www:ro" \
  ghcr.io/ployrix/gateway:<version> --proxy :8080=/srv/www
```

Depoda ayrıca `deploy/docker/compose.yaml` vardır. İmajı salt okunur ve `NET_BIND_SERVICE` dışındaki tüm yetenekleri (capability) kaldırılmış olarak çalıştırır. Tek bir dosyayı değil, `deploy/examples` klasörünü salt okunur bağlar (birçok düzenleyici dosyayı değiştirerek kaydeder ve eski dosyayı bağlamış bir kapsayıcı eski içeriği okumaya devam eder) ve `--config` ile `minimal.json` dosyasını seçer.

Başlatmadan önce `deploy/examples/minimal.json` içindeki `targets` altında yazan adresi değiştirin. Orada `127.0.0.1:8080` yazar; kapsayıcı içinde bu, kapsayıcının kendisidir ve gateway her isteğe `503` yanıtını verir. Compose dosyasına eklediğiniz bir uygulama için `<servis>:<port>`, makinedeki bir program için `host.docker.internal:<port>` yazın. O program yalnızca kendi `127.0.0.1` adresini dinliyor olmamalıdır. Sonra:

```bash
docker compose -f deploy/docker/compose.yaml up -d
curl -i http://localhost/
```

## Kapsayıcıları etiketlerle yönlendirme

`--docker <endpoint>` ile gateway çalışan kapsayıcıları okur ve `ployrix.gateway.enable=true` taşıyanları yönlendirir.

```yaml
services:
  app:
    image: your-app:1.0   # HTTP sunan herhangi bir kapsayıcı
    labels:
      ployrix.gateway.enable: "true"
      ployrix.gateway.hosts: app.example.com
```

Tüm etiketler `ployrix.gateway.` ile başlar. Adlar küçük harflidir ve alt çizgi kullanır. En fazla 16 host adı. `*.example.com` için `tls=off` veya `tls=file` gerekir. Bir Compose servisinin kapsayıcıları (aynı proje ve servis adı) tek bir upstream'dir ve etiketleri birbirini tutmalıdır.

| Etiket | Anlamı |
|---|---|
| `enable` | Katılmak için `true`. Zorunlu. |
| `hosts` | Virgülle ayrılmış host adları. Zorunlu. |
| `port` | Kapsayıcı portu. Varsayılan: açılan tek TCP portu. |
| `path` | Bir path öneki. Varsayılan: host'un tamamı. |
| `path_regex` | Path'in ayrıca uyması gereken düzenli ifade, örneğin `^/users/[0-9]+$`. |
| `strip_path` | `true`, iletmeden önce öneki kaldırır. |
| `tls` | `auto` (varsayılan), `acme`, `file` veya `off`. |
| `scheme` | Konteyner kendisi TLS konuşuyorsa `https`. Ayrıca `server_name` ya da `pins` gerekir. Varsayılan: `http`. |
| `server_name` | `scheme=https` ile: konteynerin herkese açık bir kurumdan aldığı sertifikadaki ad. |
| `pins` | `scheme=https` ile: konteynerin kendi imzaladığı sertifikanın parmak izi, başında `sha256:`. |
| `health_path` | Etkin sağlık kontrolü için path, örneğin `/healthz`. Varsayılan: yalnızca pasif denetimler. |
| `priority` | -10000 ile 10000 arası. Varsayılan 0. Rotalar çakıştığında yüksek olan kazanır. |
| `network` | Kapsayıcıya ulaşılacak Docker ağı. Varsayılan: `--docker-network`, yoksa kapsayıcının tek ağı. |
| `compress` | `true` sıkıştırmayı açar. |
| `allow` | İçeri izin verilen, virgülle ayrılmış IP'ler veya CIDR'ler. Varsayılan: herkes. |
| `deny` | `allow` listesinde olsa bile `403` ile reddedilen, virgülle ayrılmış IP'ler veya CIDR'ler. |
| `rate_limit` | İstemci başına `<saniyede>` veya `<saniyede>/<burst>`. |
| `basic_auth` | Virgülle ayrılmış `user:<bcrypt hash>`. Compose'da her `$` işaretini `$$` olarak yazın. |
| `request_headers.<Name>`, `response_headers.<Name>` | Atanacak değer. Boş değer başlığı kaldırır. |
| `cache` | `static`: statik tarayıcı önbelleği hazır ayarı. |
| `optimize` | `wordpress`: WordPress tarayıcı önbelleği hazır ayarı. `cache=static` ayarına baskın gelir. |
| `cache.ttl` | Sürümlenmemiş dosyaların ömrü: saniye ya da `30d`, `12h`, `90m`, `600s`; en fazla `365d`. `cache` veya `optimize` gerektirir. Varsayılan `30d`. |
| `protection` | `off`, `standard` veya `adaptive`: kapsayıcının rotası ve upstream'i için aşırı yük profili. |
| `max_connections`, `max_queue` | Kapsayıcıya aynı anda giden istekler ve kaç tanesinin bekleyebileceği (0 ile 1.000.000 arası). |
| `security` | `disabled`, `standard` veya `strict`: güvenlik başlığı profili. `custom` reddedilir. |

Bilinmeyen bir etiketi ya da hatalı bir değeri olan kapsayıcı bütünüyle reddedilir ve yönetim API'sinde `GET /providers` altında bildirilir: hiçbir zaman yarım yönlendirilmez. Etiketlerin tam tablosu [DOCKER.md](https://github.com/ployrix/gateway/blob/main/docs/DOCKER.md) dosyasındadır.

### Hangi rota kazanır

1. `--config` veya `--proxy` ile gelen bir rota her zaman kazanır. Onun host'larından birini adlandıran kapsayıcı reddedilir.
2. Kapsayıcılar arasında host'u en eski servis tutar. Aynı host'u adlandıran sonraki kapsayıcı reddedilir; `GET /providers` ve günlükte tek bir cümle yazar: `host app.example.com is already used by <older container>`. Eski olan durduğunda host'u sıradaki alır.
3. Bir ret hiçbir zaman diğerlerini durdurmaz.

Docker başlangıçta, her kapsayıcı veya ağ olayında, her 60 saniyede bir ve sessiz kalan bir olay akışından sonra yeniden okunur. Docker'a ulaşılamazsa son rotalar canlı kalır ve gateway yeniden dener (1 ile 30 saniye arayla).

### Diğer kapsayıcıları dışarıda tutma

Etiketlerin kimliği doğrulanmaz. Kapsayıcı başlatabilen herkes onları ayarlayabilir. Kapsayıcıların neyi talep edebileceğini sınırlayın:

```bash
ployrix-gateway --docker unix:///var/run/docker.sock \
  --docker-allow-host '*.example.com' --docker-network web \
  --email ops@example.com --state-dir /var/lib/ployrix-gateway
```

- `--docker-allow-host` tekrarlanabilir ve kapsayıcıların alabileceği adları sınırlar. Paylaşılan her sunucuda önerilen ayardır.
- `--docker-network` ve `--docker-constraint <label>=<value>` hangi kapsayıcıların okunacağını seçer.

### Docker erişimi

Docker soketi, ona yazabilen herkese sunucuda root yetkisi verir. Yukarıdaki Compose dosyası, iç ağda salt okunur bir soket vekili ve `--docker tcp://docker-proxy:2375` kullanır. Vekil yalnızca okumaya izin verecek şekilde ayarlanmıştır (`POST: 0`): bu sayfa için kapsayıcılar ve olaylar, Swarm için de ağlar. İmajını etiketle değil özetle sabitleyin (`docker pull tecnativa/docker-socket-proxy`, sonra `docker inspect --format '{{index .RepoDigests 0}}' ...`). Soketi doğrudan gateway'in kapsayıcısına bağlarsanız kapsayıcının soketin grubuna ihtiyacı vardır: `group_add: ["<gid of /var/run/docker.sock>"]`. Joker adlar (`*.apps.example.com`) DNS-01 gerektirir: sertifikayı dosyada tanımlayın ([HTTPS ve sertifikalar](/tr/configure/tls-acme/)).

`--config` içindeki ya da `--proxy` ile gelen rotalar her zaman etiketlere baskın gelir. Rotaları etiketler belirlerken yönetim API'sindeki `PUT /config` 409 ile reddedilir.

### Swarm servisleri

`--docker-swarm`, kapsayıcılar yerine Swarm servislerini okur (uç noktanın bir manager olması gerekir). Etiketleri kapsayıcılara değil, `deploy.labels` altına koyun:

```yaml
services:
  shop:
    image: your-shop:1.0   # HTTP sunan herhangi bir kapsayıcı
    networks: [web]
    deploy:
      replicas: 3
      labels:
        ployrix.gateway.enable: "true"
        ployrix.gateway.hosts: shop.example.com
        ployrix.gateway.port: "80"
networks:
  web:
    driver: overlay
    attachable: true
```

Her servis tek bir target'tır: ağdaki sanal IP'si (Swarm ağ adına stack adını ekler: `<stack>_web`). Bu yüzden kopya eklemek ya da çıkarmak gateway'de hiçbir şeyi değiştirmez. Gateway o overlay ağında olmalıdır. `dnsrr` kipindeki servislerin sanal IP'si yoktur ve reddedilirler (`endpoint mode dnsrr has no virtual IP to route to; use endpoint mode vip`); `vip` kullanın. `--docker-network` ile adlandırılan ağda olmayan etiketli bir kapsayıcı, o ağın adı verilerek reddedilmiş olarak listelenir. Bunun için soket vekilinde `SERVICES=1 NETWORKS=1` gerekir.

### Paneldeki kapsayıcılar

Yönetim paneliyle, Containers sayfası bu sağlayıcının ne gördüğünü, hangi kapsayıcıların yönlendirildiğini ve hangilerinin neden reddedildiğini gösterir. Oradaki bir etiket oluşturucu, seçimleriniz için `ployrix.gateway.*` etiketlerini yazar. Komut satırında: `ployrix-gateway container list`.

Consul ve Nomad servisleri de etiketlerle (tag) aynı şekilde çalışır: bkz. [CATALOGS.md](https://github.com/ployrix/gateway/blob/main/docs/CATALOGS.md).

## Sağlık kontrolü

İmajda kabuk yoktur, bu yüzden gateway kendini denetler:

```bash
ployrix-gateway --healthcheck [--ready] [--admin <addr> | --admin-socket <path>]
```

Çalışan gateway'e 3 saniye içinde bir kez `GET /healthz` sorar. 200 cevabında `0`, aksi halde `1` ile çıkar. Bayrak verilmezse `127.0.0.1:9901` adresine sorar.

İmaj bunu kendi `HEALTHCHECK` ayarı olarak tanımlar (her 30 saniyede, 5 saniye sınırla; üç başarısızlık kapsayıcıyı `unhealthy` yapar). Kapsayıcıyı başka bir yönetim adresiyle başlatırsanız, Compose'da denetime de aynı adresi verin:

```yaml
healthcheck:
  test: ["CMD", "/ployrix-gateway", "--healthcheck", "--admin-socket", "/run/gateway/admin.sock"]
  interval: 30s
  timeout: 5s
  retries: 3
```

`/healthz` sürecin ayakta olduğunu söyler. `/readyz` bir yapılandırmanın uygulandığını söyler. TLS'li bir yönetim listener'ı bu yolla yoklanamaz.

## İstemci adresleri

`-p` ile yayımlanan portlar istemci adreslerini gizleyebilir. Docker'ın kullanıcı alanı vekiliyle (rootless Docker, `"iptables": false` ya da `ip6tables` kapalıyken IPv6 istemciler) her istemci tek bir adresmiş gibi görünür ve istemci başına bağlantı sınırı (varsayılan 256) o zaman hepsine birlikte uygulanır. Çözümler için bkz. [DOCKER.md](https://github.com/ployrix/gateway/blob/main/docs/DOCKER.md#client-addresses-behind-published-ports).

## Kapsayıcıyı sağlamlaştırma

Depodaki `deploy/docker/compose.yaml` önerilen ayarları gösterir: salt okunur kök dosya sistemi, `65532` kullanıcısı, `NET_BIND_SERVICE` dışındaki tüm yeteneklerin kaldırılması, `no-new-privileges` ve durdururken bağlantıların boşalması için 45 saniyelik `stop_grace_period`.

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| Bir kapsayıcı yönlendirilmiyor | `enable` etiketi tam olarak `"true"` değil (YAML'da tırnak içine alın) ya da `hosts` eksik veya `--docker-allow-host` dışında. Nedeni için `GET /providers` çıktısına bakın. |
| Etiketli bir kapsayıcı için `502` | Gateway kapsayıcının ağında değil ya da `port` yanlış. |
| Gateway Docker'ı okuyamıyor | Vekilde `CONTAINERS=1` yok (`403`, `GET /providers` içinde `last_error` olarak görünür) ya da soket grubu eksik. Swarm için ayrıca `SERVICES=1 NETWORKS=1` gerekir. |
| Her istemcinin adresi aynı | Yukarıdaki İstemci adresleri bölümüne bakın. |
| API üzerinden yapılandırma değişikliği `409` ile reddediliyor | Rotaları etiketler belirliyor: etiketleri değiştirin. |
