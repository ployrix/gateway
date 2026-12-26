---
title: Hızlı başlangıç
description: "Gateway'i Docker'da çalıştırın ve bir rotayı bir arka uca yönlendirin. Yaklaşık beş dakika."
---

Bu rehberde gateway'i ve küçük bir deneme web sunucusunu Docker'da çalıştırırsınız. Gateway, aldığı her isteği deneme sunucusuna iletir. Sonunda bir isteğin ters vekil sunucudan geçişini görmüş olursunuz ve yapılandırmayı nasıl değiştirip yeniden yükleyeceğinizi bilirsiniz.

Docker'a ve bir terminale ihtiyacınız var. Hiçbir şey derlenmez, sisteminize hiçbir şey kurulmaz. Son adımda tüm kapsayıcılar silinir.

:::tip[Linux sunucuda]
Gateway'i systemd servisi olarak, isterseniz yönetim paneliyle birlikte kurmak için tek komut yeter:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```

Son sürümü indirir, imzasını doğrular ve kurulum programını çalıştırır. Bkz. [Kurulum](/tr/install/) ve [Sunucuya kurulum](/tr/guides/install-server/).

Panel ya da terminal modunda ilk sitenizi HTTPS ile yayınlamak için bir komut daha yeter (`example.com` yerine kendi alan adınızı yazın; hedef bir klasör de olabilir):

```bash
sudo ployrix-gateway domain add example.com --target 127.0.0.1:8080 --agree-tos
```

`--agree-tos`, Let's Encrypt'in hizmet koşullarını kabul eder. Bkz. [HTTPS kurma](/tr/guides/https-lets-encrypt/).
:::

## 1. İmajı alın

Her sürüm `linux/amd64` ve `linux/arm64` için bir imaj yayımlar. `<version>` yerine bir sürüm numarası yazın, örneğin `0.1.0-beta.2`:

```bash
docker pull ghcr.io/ployrix/gateway:<version>
```

İmajı kendiniz derlemek isterseniz: [Kaynaktan](/tr/install/from-source/).

## 2. Yapılandırmayı yazın

Boş bir klasörde `gateway.json` adlı bir dosya oluşturun:

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "backend:80"}]}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["*"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

Her parça ne yapar (kelimeler [Kavramlar](/tr/start/concepts/) sayfasında açıklanır):

- `web` adlı **listener** (dinleyici), kapsayıcının içinde 80. portta düz HTTP kabul eder.
- `app` adlı **upstream** (arka uç grubu) tek bir **target** (hedef) içerir: 80. portta `backend` adlı bir kapsayıcı.
- `site` adlı **route** (rota), `web` listener'ına gelen her host adını (`"*"`) `app` upstream'ine gönderir.
- `tenant`, rotaları ve upstream'leri birbirine bağlayan bir addır. Her yerde aynısını kullanın (`me`).

## 3. Deneme arka ucunu ve gateway'i başlatın

```bash
docker network create gw-test
docker run -d --name backend --network gw-test busybox \
  sh -c 'mkdir /www && echo "Hello from the backend" > /www/index.html && httpd -f -p 80 -h /www'
docker run -d --name gateway --network gw-test -p 8080:80 --cap-add NET_BIND_SERVICE \
  -v "$PWD:/etc/ployrix-gateway:ro" \
  -v gateway-state:/var/lib/ployrix-gateway \
  ghcr.io/ployrix/gateway:<version>
```

Bu komutlar ne yapar:

1. İki kapsayıcının birbirine adıyla ulaşabilmesi için özel bir Docker ağı oluşturur. `backend:80` hedefi bu yüzden çalışır.
2. Her isteğe tek satırlık bir sayfa ile cevap veren küçük bir web sunucusu (BusyBox `httpd`) başlatır.
3. Gateway'i başlatır. Bilgisayarınızın `8080` portu, kapsayıcıdaki 80. porta bağlanır. `gateway.json` dosyasının bulunduğu klasör, imajın varsayılan olarak okuduğu yola salt okunur bağlanır. Tek dosyayı değil klasörü bağlayın: birçok düzenleyici kaydederken dosyayı yenisiyle değiştirir ve eski dosyanın bağlı olduğu kapsayıcı eski içeriği okumaya devam eder. `gateway-state` birimi, kapsayıcı yeniden oluşturulduğunda gateway'in durumunu (son geçerli yapılandırmayı) saklar.

Gateway'in çalıştığını ve dosyayı uyguladığını kontrol edin:

```bash
docker logs gateway
```

`listening listener=web address=0.0.0.0:80` ve `configuration applied generation=1` gibi satırlar görmelisiniz.

## 4. Deneyin

```bash
curl -i http://localhost:8080/
```

Beklenen çıktı (tarih ve doğrulayıcılar farklı olur):

```text
HTTP/1.1 200 OK
date: Sat, 19 Dec 2026 10:29:42 GMT
content-length: 23
content-type: text/html
accept-ranges: bytes
last-modified: Sat, 19 Dec 2026 10:29:38 GMT
etag: "6b265c92-17"

Hello from the backend
```

Sayfa deneme sunucusundan geliyor, ama siz gateway'e sordunuz. Gateway isteği kaydetti:

```bash
docker logs gateway | tail -n 1
```

Satırda rota (`site`), upstream (`app`) ve cevap veren hedef yazar.

## 5. Yapılandırmayı değiştirin

`gateway.json` dosyasını düzenleyin; örneğin rotaya gerçek bir host adı verin (`"hosts": ["example.com"]`). Sonra gateway'e dosyayı yeniden okumasını söyleyin:

```bash
docker kill -s HUP gateway
```

`SIGHUP` dosyayı yeniden okur. Yeni dosya geçersizse gateway günlüğe `reload skipped; previous configuration stays live` uyarısını yazar ve eski yapılandırmayı korur. Hiçbir şey bozulmaz.

Host `example.com` yapılınca `localhost` isteği hiçbir rotaya uymaz ve `404` alır:

```bash
curl -i http://localhost:8080/                          # 404 Not Found
curl -i -H 'Host: example.com' http://localhost:8080/   # 200 OK
```

Makinenizde `ployrix-gateway` programı varsa, bir dosyayı uygulamadan önce denetleyebilirsiniz:

```bash
ployrix-gateway --check-config gateway.json
```

Beklenen çıktı, çıkış kodu `0`:

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
```

Hatalı bir belgede sorunu yazar ve `1` ile çıkar; hiçbir şey bağlamaz, hiçbir şey yazmaz. Örneğin var olmayan bir upstream'i gösteren bir rota:

```text
gateway.json: 1 configuration error; routes[0].action.upstream: unknown upstream 'app'
```

## Temizlik

```bash
docker rm -f gateway backend && docker network rm gw-test && docker volume rm gateway-state
```

## Sonraki adımlar

- Gerçek bir siteyi HTTPS'e alın: [HTTPS kurma](/tr/guides/https-lets-encrypt/).
- Bir isteğin nasıl işlendiğini öğrenin: [Bir istek nasıl ilerler](/tr/start/request-flow/).
- Gerçek bir sunucuya kurun: [Kurulum](/tr/install/).

:::tip[Hiç yapılandırma dosyası olmadan]
Program siteyi bayraklardan da başlatabilir: `ployrix-gateway --proxy example.com=127.0.0.1:8080 --email ops@example.com`; `example.com` yerine kendi alan adınızı yazın. `https://example.com` adresini Let's Encrypt sertifikasıyla sunar ve 80. portu HTTPS'e yönlendirir. Uygulama yerine bir klasör de verebilirsiniz: `--proxy example.com=/srv/www`. Alan adı olmadan denemek için `--proxy :8080=127.0.0.1:3000` ya da `--proxy :8080=./public` yazıp `http://localhost:8080` adresini açın. Bu bayrakların ürettiği belgeyi görmek için `--print-config` ekleyin; denerken `--acme-staging` kullanın.

Gateway'in kurulu olduğu bir sunucuda 80 ve 443. portları servis kullanır. Panel ya da terminal modunda orada bu sayfanın başındaki ikinci komutu kullanın.
:::
