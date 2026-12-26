---
title: Statik dosya sunma
description: Bir HTML, CSS ve görsel klasörünü ya da tek sayfalık bir uygulamayı, arka uç program olmadan doğrudan gateway'den sunun.
---

Bu rehberde gateway, yalnızca bir dosya klasöründen oluşan bir web sitesi sunar. Arkasında bir uygulama yoktur. Bir dokümantasyon sitesi, bir tanıtım sayfası ya da tek sayfalık bir uygulamanın (React, Vue, Svelte ve benzerleri) derlenmiş çıktısı için buna ihtiyacınız olur.

Bir listener'ı (dinleyici) olan bir gateway ve dosyalarınızın bulunduğu bir klasör gerekir. Sonunda `docs.example.com` klasörün `index.html` dosyasını gösterir; diğer her path ya kendi dosyasını döndürür ya da uygulamanızın giriş sayfasına düşer. Tüm seçenekler [Statik siteler ve PHP](/tr/configure/static-php/) sayfasındadır.

:::tip[Yalnızca bakmak için]
Tek satır, yapılandırma dosyası olmadan bir klasörü sunar. Ardından `http://localhost:8080` adresini açın:

```bash
ployrix-gateway --proxy :8080=./public
```

Alan adıyla `--proxy docs.example.com=/srv/docs` sertifikayı da alır.
:::

:::tip[Tek form ya da tek komut]
Panelde ya da terminal arayüzünde **Add a domain**, uygulamanın adresi yerine klasörü de alır; komut da öyle. Site HTTPS'i de alır:

```bash
sudo ployrix-gateway domain add docs.example.com --target /srv/docs --agree-tos
```

Aşağıdaki adımlar elle, HTTPS'siz bir site kurar: hiçbir dosyayla eşleşmeyen path'ler için bir sayfa ve tarayıcıların dosyaları saklama süresiyle.
:::

## 1. Dosyaları yerleştirin

```bash
sudo mkdir -p /srv/docs
echo '<h1>Hello docs</h1>' | sudo tee /srv/docs/index.html
sudo chmod -R a+rX /srv/docs
```

Klasör ve dosyalar, gateway'i çalıştıran hesap tarafından okunabilir olmalıdır. Kurulum programıyla bu hesap `ployrix-gateway`'dir. Denetleyin: `sudo -u ployrix-gateway cat /srv/docs/index.html`.

## 2. Yapılandırmayı yazın

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "routes": [{
    "id": "docs", "tenant": "me", "listeners": ["web"], "hosts": ["docs.example.com"],
    "action": {"type": "static", "root": "/srv/docs", "fallback": "/index.html",
               "cache_control": "public, max-age=300"}
  }]
}
```

Ne yapar: `root` klasördür. `fallback`, bir path hiçbir dosyayla eşleşmediğinde gönderilen dosyadır (200 durumuyla). Tek sayfalık bir uygulama buna ihtiyaç duyar, çünkü `/settings` gibi bağlantıları yalnızca tarayıcıda vardır. Düz bir site için `fallback`'i çıkarın: o zaman eksik bir dosya gerçek bir `404` verir. `cache_control` tarayıcılara her dosyayı beş dakika saklamalarını söyler. Bu örnekte upstream (isteklerin iletildiği arka uç sunucu) yoktur: gateway kendisi cevap verir.

## 3. Denetleyin ve uygulayın

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

Bu, bir dosyayı okuyan gateway içindir (headless mod ya da `--config` ile kendiniz başlattığınız gateway). Panel ve terminal modunda böyle bir dosya yoktur ve `config apply` tüm yapılandırmayı, panelin kendi route'ları dahil, değiştirir. Mevcut yapılandırmadan başlayın, bu rehberdeki parçaları ona ekleyin, sonra denetleyip uygulayın. Sunucunun kendisinde `sudo` kullanın; başka bir bilgisayardan komut bir API belirteci ister ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# running.json dosyasını düzenleyin ve yukarıda gösterilen parçaları ekleyin
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "ne değiştirdiğiniz"
```

Denetimin beklenen çıktısı:

```text
gateway.json: ok (1 listeners, 1 routes, 0 upstreams, 0 certificates)
```

## 4. Deneyin

```bash
curl -i -H 'Host: docs.example.com' http://localhost/
```

Beklenen çıktı (ilk satırlar ve gövde):

```text
HTTP/1.1 200 OK
cache-control: public, max-age=300
content-type: text/html; charset=utf-8
...
<h1>Hello docs</h1>
```

Diğer denetimler:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: docs.example.com' http://localhost/.env        # 404: hidden files are never served
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: docs.example.com' http://localhost/no/such/page # 200: the fallback page
```

İçerik türü dosyanın uzantısından gelir. Klasörün dışındaki hiçbir şeye ulaşılamaz ve nokta ile başlayan dosyalar asla sunulmaz (`/.well-known/` hariç).

## HTTPS ekleme

Statik siteler de diğer siteler gibi sertifika alır. Bir `https` listener'ı ve `acme` bölümü ekleyin, HTTP listener'ında `redirect_https` kullanın. Bkz. [Bir siteyi HTTPS arkasına alma](/tr/guides/https-lets-encrypt/). Dosyaları sunan rota (route) `websecure` listener'ına taşınır.

## Siteyi güncelleme

Bir klasör için yeni dosyaları içine koyun: bir sonraki istek onları alır. Yeni dosyayı eskisinin yanına yazıp adını değiştirerek yerine koyun (`rsync` ve çoğu dağıtım aracı böyle yapar); böylece kimse yarısı yazılmış bir dosya indirmez. Sürüm tarzı dağıtımlar için bir arşiv yükleyin ve rotayı tek adımda ona yöneltin:

```bash
ployrix-gateway site upload docs docs-2026-12-19.tar.gz
ployrix-gateway site serve docs <release> docs
```

`site list` sürüm adlarını gösterir. Geri dönmek, önceki sürümle `site serve` çalıştırmaktır.

Yüklemeler varsayılan olarak kapalıdır, çünkü panelin gateway'in sunduğu dosyaları yazmasına izin verirler. Bir kez, üç yoldan biriyle açın:

- Etkileşimli kurulum (panel kipi): "Static site uploads" sorusuna evet deyin.
- Soru sormadan kurulum: `answers.json` dosyasına `"site_uploads": true` ekleyin.
- Var olan bir kurulum (panel ya da terminal kipi, headless değil): `sudo ployrix-gateway-installer site-uploads --on`. Bayraksız komut ayarı gösterir, `--off` kapatır.

Açmak `/srv/ployrix-sites` klasörünü oluşturur (sahibi `ployrix-gw-admin`, grubu `ployrix-gateway`, kipi `2750`; setgid biti içinde oluşturulan her şeye gateway'in grubunu verir), paneli `--sites-dir /srv/ployrix-sites` ile başlatır ve paneli yeniden başlatır. `upgrade` ve `repair` ayarı korur. `--off` klasörü ve dosyalarını korur.

`/srv/ployrix-sites` zaten varsa yalnızca boşsa ya da sahibi zaten `ployrix-gw-admin` ise kullanılır. Başka birinin dosyalarını içeren bir klasör reddedilir ve olduğu gibi bırakılır: klasörü başka yere taşıyın ya da yüklemeleri kapalı bırakın. Boş bir klasör bir notla devralınır; onu kurulum programı oluşturmadığı için `uninstall --purge` yerinde bırakır.

## Çalışmazsa

| Belirti | Olası sebep |
|---|---|
| Her şey için `404` | Gateway'in hesabı klasörü okuyamıyor ya da `root` yanlış. |
| Yalnızca `/` için `404` | Klasörde `index.html` yok. |
| Değiştirdikten sonra eski sayfa görünüyor | Tarayıcı onu `max-age` süresince saklıyor. Değeri düşürün ya da `Ctrl+Shift+R` ile yeniden yükleyin. |
| Tek sayfalık bir uygulamanın derin bağlantısı `404` veriyor | `"fallback": "/index.html"` ekleyin. |

## Sonraki adım

- [Yanıtları önbelleğe alma](/tr/guides/cache-responses/)
- [Statik siteler ve PHP](/tr/configure/static-php/)
