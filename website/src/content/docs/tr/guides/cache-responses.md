---
title: Cevapları önbelleğe alma
description: Gateway'in sayfa kopyalarını tutmasını sağlayın; tekrarlanan istekler uygulamanıza sorulmadan cevaplansın. Önbelleği nasıl göreceğinizi ve temizleyeceğinizi öğrenin.
---

Bu rehberde bir site için cevap önbelleğini açarsınız. Bir sayfanın ilk ziyaretçisi sayfayı uygulamanızdan alır. Gateway beş dakika boyunca bir kopyasını tutar ve sonraki ziyaretçiler kopyayı hemen alır; uygulamanız hiç iş yapmaz.

Herkes için aynı olan herkese açık sayfaları (blog, dokümantasyon sitesi, ürün sayfaları) sunan bir uygulamaya çalışan bir route (rota) ile bağlı bir gateway'e ihtiyacınız var. Kişisel veri gösteren sayfaları önbelleğe almayın. Seçeneklerin tam listesi için [Önbellek](/tr/configure/caching/) sayfasını okuyun.

## 1. Yapılandırmayı yazın

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "cache": {"memory_bytes": 134217728, "max_object_bytes": 4194304},
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {
      "compress": true,
      "cache": {"default_ttl_seconds": 300, "stale_if_error_seconds": 3600}
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar:

- Üst düzey `cache` bölümü önbelleğe 128 MiB bellek verir. Bu bölüm olmadan bir route önbelleği kullanamaz.
- Route'un `cache` middleware'i (ara katman) bu route için önbelleği açar. Ne kadar süre taze kalacağını söylemeyen bir cevap 300 saniye (5 dakika) tutulur. Uygulamanız kendi `Cache-Control: max-age=...` başlığını gönderiyorsa o süre kullanılır.
- Uygulama çalışmayı bırakırsa gateway, saklanan bir sayfayı bir saate kadar (`stale_if_error_seconds`) yine de sunabilir.
- `compress`, cevapları ziyaretçiler için küçültür.

WordPress için `cache` nesnesine `"preset": "wordpress"` ekleyin. Giriş yapmış kullanıcıları, yönetim alanını ve giriş sayfasını dışarıda bırakır.

## 2. Denetleyin ve uygulayın

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

Bu, bir dosyayı okuyan gateway içindir (headless mod ya da `--config` ile kendiniz başlattığınız gateway). Panel ve terminal modunda böyle bir dosya yoktur ve `config apply` diğer siteleriniz dahil tüm yapılandırmayı değiştirir. Mevcut yapılandırmadan başlayın, bu rehberdeki parçaları ona ekleyin, sonra denetleyip uygulayın. Sunucunun kendisinde `sudo` kullanın; başka bir bilgisayardan komut bir API belirteci ister ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# running.json dosyasını düzenleyin ve yukarıda gösterilen parçaları ekleyin
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "önbellek"
```

`ployrix-gateway config history` önceki sürümleri listeler, `ployrix-gateway config rollback <sürüm> --yes` birini geri getirir.

## 3. Çalıştığını görün

```bash
curl -si -H 'Host: example.com' http://localhost/ | grep -i 'x-cache'
curl -si -H 'Host: example.com' http://localhost/ | grep -i 'x-cache'
```

Beklenen çıktı:

```text
x-cache: MISS
x-cache: HIT
```

İlk istek önbellekte yoktu (`MISS`); gateway uygulamanıza sordu ve cevabı sakladı. İkincisi önbellekten sunuldu (`HIT`). `Cookie` ya da `Authorization` başlığı olan bir istek `x-cache: BYPASS` gösterir: bu tür istekler ortak önbellekten hiçbir zaman cevaplanmaz.

Yalnızca `MISS` görüyorsanız cevap saklanmıyor demektir. Sık nedenler: uygulama `Cache-Control: private`, `no-store` ya da `no-cache` gönderiyor, bir çerez (`Set-Cookie`) ayarlıyor ya da cevabın tazelik süresi yok ve `default_ttl_seconds` değeri `0`.

## 4. Önbelleği temizleyin

Bir sayfayı değiştirdikten sonra kopyasını temizleyin. Panel ya da terminal modunda:

```bash
ployrix-gateway cache purge --tenant me --host example.com --url /blog/post --soft
ployrix-gateway cache purge --tenant me --all --yes
ployrix-gateway cache stats --tenant me
```

- `--soft` sayfayı bayat işaretler: sonraki ziyaretçi eski sayfayı yine hemen alır, gateway arka planda yenisini getirir.
- `--all --yes` tenant'ın (kiracı) tüm kopyalarını siler.
- `cache stats` kaç isteğin `HIT` olduğunu gösterir.

Uygulamanız herhangi bir cevapta `X-Ployrix-Cache-Purge` başlığıyla kendisi de temizleme isteyebilir. Gateway başlığı ziyaretçi görmeden önce kaldırır. Bkz. [Önbellek](/tr/configure/caching/).

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Route reddediliyor: `cache` için üst düzey `cache` gerekiyor. | `cache` bölümünü ekleyin. |
| Ziyaretçiler değişiklikten sonra eski sayfayı görüyor. | Kopya hâlâ taze. Temizleyin ya da `default_ttl_seconds` değerini düşürün. |
| Giriş yapmış bir ziyaretçi başkasının sayfasını görüyor. | Sayfa kişisel veri içerirken önbelleğe alınmış. Oturum çereziniz için `bypass_cookies` kullanın ya da o route'u önbelleğe almayın. |

## Sonraki adım

- [Statik dosya sunma](/tr/guides/static-files/)
- [Önbellek](/tr/configure/caching/)
