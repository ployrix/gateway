---
title: Önbellek
description: Cevap önbelleği, TTL, atlama kuralları, tarayıcı önbelleği ve temizleme; varsayılanlar ve dikkat edilecekler.
---

Gateway bir cevabın kopyasını tutabilir ve uygulamanıza yeniden sormadan sonraki ziyaretçiye verebilir. Buna cevap önbelleği denir. Seyrek değişen sayfaları çok hızlandırır ve arka ucun kısa bir kesintisinde sitenin ayakta kalmasını sağlar.

Herkese açık sayfalar için kullanın: bir blog, bir mağazanın ürün sayfaları, dokümantasyon. Ziyaretçiye göre değişen sayfalar için kullanmayın. Sonunda önbelleğe alan bir route'unuz (rota) olur, bir isteğin önbellekten sunulup sunulmadığını nasıl göreceğinizi ve önbelleği nasıl temizleyeceğinizi bilirsiniz. Kısa bir anlatım için bkz. [Cevapları önbelleğe alma](/tr/guides/cache-responses/).

Tüm süreç için tek bir önbellek vardır. Route'lar `middlewares.cache` ile katılır. Route'un bir `forward` ya da `php` eylemi olmalı ve belgede üst düzey `cache` bölümü bulunmalıdır.

## Tam bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "wp", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "cache": {"memory_bytes": 134217728, "max_object_bytes": 4194304},
  "routes": [{
    "id": "wp", "tenant": "me", "listeners": ["web"], "hosts": ["blog.example.com"],
    "middlewares": {
      "compress": true,
      "cache": {"preset": "wordpress", "default_ttl_seconds": 300, "stale_if_error_seconds": 3600},
      "login_guard": {"preset": "wordpress"}
    },
    "action": {"type": "forward", "upstream": "wp"}
  }]
}
```

Bu ne yapar:

- Önbellek 128 MiB bellek (`134217728` bayt) kullanabilir. 4 MiB'tan büyük bir cevap saklanmadan geçer.
- `wp` route'u, uygulama ne kadar süre taze olduklarını söylemediğinde blogun cevaplarını 5 dakika saklar. Uygulama çalışmıyorsa saklanan bir sayfayı bir saate kadar sunabilir.
- `wordpress` hazır ayarı WordPress için doğru istisnaları ekler: giriş yapmış kullanıcılar, önizlemeler, yönetim sayfaları, giriş ve REST API hiçbir zaman önbellekten sunulmaz.
- Cevaplar sıkıştırılır. Giriş koruması, WordPress girişinde parola tahminini yavaşlatır.

## `cache` bölümü (süreç geneli)

| Alan | Varsayılan | Anlamı | Yanlış ayarlanırsa |
|---|---|---|---|
| `memory_bytes` | 67108864 (64 MiB) | Saklanan cevaplar için bellek. Dolduğunda önce yalnızca bir kez istenmiş sayfalar silinir; bir tarayıcı bot, çok istenen sayfaları dışarı atamaz. | Çok büyükse sunucu takas alanına (swap) düşer. Çok küçükse az şey tutulur. |
| `max_object_bytes` | 8388608 (8 MiB) | Daha büyük bir cevap saklanmadan geçer. | |
| `disk` | kapalı | `path` ve `max_bytes` içeren bir nesne: diskte, yeniden başlatmalardan sağ çıkan ikinci bir katman. | Dolu ya da yazılamayan bir disk. |

## Ne saklanır

Önbellekten yalnızca `Authorization` ya da `Range` içermeyen `GET` ve `HEAD` istekleri cevaplanır. Bir cevap yalnızca ortak önbelleğe izin veriyorsa saklanır: `private`, `no-store`, `no-cache` ya da `Set-Cookie` olmamalı ve tazelik süresi bilinmelidir (uygulamanın `Cache-Control` başlığından ya da `default_ttl_seconds` değerinden).

## Route seçenekleri

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `preset` | yok | `wordpress` ya da `woocommerce`: o uygulama için atlama kuralları. |
| `default_ttl_seconds` | `0` | Tazelik süresi belirtmeyen cevaplar için tazelik. `0`, bu tür cevapların saklanmadığı anlamına gelir. `max_ttl_seconds` değerini aşmamalıdır. |
| `max_ttl_seconds` | `86400` (bir gün) | Herhangi bir tazelik için üst sınır. 1 ile 31.536.000 arası. |
| `stale_while_revalidate_seconds` | `0` | Arka planda yenilenirken bayat bir cevabı sun. |
| `stale_if_error_seconds` | `0` | Arka uç hata verdiğinde bayat bir cevabı sun. |
| `bypass_cookies` | yok | Adı bunlardan biriyle başlayan bir çerez önbelleği atlatır. Liste yoksa (ve hazır ayar da yoksa) herhangi bir çerez önbelleği atlatır. |
| `bypass_headers` | yerleşik liste | Varlığı bir isteği ortak önbelleğin dışında tutan istek başlıkları. Varsayılan olarak: `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`, `X-Amz-Security-Token` ve `Proxy-Authorization`. Verdiğiniz bir liste bunların yerini alır. |
| `bypass_paths` | yok | Önbelleği atlayan path önekleri. |
| `bypass_query` | yok | Bir isteğin önbelleği atlamasına yol açan sorgu parametresi adları. |
| `ignore_query` | yok | Önbellek anahtarının dışında bırakılan sorgu parametreleri; böylece `utm_*` gibi izleme bağlantıları tek bir kaydı paylaşır. |
| `vary_device` | `false` | Mobil ve masaüstü tarayıcılar için ayrı kayıtlar. |

Ziyaretçiye göre değişen bir sayfayı (kullanıcının adını gösteren bir sayfa) önbelleğe alırsanız sonraki ziyaretçi ilk ziyaretçinin sayfasını alabilir. Uygulamanızın çerez taşıyan ziyaretçiler için sayfalara kişisel veri koymadığını bilmiyorsanız, çerezli her istekte önbelleği atlayan varsayılan davranışı koruyun.

## Önbelleğin çalışıp çalışmadığını görün

`X-Cache` cevap başlığı ne olduğunu söyler:

| `X-Cache` | Anlamı |
|---|---|
| `MISS` | Önbellekte yok. Gateway uygulamaya sordu ve cevabı sakladı. |
| `HIT` | Önbellekten sunuldu. |
| `BYPASS` | İstek önbelleğe alınamaz (bir çerez, `Authorization`, bir atlama kuralı). |
| `STALE` | Yenisi getirilirken eski bir kopya sunuldu. |

Yukarıdaki örnekle deneyin:

```bash
curl -si -H 'Host: blog.example.com' http://localhost/ | grep -i x-cache
curl -si -H 'Host: blog.example.com' http://localhost/ | grep -i x-cache
```

Beklenen çıktı: ilk seferde `x-cache: MISS`, ikinci seferde `x-cache: HIT` (ayrıca önbellekteki saniyeleri sayan bir `age: 0` başlığı). `-H 'Cookie: a=b'` ya da `-H 'Authorization: Bearer x'` içeren bir istek `x-cache: BYPASS` gösterir.

## Tarayıcı önbelleği

`browser_cache`, kendi önbellek politikası olmayan statik dosyalar (CSS, betikler, yazı tipleri, resimler) için `Cache-Control` ayarlar. Bu, cevap önbelleğinden ayrıdır: ziyaretçinin tarayıcısının neyi tuttuğunu denetler. `wordpress` hazır ayarı `/wp-content` ve `/wp-includes` altındaki dosyaları kapsar.

## Purge: önbelleği temizleme

İçeriği değiştirdikten sonra eski kopyanın gitmesini isteyebilirsiniz. Komut satırından (yönetim API'si):

```bash
ployrix-gateway cache purge --tenant me --host blog.example.com --url /blog/post --soft
ployrix-gateway cache purge --tenant me --all --yes
ployrix-gateway cache stats --tenant me
```

`--soft` sayfayı silmek yerine bayat olarak işaretler: gateway yenisini getirirken sonraki ziyaretçi eski sayfayı yine hemen alır.

Gateway'in admin API'sinde: `{"tenant": "me", "host": "blog.example.com", "urls": ["/blog/post"]}` gibi bir gövdeyle `POST /cache/purge`. `soft: true` sayfaları silmek yerine bayat olarak işaretler.

Uygulamanız da temizleyebilir. Önbellekli bir route'ta arka ucun her cevabı `X-Ployrix-Cache-Purge` başlığını taşıyabilir; bu, virgülle ayrılmış bir listedir: tüm route ve host için `*`, bir URL için `/` ile başlayan bir öğe, bir etiket için başka herhangi bir şey. Gateway cevabı ziyaretçiye göndermeden önce başlığı kaldırır.

Tüm ayrıntılar: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#cache-route-cache-policy).
