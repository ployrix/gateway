---
title: Başlıklar, sıkıştırma ve hata sayfaları
description: "İsteklerde ve cevaplarda başlık ekleyin ya da kaldırın, metni sıkıştırın, tarayıcılara dosyaları saklamalarını söyleyin ve ziyaretçilere kendi hata sayfalarınızı gösterin."
---

Bu sayfa, kimin geçebileceğine karar vermeden gateway'den geçeni değiştiren middleware'leri (ara katman) anlatır: eklenen ya da kaldırılan başlıklar, sıkıştırılmış cevaplar, dosyaların tarayıcıda uzun süre saklanması ve hata sayfaları. Bunlar bir route'un (rota) `middlewares` anahtarı altında durur ve [isteğin yolculuğunun](/tr/start/request-flow/) sabit adımlarında çalışır.

Bunları uygulamanıza bir şey söylemek (`X-Forwarded-Site`), bir şeyi gizlemek (`Server`), sayfaları küçültmek, tekrarlanan ziyaretleri hızlandırmak ve bir şey bozulduğunda dostça bir sayfa göstermek için kullanın. Sonunda hepsini kullanan bir route'unuz olur. Burada kullanılan kelimeler: [middleware](/tr/start/concepts/#middleware-ara-katman).

## Tam bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "error_pages": {"branding": false},
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "backend:80"}]}],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "middlewares": {
      "request_headers": {"X-Forwarded-Site": "example.com", "X-Debug": ""},
      "response_headers": {"X-Served-By": "gateway", "Server": ""},
      "compress": true,
      "browser_cache": {"preset": "static"},
      "errors": {
        "pages": {"5xx": "<!doctype html><title>{{status}}</title><h1>{{status}} {{reason}}</h1><p>Reference {{request_id}} for {{host}}</p>"}
      }
    },
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar:

- Her istek uygulamanıza giderken fazladan `X-Forwarded-Site: example.com` başlığını alır ve ziyaretçiden gelen her `X-Debug` başlığı kaldırılır (boş değer kaldırır).
- Her cevap `X-Served-By: gateway` alır ve arka uçtan gelen `Server` başlığı kaldırılır.
- Ziyaretçi kabul ediyorsa metin cevapları sıkıştırılır.
- Statik dosyalar (CSS, betikler, yazı tipleri, resimler) uzun bir tarayıcı önbellek süresi alır.
- Her `5xx` hatası sizin sayfanızı gösterir. Üst düzey `error_pages` ayarı gateway'in kendi sayfalarını yansız yapar (marka işareti yok).

Denetleyin ve deneyin:

```bash
ployrix-gateway --check-config gateway.json
curl -si -H 'Host: example.com' http://localhost/ | head
```

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
HTTP/1.1 200 OK
...
x-served-by: gateway
```

Arka uç durdurulduğunda bir tarayıcı (HTML isteyen bir istemci) sizin sayfanızı alır. Gerçek bir cevap:

```text
HTTP/1.1 503 Service Unavailable
x-served-by: gateway
cache-control: no-store
x-content-type-options: nosniff
content-type: text/html; charset=utf-8
...
<!doctype html><title>503</title><h1>503 Service Unavailable</h1><p>Reference 8abeceb89682 for example.com</p>
```

## İstek ve cevap başlıkları

`request_headers`, uygulamanıza gönderilen istekte ayarlanır. `response_headers`, ziyaretçiye gönderilen cevapta ayarlanır. Boş bir değer başlığı kaldırır. Adın önündeki `+`, değeri var olanların yanına ekler: `"+Set-Cookie": "a=b"` uygulamanızın kendi çerezlerini korur.

`request_headers` içindeki `Host`, uygulamanıza sorulan addır. Uygulama yalnızca kendi adına cevap veren başka bir siteyse ayarlayın (`"Host": "app.example.net"`). Ziyaretçinin yazdığı ad `X-Forwarded-Host` içinde kalır.

| Kural | Değer |
|---|---|
| Harita başına başlık | En fazla 32. |
| Adlar | HTTP başlık adı karakterleri, 1 ile 64 arası, büyük/küçük harf gözetmeden benzersiz. |
| Değerler | Boşluk, sekme ya da yazdırılabilir ASCII'den en fazla 1.024 karakter. |
| Ayarlanamaz ya da kaldırılamaz | cevaplarda `host` (isteklerde de kaldırılamaz ve eklenemez), cevaplarda `x-forwarded-prefix`, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `te`, `trailer`, `keep-alive`, `proxy-connection`. |

Ayrılmış bir adı ayarlarsanız `--check-config` belgeyi reddeder ve yolu adlandırır. Cevap başlıkları arka ucun cevaplarına uygulanır, gateway'in kendi retlerine (`403`, `401`, `429`) uygulanmaz.

## Sıkıştırma

`"compress": true`, metin benzeri cevapları Zstandard, Brotli ya da gzip ile sıkıştırır. Ziyaretçi bunu istemelidir (`Accept-Encoding`). Ziyaretçi birkaçını eşit ağırlıkla kabul ediyorsa, geçerken sıkıştırılan bir cevap en hızlısı olan Zstandard'ı, gateway'in sıkıştırılmış hâlini sakladığı bir dosya ya da sayfa ise en küçüğü olan Brotli'yi alır. Yoğun yük altında gateway kendiliğinden daha hafif sıkıştırır; böylece cevaplar beklemez. Çok küçük gövdeler sıkıştırmaya değmez ve olduğu gibi bırakılabilir.

Varsayılan olarak kapalıdır, çünkü sıkıştırma bir sırrı sızdırabilir: ziyaretçi girdisini bir sırrın yanında yansıtan bir sayfa, saldırganın sırrı sıkıştırılmış boyuttan tahmin etmesine izin verir (BREACH adlı bir saldırı). Statik içerik ve sır içermeyen sayfalar için açın. `cache` da olan bir route'ta önbellek sıkıştırılmamış tek bir kopya saklar ve her kodlama için bir kez sıkıştırır.

## Tarayıcı önbelleği

`browser_cache`, kendi önbellek politikası olmayan statik dosyalarda `Cache-Control` ve `Expires` ayarlar; böylece tarayıcılar her sayfada yeniden sormak yerine onları saklar. Bu, tarayıcının neyi tuttuğuyla ilgilidir. Gateway'in kendi cevap önbelleği ([Önbellek](/tr/configure/caching/)) ayrıdır.

| Anahtar | Varsayılan | Anlamı |
|---|---|---|
| `preset` | yok | `static` ya da `wordpress`. Bir uygulama için varsayılanlar. Sizin ayarladığınız alanlar hazır ayarınkileri geçersiz kılar. |
| `ttl_seconds` | `2592000` (30 gün) | Sürümsüz dosyaların `max-age` değeri. `0` onlara dokunmaz. |
| `versioned_ttl_seconds` | `31536000` (365 gün) | Sürümlü dosyaların `max-age` değeri; `immutable` ile gönderilir. |
| `classes` | hepsi | `css`, `js`, `font`, `image`, `media`, `other` türlerinden hangilerinin kapsandığı. |
| `version_query` | `[]` | Bir dosyayı sürümleyen sorgu parametreleri (`ver`). |
| `paths`, `exclude_paths` | hepsi, hiçbiri | Kapsanan ve hiçbir zaman kapsanmayan path önekleri. |
| `mode` | `keep` | `keep`, kendi politikası olan bir cevaba dokunmaz. `override` onu değiştirir. |

Bir dosya adı değişmeden değişirse ziyaretçiler eski kopyayı tüm süre boyunca tutabilir. Dosya adlarını sürümleyin (`app.4f2a.js`) ya da `ttl_seconds` değerini düşürün.

## Hata sayfaları

Gateway bir isteği kendisi cevapladığında (rota yok, arka uca ulaşılamıyor, zaman aşımı, bir sınır), gövde istemcinin `Accept` başlığına göre belirlenir:

| İstemcinin tercihi | Gateway'in gönderdiği |
|---|---|
| `text/html` (bir tarayıcı) | Durum kodunu, host'u ve bir istek kimliğini içeren, kendi içinde tam bir HTML sayfası. |
| `application/json` | `{"status":503,"error":"Service Unavailable","request_id":"9c1fce4cb2c3"}` |
| başka bir şey (curl, sağlık denetleyicileri) | Düz metin satırı `503 Service Unavailable`. |

İstek kimliği her cevapta rastgeledir ve erişim günlüğüne yazılır; böylece bir ziyaretçinin ekran görüntüsü bir günlük satırıyla eşleştirilebilir. Sayfalar hiçbir zaman bir upstream adresini, hata mesajını ya da dosya yolunu göstermez.

Üst düzey `error_pages` tek bir ayar içerir: `branding` (varsayılan `true`) Ployrix işaretini gösterir. `false` yansız bir sayfa verir.

Bir route'un `errors` middleware'i HTML sayfasını sizinkiyle değiştirir:

| Alan | Varsayılan | Anlamı | Yanlış ayarlanırsa |
|---|---|---|---|
| `pages` | `{}` | Anahtar: tam bir kod (`"404"`) ya da bir sınıf (`"4xx"`, `"5xx"`). Değer: HTML, 1 bayt ile 64 KiB arası. Route başına en fazla 512 KiB. | Sınırı aşan bir sayfa reddedilir. |
| `dir` | yok | `<key>.html` adlı dosyaları içeren mutlak bir klasör; yapılandırma uygulandığında okunur. | Bağlantılar ve normal olmayan dosyalar reddedilir. Değişen bir dosya bir sonraki uygulamada ya da yeniden yüklemede etkili olur. |
| `status` | `[]` | `intercept_upstream` ile, upstream'in kendi cevaplarından değiştirilecek kodlar ya da aralıklar (`"500-599"`). | |
| `intercept_upstream` | `false` | Arka ucun kendi hata cevaplarını da değiştirir. | Arka ucun hata gövdesi atılır. |

`pages`, `dir` ya da `intercept_upstream` alanlarından en az biri gereklidir. Bir sayfadaki yer tutucular (değerler HTML olarak kaçışlanır): `{{status}}`, `{{reason}}`, `{{request_id}}` ve `{{host}}`. Diğer `{{...}}` metinleri olduğu gibi bırakılır. Her hata sayfası `Cache-Control: no-store` ile gönderilir. Hiçbir rotanın eşleşmediği bir isteğin `404` cevabı hiçbir zaman bir route'un sayfasını kullanmaz.

:::tip
Hata sayfalarını küçük ve kendi içinde tam tutun (satır içi CSS, harici dosya yok). Bozulan şey sunucunun kendisi olabilir.
:::

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Belge bir başlık yüzünden reddediliyor | Ad ayrılmış ya da değer çok uzun. Mesaj yolu adlandırır. |
| Bir retten bir başlık eksik | Cevap başlıkları yalnızca arka ucun cevaplarına uygulanır. |
| Sayfalar sıkıştırılmıyor | Ziyaretçi `Accept-Encoding` göndermedi, gövde çok küçük ya da arka uç onu zaten sıkıştırdı. |
| Hata sayfanız görünmüyor | İstemci HTML tercih etmedi (`curl` metin alır) ya da route'un sayfa anahtarı durum koduyla eşleşmiyor. |
