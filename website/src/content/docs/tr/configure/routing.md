---
title: Rotalar
description: Host ve path eşleyin, path'leri yeniden yazın, yönlendirin ve doğrudan cevap verin. Gateway'in istek path'lerini nasıl okuduğu.
---

Bir route (rota), gateway'e bir istekle ne yapacağını söyler: hangi host'ları ve path'leri kapsadığını ve onlara ne olacağını. Bu sayfa gateway'in doğru rotayı nasıl bulduğunu, arka uca giderken path'i nasıl değiştirebileceğinizi ve path'leri nasıl okuduğunu anlatır.

[Route ve listener](/tr/start/concepts/#host-path-ve-route-rota) kavramını bilmeniz gerekir. Sonunda tek bir gateway'e birkaç site ve birkaç path koyabilir ve bir isteğin hangi rotayı alacağını önceden kestirebilirsiniz.

## Tam bir örnek

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [
    {"id": "site", "tenant": "me", "targets": [{"address": "127.0.0.1:3000"}]},
    {"id": "api", "tenant": "me", "targets": [{"address": "127.0.0.1:4000"}]}
  ],
  "routes": [
    {"id": "site", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"],
     "action": {"type": "forward", "upstream": "site"}},
    {"id": "api", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com"], "path_prefix": "/api",
     "action": {"type": "forward", "upstream": "api",
                "rewrite": {"type": "replace_prefix", "with": "/v1"}}},
    {"id": "maintenance", "tenant": "me", "listeners": ["web"],
     "hosts": ["*"], "action": {"type": "respond", "status": 503}}
  ]
}
```

Bu ne yapar:

- `example.com/` ya da `www.example.com/anything` için bir istek 3000 portundaki uygulamaya gider.
- `example.com/api/users` için bir istek iki rotaya uyar (`site` ve `api`). `api` rotasının path'i daha uzun olduğu için o kazanır. İstek 4000 portuna `/v1/users` olarak ulaşır.
- Başka herhangi bir host adı (`other.test`) için bir istek, her şeyi yakalayan `maintenance` rotası tarafından `503` ile cevaplanır.

## Host'lar

`hosts` 1 ile 256 arası öğe alır. Her biri şunlardan biridir:

| Öğe | Eşleşir | Eşleşmez |
|---|---|---|
| `example.com` | tam olarak `example.com` | `www.example.com` |
| `*.example.com` | `a.example.com` | `example.com`, `a.b.example.com` |
| yalnızca `*` | başka hiçbir rotanın almadığı her host (her şeyi yakalayan) | |

Tam bir ad joker karakterli bir adı yener, ikisi de `*` değerini yener. Bir host adı tek bir [tenant'a](/tr/start/concepts/#tenant-kiracı) aittir. Aynı host için başka bir tenant'ın rotası reddedilir. Host'un rotası olmayan bir listener'da ise başka bir tenant'ın `*` rotası ona yanıt verir; belgede `"exclusive_hosts": true` varsa vermez. `"hosts"` alanını unutursanız ya da boş bırakırsanız belge reddedilir.

## Path önekleri

`path_prefix` segment sınırlarında eşleşir. `/api`, `/api` ve `/api/x` ile eşleşir, `/apix` ile eşleşmez. Varsayılan `/` değeridir.

| Alan | Varsayılan | Ne yapar |
|---|---|---|
| `path_prefix` | `/` | Bu rotanın kapsadığı önek. |
| `path_exact` | `false` | `true`: path, `path_prefix` değerine eşit olmalıdır; bu değer o zaman `/` ile bitebilir. Tam path'ler öneklerden önce denenir. |
| `path_regex` | yok | Path'in ayrıca uyması gereken düzenli ifade, örneğin `^/users/[0-9]+$`. |
| `priority` | `0` | Bir sayı. Aynı türden host için olan rotalar arasında yüksek olan kazanır. |
| `methods` | hepsi | `["GET", "POST"]` gibi bir liste. Başka bir metoda sahip istek sonraki rotaya geçer. |
| `headers` | yok | `{"name": "...", "value": "..."}` öğelerinden oluşan bir liste. İstek her birini tam olarak o değerle taşımalıdır. `{"name": "...", "regex": "..."}`, içinde düzenli ifadenin bulunduğu her değeri kabul eder, örneğin `(?i)bot`. Birkaç satır hâlinde gelen bir başlık, satırlarından biri uyuyorsa uyar; `"joined": true` ile bütün satırlar, NGINX'in okuduğu gibi, aralarında `, ` olan tek bir değerdir. |
| `query` | yok | `{"name": "...", "value": "..."}` öğelerinden oluşan bir liste. Adres her parametreyi tam olarak o değerle taşımalıdır: `v` = `2`, `/page?v=2` ile eşleşir. |

Yapılandırmadaki bir path `/` ile başlamalı, `/` ile bitmemeli (`/` dışında) ve `?`, `#`, `%`, `\` ya da `.` ve `..` segmentleri içermemelidir. Buna uymayan bir path belgeyi geçersiz kılar.

Eşleşen rotalar arasından gateway şu sırayla seçer:

1. Tam host, sonra joker karakterli host, sonra `*`.
2. Daha yüksek `priority`.
3. Tam path, sonra en uzun önek.
4. `methods` içeren bir rota, sonra daha çok `headers` koşulu (tam değerler ifadelerden önce), sonra daha çok `query` koşulu içeren bir rota.
5. Rotanın `id` değeri.

İki rota aynı listener'a, host'a, path önekine ve önceliğe sahip olamaz. Belge reddedilir.

### Path ifadeleri

`path_regex` yalnızca belirli biçimdeki path'leri alır:

```json
{ "hosts": ["app.example.com"], "path_regex": "^/users/[0-9]+/orders$" }
```

- `^` ve `$` yazılmazsa path'in herhangi bir yerinde eşleşebilir. Başa yazılan `(?i)` büyük/küçük harf ayrımını kaldırır. `^/admin$`, `/admin/` ile eşleşmez: ikisi için `^/admin/?$` yazın.
- İleri/geri bakış (`(?!…)`) ve geri başvuru desteklenmez. Çok büyük ifadeler reddedilir.
- Sıralamada, başındaki metin kadar yakındır (`(?i)` ile iki türlü yazılabilen harfler de sayılır): `^/api/v[0-9]+/`, `/api` önekinden önce gelir; `\.php$` ise yalnızca `/` önekinden önce gelir. Bu yüzden `/private` için yazılan kural `/private/x.php` için de geçerlidir. İfade önce gelsin istiyorsanız `priority` verin.

## Yeniden yazma

Arka uca gönderilen path'i bir `forward` eylemindeki `rewrite` ile değiştirin. Sorgu dizesi korunur.

```json
{
  "id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
  "path_prefix": "/api",
  "action": {"type": "forward", "upstream": "api",
             "rewrite": {"type": "replace_prefix", "with": "/v1"}}
}
```

| `rewrite.type` | Alanlar | Etkisi |
|---|---|---|
| `replace_prefix` | `with` | Rotanın öneki `with` ile değiştirilir. Yukarıdaki rotayla `/api/users`, `/v1/users` olur. `"with": "/"` ile önek kaldırılır: `/api/users`, `/users` olur. |
| `replace` | `path` | Her istek bu tek path'e gider, örneğin `/maintenance`. |
| `replace_regex` | `regex`, `with` | İfadenin bulduğu yer `with` ile değiştirilir; `$1`, parantez içindeki ilk parçadır. |

Bir ifadeyle `/api/v2/users`, arka uca `/users/v2` olarak gidebilir:

```json
{"type": "replace_regex", "regex": "^/api/v([0-9]+)/(.*)$", "with": "/$2/v$1"}
```

İfadenin bulunmadığı bir path olduğu gibi gider. Yalnızca ilk bulunan yer değiştirilir; path'in başını kastediyorsanız ifadeye `^` ile başlayın. Bir parçadan sonra rakam geliyorsa `${1}0` yazın.

Kaldırılan önek arka uca `X-Forwarded-Prefix` başlığıyla gönderilir; böylece bir uygulama doğru bağlantılar oluşturabilir.

Bir öneki kaldırırsanız ve uygulama bağlantıları hâlâ onsuz oluşturuyorsa sayfalar çalışır, ama bağlantılar yanlış yeri gösterir. `X-Forwarded-Prefix` bunun içindir.

## Yönlendirme ve sabit cevaplar

```json
{"id": "to-https", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
 "action": {"type": "redirect_https"}}
```

`redirect_https` varsayılan olarak `308` ile cevap verir ve ziyaretçiyi aynı host'a ve path'e HTTPS üzerinden gönderir. `status` değeri `301`, `302`, `307` ya da `308` olabilir. `301` ve `302`, tarayıcılarda bir `POST` isteğini `GET` isteğine çevirebilir. `307` ve `308` metodu korur.

Tek bir path'i başka bir yerdeki sabit bir adrese göndermek için (örneğin bir kod barındırma sitesindeki bir indirme) `redirect` eylemini kullanın:

```json
{"id": "get-gateway", "tenant": "me", "listeners": ["web"], "hosts": ["get.example.com"],
 "path_prefix": "/gateway", "path_exact": true,
 "action": {"type": "redirect", "to": "https://github.com/example/gateway/raw/main/install.sh"}}
```

| Alan | Varsayılan | Kural |
|---|---|---|
| `to` | zorunlu | `https://` ya da `http://` ile başlayan mutlak bir adres, en fazla 2048 bayt. Host küçük harfli bir ad, bir IPv4 adresi ya da köşeli parantez içinde bir IPv6 adresidir; isteğe bağlı bir port alabilir. Yalnızca yazdırılabilir ASCII (diğer karakterleri yüzde kodlamasıyla yazın): boşluk, ters eğik çizgi, kullanıcı adı ya da parola olmaz. |
| `status` | `302` | `301`, `302`, `307` ya da `308`. `301` ve `308` tarayıcılarda kalıcı olarak hatırlanır; adres kesinleştiğinde kullanın. |
| `keep_query` | `false` | İsteğin sorgu dizesini `to` adresine ekler (`to` kendi sorgusunu taşıyorsa `&` ile). `to` bir `#` parçası içeriyorsa kullanılamaz. |

Adres her zaman yapılandırmanındır, isteğin değil: `Location` başlığına isteğin yalnızca sorgusu (`keep_query` ile) girer; bu yüzden rota açık yönlendirme (open redirect) olarak kullanılamaz. Middleware'ler uygulanır, ancak `response_headers` içinde `Location` ayarlanamaz. Panelde rotanın eylemi olarak **Redirect to a URL** seçeneğini seçin.

`{"type": "respond", "status": 503}`, uygulama olmadan o durum kodu ve standart açıklama metniyle cevap verir. `"body": "..."` ile (düz metin, en fazla 1024 bayt) bunun yerine o metni gönderir. `status` 200 ile 599 arasındadır ve bir yönlendirme kodu (`301`, `302`, `303`, `307`, `308`) olamaz: sabit bir cevabın gidilecek bir `Location` başlığı yoktur, bunun için `redirect` eylemini kullanın. Önceki bir sürümün kaydettiği böyle bir yapılandırma yine yüklenir, ama bir uyarıyla.

Bir host'un tamamını path'leriyle birlikte başka bir kökene göndermek için (örneğin `www` adresinden çıplak alan adına) `redirect` middleware'ini (ara katman) kullanın: bkz. [www ve HTTP yönlendirmesi](/tr/guides/redirects/).

## Gateway path'leri nasıl okur

Gateway bir isteğin ne anlama geldiğini tahmin etmek yerine onu reddeder. Bu, rotalarınızla arkalarındaki uygulamanın aynı şeyi anlamasını sağlar.

- **Tekrarlanan eğik çizgiler birleştirilir.** `/a//b`, herhangi bir kural görmeden önce `/a/b` olarak okunur.
- **`//` ile başlayan bir path `400` ile reddedilir.** `//host/x`, gateway'den sonra gelen bir şey tarafından başka bir host olarak okunabilir.
- **Rota seçilirken yüzde kodlaması çözülür.** `/@admin` rotası `/%40admin` yolunu da alır. Uygulama, yolu istemcinin yazdığı gibi görür.
- **`;params` segmentin parçası değildir.** Bir önek `;` karakterinde de eşleşir. `/admin;x`, `/admin` rotasındadır.
- **`400` ile reddedilenler:**
  - herhangi bir yazımda nokta segmentleri (`.` ya da `..`), `..;` ve `.;x` dahil,
  - kodlanmış bir eğik çizgi (`%2f`) ya da ters eğik çizgi (`%5c`),
  - kodlanmış bir `;` (`%3b`),
  - NUL ve kontrol baytları,
  - yüzde kodlamalı harfler, rakamlar, `-`, `.`, `_` ve `~` (örneğin `/%61dmin`).
- **Bir PHP betiğinden geçen yol iki kez değerlendirilir.** `/index.php/private/x`, WordPress, Laravel ve benzerleri için `/private/x` demektir. Bu yüzden `/private` rotasının kuralları onda da geçerlidir. Betiğin kendi kuralları da geçerlidir; `\.css$` için yazılan bir rota `/admin.php/x.css` adresini açmaz. Bu kuralların hepsini taşıyan bir rota yoksa cevap `404` olur: bu adresleri sunması gereken rotaya ötekilerin kurallarını da verin. Klasör `/` ile aynı uygulamaya aitse klasördeki betikler için de (`/blog/index.php/private/x`) aynısı geçerlidir.
- **Host belirsiz olmamalıdır.** URI'deki authority ile `Host` başlığı aynı olmalıdır. Yoksa `400`.
- **TLS:** host, bağlantının SNI değeriyle aynı sertifikaya eşlenmelidir. Yoksa `421`.
- **Metotlar:** `CONNECT` ve `TRACE` `405` ile cevaplanır.

Bir dosya adı gerçekten `;` içeriyorsa onu `;` düz yazılmış olarak isteyin.

Bu retleri kendiniz görebilirsiniz:

```bash
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is 'http://localhost:8080/a/../b'
```

Beklenen çıktı: `400`.

Bu cevaplar için bkz. [Sorun giderme](/tr/operate/troubleshooting/).

## Bir isteği açıklama

Route Inspector, bir isteğin hangi rotayı alacağını isteği göndermeden gösterir:

```bash
ployrix-gateway route explain example.com /api/users
```

Yönetim API'sine (panel ya da terminal modu) ihtiyaç duyar. Gateway'in kendi admin API'sinde aynı sorgu `POST /explain` ile yapılır. Cevap rotayı adlandırır ve middleware'leri çalıştıkları sırayla listeler.

## Sonraki adım

- [İkinci bir site ekleme](/tr/guides/add-second-site/)
- [Upstream'ler ve yük dengeleme](/tr/configure/upstreams/)
