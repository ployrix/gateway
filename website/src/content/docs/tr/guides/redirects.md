---
title: www ve HTTP yönlendirmesi
description: Ziyaretçileri http'den https'e, www.example.com'dan example.com'a (ya da tersine) yönlendirin; böylece her sayfanın tek bir adresi olur.
---

Bu rehberde iki yönlendirme kurarsınız. Birincisi: `http://` yazan her ziyaretçi `https://` adresine gönderilir. İkincisi: `www.example.com` ziyaretçileri, path ve sorgu korunarak `example.com` adresine gönderilir. Tek adresi olan bir sayfa, arama motorları ve sitenizi hatırlayan tarayıcılar için daha iyidir.

HTTPS üzerinden bir site sunan bir gateway'e ihtiyacınız var ([Siteyi HTTPS arkasına alma](/tr/guides/https-lets-encrypt/)). Yönlendirme, `Location` başlığı olan `308 Permanent Redirect` gibi bir cevaptır. Tarayıcı bunun üzerine yeni adresi ister.

## İki tür yönlendirme

| İstediğiniz | Kullanılacak | Sonuç |
|---|---|---|
| Aynı host'ta `http://...` adresinden `https://...` adresine | `redirect_https` eylemi | Varsayılan `308`. `status` değerini `301`, `302`, `307` ya da `308` yapabilirsiniz. |
| Başka bir host ya da başka bir origin | `redirect` middleware'i | `to` yeni origin'i belirtir. Sorgu korunur, `path` değiştirmedikçe path de korunur. |
| Tek bir path'ten başka bir yerdeki sabit bir adrese (bir indirme, taşınmış bir sayfa) | `redirect` eylemi | `to` tam adrestir. Varsayılan `302`; `keep_query` ile yalnızca sorgu eklenir. Bkz. [Yönlendirme](/tr/configure/routing/#yönlendirme-ve-sabit-cevaplar). |

Durum kodları arasındaki farklar: `301` ve `308` kalıcıdır; tarayıcılar ve arama motorları bunları hatırlar. `302` ve `307` geçicidir. `307` ve `308` istek yöntemini korur (`POST` yine `POST` kalır); `301` ve `302` bazı tarayıcılarda `POST`'u `GET`'e çevirebilir. Emin değilseniz varsayılan `308`'i kullanın.

## 1. Yapılandırmayı yazın

İki yönlendirmeyi de içeren eksiksiz bir `gateway.json` (ACME yerine sertifika dosyaları kullanılır; böylece herhangi bir sertifikayla deneyebilirsiniz. ACME ile kullanacaksanız `certificates` listesini HTTPS rehberindeki `acme` bölümüyle değiştirin):

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "certificates": [{
    "name": "site",
    "hosts": ["example.com", "www.example.com"],
    "cert_path": "/etc/ployrix-gateway/tls/site.pem",
    "key_path": "/etc/ployrix-gateway/tls/site.key"
  }],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [
    {"id": "http-to-https", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"], "action": {"type": "redirect_https"}},
    {"id": "www-to-apex", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["www.example.com"],
     "middlewares": {"redirect": {"to": "https://example.com", "permanent": true}},
     "action": {"type": "forward", "upstream": "app"}},
    {"id": "site", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["example.com"],
     "action": {"type": "forward", "upstream": "app"}}
  ]
}
```

Bu ne yapar:

- `http-to-https`: iki ad için gelen her düz HTTP isteği `308` ile ve aynı adresin HTTPS haliyle cevaplanır.
- `www-to-apex`: HTTPS üzerinde `www.example.com` isteği, `https://example.com` adresine kalıcı bir yönlendirmeyle (`301`) cevaplanır. `redirect` middleware'i (ara katman) istek uygulamaya gitmeden önce cevap verir; buradaki `forward` eylemi yalnızca zorunlu bir yer tutucudur.
- `site`: `example.com` için gelen HTTPS istekleri uygulamanıza ulaşır.

`redirect` middleware'inin `to` alanı, path içermeyen bir `https://` ya da `http://` origin'i olmalıdır (`https://example.com`; `https://example.com/home` değil). `permanent: true` `301` demektir. `status` değerini kendiniz de verebilirsiniz (`301`, `302`, `307`, `308`). İkisini birbiriyle çelişecek şekilde vermek reddedilir.

`{host}`, ziyaretçinin yazdığı host'un yerine geçer; `path` ise path'i yeniden yazım kuralı gibi değiştirir. Şu örnek, `"path_prefix": "/old"` olan bir rotada `/old/...` adreslerini aynı host'ta `/new/...` adresine gönderir:

```json
{"redirect": {"to": "https://{host}", "status": 308, "path": {"type": "replace_prefix", "with": "/new"}}}
```

Bir ifadeyle yalnızca ifadenin bulunduğu path'ler yönlendirilir. Şu örnek `/blog/7/baslik` adresini `/posts/7/baslik` adresine gönderir, diğer bütün path'leri uygulamaya bırakır:

```json
{"redirect": {"to": "https://{host}", "status": 308,
              "path": {"type": "replace_regex", "regex": "^/blog/([0-9]+)/", "with": "/posts/$1/"}}}
```

Sertifika dosyaları, gateway'i çalıştıran hesap tarafından okunabilir olmalıdır; kurulum programıyla bu hesap `ployrix-gateway`'dir. Başka bir hesaba ait anahtar "Permission denied" ile reddedilir. Anahtarı gateway'e verin ve gizli tutun:

```bash
sudo chown ployrix-gateway: /etc/ployrix-gateway/tls/site.key
sudo chmod 0600 /etc/ployrix-gateway/tls/site.key
```

## 2. Denetleyin ve uygulayın

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

Denetimin beklenen çıktısı:

```text
gateway.json: ok (2 listeners, 3 routes, 1 upstreams, 1 certificates)
```

Bu, bir dosyayı okuyan gateway içindir (headless mod ya da `--config` ile kendiniz başlattığınız gateway). Panel ve terminal modunda böyle bir dosya yoktur ve `config apply` tüm yapılandırmayı, panelin kendi route'ları dahil, değiştirir. Mevcut yapılandırmadan başlayın, bu rehberdeki parçaları ona ekleyin, sonra denetleyip uygulayın. Sunucunun kendisinde `sudo` kullanın; başka bir bilgisayardan komut bir API belirteci ister ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# running.json dosyasını düzenleyin ve yukarıda gösterilen parçaları ekleyin
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "yönlendirmeler"
```

## 3. Deneyin

```bash
curl -i 'http://www.example.com/a/b?x=1'
```

Beklenen çıktı (ilk satırlar):

```text
HTTP/1.1 308 Permanent Redirect
location: https://www.example.com/a/b?x=1
```

Sonra yönlendirmeyi izleyin:

```bash
curl -i 'https://www.example.com/a/b?x=1'
```

Beklenen çıktı (ilk satırlar):

```text
HTTP/2 301
location: https://example.com/a/b?x=1
```

`http://www.example.com` yazan bir ziyaretçi iki yönlendirmeden geçer: önce HTTPS'e, sonra yalın ada. Bu sorun değildir. Tek yönlendirmeye indirmek için `web` listener'ında (dinleyici) `www.example.com` için aynı `redirect` middleware'i ve `https://example.com` ile bir route ekleyin, sonra `www.example.com` adını `http-to-https` route'undan çıkarın.

## Tersi: apex'ten www'ye

Adları değiştirin: yönlendirme route'u `hosts: ["example.com"]` ve `"to": "https://www.example.com"` alır, `site` route'u ise `www.example.com` alır.

## Panelden ya da komut satırından

Panelde tek bir form hepsini kurar: **Routes**, sonra **Add a domain**. Alan adını ve uygulamanın nerede çalıştığını (ya da alan adı yalnızca yönlendirecekse, gideceği siteyi) girin, **Preview**'a basın. Form ne olacağını listeler; **Apply**'dan önce hiçbir şey değişmez. Ardından sertifika gelene kadar onu izler.

Aynısı komut satırından:

```bash
ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos --dry-run
ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos
```

Bu ne yapar:

- `https://example.com` uygulamaya gider. `www.example.com` ve düz HTTP tek bir yönlendirmeyle (308) oraya götürür.
- İlk alan adı HTTPS'in gerektirdiklerini de getirir: 80 portundakinin yanına 443 portunda bir listener (dinleyici) ve Let's Encrypt'ten otomatik sertifikalar. `--agree-tos`, Let's Encrypt'in [hizmet koşullarını](https://letsencrypt.org/repository/) kabul eder; sonraki alan adlarında gerekmez. Tarayıcıların güvenmediği deneme sertifikaları için `--staging` ekleyin ([sonra gerçeklerine nasıl geçilir](/tr/configure/tls-acme/#risksiz-deneyin-deneme-staging-otoritesi)).
- `app.example.com` gibi bir alt ad için `www.` adı kurulmaz. `www.` adının DNS'te adresi olmayan bir alan adında da kurulmaz, çünkü o adı kimse ziyaret edemez ve kendi sertifikası boşuna beklerdi.

Hedef `10.0.0.5:8080`, `app:3000`, `https://host:port` ya da gateway'in kendi makinesindeki bir program için yalnızca port (`3000`) olabilir. Virgülle ayrılmış birden çok adres trafiği paylaşır. Bir klasör (`/srv/www`) içindeki dosyaları sunar. `--upstream app` var olan bir upstream'i kullanır.

Bir alan adını bütünüyle başka bir siteye göndermek için hedef yerine o sitenin adresini verin (panelde: **Leads to**, **Another website**). Alan adı yine sertifikasını alır; böylece ona giden `https://` bağlantıları da çalışır:

```bash
ployrix-gateway domain add old-example.com --redirect-to example.com
```

Her sayfa oradaki aynı sayfaya götürür: `https://old-example.com/blog?page=2`, `https://example.com/blog?page=2` adresine gider. Hepsini tek bir sayfaya göndermek için o sayfanın adresini verin (`https://example.com/moved`) ya da sitenin ilk sayfası için `--keep none` ekleyin. Ziyaretçileri döngüye sokacak bir yönlendirme reddedilir; yalnızca bir kısmı döngüye girecekse ya da bu, diğer adın nereye gittiğine bağlıysa plan bunu söyler. Alan adının `www.` adı başka bir sunucudaysa ve alan adı oraya gidecekse `--canonical none` ekleyin.

Adlar bu sunucuya yönlenmeli, 80 ve 443 portları da internete açık olmalıdır. Bir adın DNS'te henüz adresi yoksa önizleme bunu söyler. Bir ad için sertifika zaten varsa (dosyadan, Let's Encrypt'ten ya da wildcard olarak) o kullanılır; öteki adların her biri kendi sertifikasını alır. Düz HTTP listener'ınız 80 portunda değilse `https` listener'ını kendiniz ekleyin.

Bir API token'ıyla bu, `config_write`'tan fazlasını ister. Otomatik sertifikalar bir host yolu (`storage_dir`) ve dışarıya giden bir uç nokta (`directory_url`) belirler; yalnızca port olarak verilen bir hedef ise trafiği bu makineye gönderir. İkisini de yalnızca bir sahip (owner) yapabilir ve bir sahibin API token'ı ancak `settings` kapsamını da taşıyorsa sahip sayılır; HTTPS için ayrıca `certificates` kapsamı gerekir. Panele sahip olarak giriş yaptığınızda token kapsamı söz konusu değildir. Bu kapsamları taşımayan bir token şu mesajlarla reddedilir (çıkış kodu 6):

- `certificates` yoksa: `this needs the Certificates permission`.
- `settings` yoksa: sahip mesajı. Otomatik sertifikalar `/acme/directory_url: only an owner may set host paths, sockets and outbound endpoints (site roots under /var/www, /srv or the panel's sites folder excepted)` mesajını, `--target 127.0.0.1:8080` ise `target 127.0.0.1:8080: only an owner may send traffic to this machine, link-local or cloud metadata addresses (...)` mesajını verir. Bir sahibin token'ında mesaj ``This API token belongs to an owner but lacks the `settings` scope: an owner's token acts as the owner only with `settings`; use one that has it, or sign in`` ile, sahip olmayan bir hesabın token'ında ``That needs an owner account: signed in, or an owner's API token with the `settings` scope`` ile biter.

`--canonical www` ya da `--canonical apex`, hangisini yazdığınızdan bağımsız olarak siteyi sunan adı seçer. `--canonical none` yalnızca yazılan adı kurar. Seçenek verilmezse zaten kurulu olan bir alan adı ana adını korur. `--status 301|302|307|308` yönlendirmelerin durum kodunu seçer. Aynı komutu yeniden çalıştırmak hiçbir şeyi değiştirmez: `nothing to change` yazar ve yeni bir sürüm kaydetmez. Başka bir hedefle çalıştırmak yalnızca alan adının nereye götürdüğünü değiştirir: route'larına sonradan koyduğunuz parola, adres listesi ya da önbellek ve bazı yolları için yaptığınız route'lar kalır. Komutun kurduğu ve artık kimsenin kullanmadığı bir upstream kaldırılır. `--dry-run` gerçek çalıştırmayla aynı denetimleri (doğrulama ve yetkiler dahil) yapar ve hiçbir şey kaydetmez; yani geçen bir deneme, gerçek çalıştırmada da geçer.

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Tarayıcı "çok fazla yönlendirme" diyor. | İki yönlendirme birbirine işaret ediyor ya da uygulamanız da yönlendirme yapıyor. Kanonik adresin sahibi olarak tek bir yeri seçin ve `curl -i` ile adım adım denetleyin. |
| Yönlendirme yanlış host'a gidiyor. | `to` yanlış yazılmış. Path içermeyen bir origin olmalıdır. |
| `permanent` ve `status` çelişiyor. | `permanent: true` ile birlikte `status` değerini `302` ya da `307` verdiniz. Birini kaldırın. |

## Sonraki adım

- [Yönlendirme](/tr/configure/routing/)
- [Güvenlik ayarları](/tr/configure/security/): HSTS tarayıcılara yalnızca HTTPS kullanmalarını söyler.
