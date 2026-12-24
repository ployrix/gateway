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

Bu, bir dosyayı okuyan gateway içindir (headless mod ya da `--config` ile kendiniz başlattığınız gateway). Panel ve terminal modunda böyle bir dosya yoktur ve `config apply` tüm yapılandırmayı, panelin kendi route'ları dahil, değiştirir. Mevcut yapılandırmadan başlayın, bu rehberdeki parçaları ona ekleyin, sonra denetleyip uygulayın. Terminal modunda `sudo` kullanın; panel modunda komut bir API belirteci ister ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)):

```bash
ployrix-gateway config export --output gateway.json
# gateway.json dosyasını düzenleyin ve yukarıda gösterilen parçaları ekleyin
ployrix-gateway config validate gateway.json
ployrix-gateway config apply gateway.json --note "yönlendirmeler"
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

## Komut satırıyla

Panel ya da terminal modunda tek bir komut, HTTPS yönlendirmesi ve kanonik adla birlikte tüm takımı üretir; önce önizleme de yapabilirsiniz:

```bash
ployrix-gateway domain add example.com --upstream app --dry-run
ployrix-gateway domain add example.com --upstream app
```

Kurulum programının panel modunda, panel host adı vermeden kurduğu bir gateway'de yalnızca düz HTTP listener'ı vardır ve ACME ayarı yoktur. Bu yüzden `domain add` önce `the configuration has no HTTPS listener; add one (port 443) first`, sonra `certificates are not set up: configure ACME (Certificates) first, then add the domain` diyerek durur. İkisi de önkoşuldur ve bir kez yapılır:

1. 443 portunda bir `https` listener'ı.
2. Bir `acme` bölümü: sertifika otoritesinin `directory_url`, `agree_to_terms`, bir `contact` adresi ve bir `storage_dir` ([TLS ve ACME](/tr/configure/tls-acme/)). `https` listener'ı olan bir belge ancak en az bir sertifikayla geçerlidir; bu yüzden `acme` bölümünde bu sunucunun sunacağı bir ad için bir `certificates` kaydı bulunmalıdır. Bunu sonra ekleyeceğiniz alan adının kaydı yapın, örneğin `{"name": "example", "hosts": ["example.com", "www.example.com"]}`: `domain add example.com` bu kaydı kullanır ve eksik bir adı ona ekler; böylece hiçbir ad iki kez listelenmez. Adlar iki kayda bölünmüşse `domain add` durur ve kayıtları adlarıyla bildirir; önce onları tek bir kayıtta birleştirin.

Panelde Configuration bölümündeki Listeners ve Certificates sayfalarını kullanın. Listener ekleyen bir komut yoktur; komut satırında belgeyi düzenleyin:

```bash
ployrix-gateway config export --output gateway.json
# "listeners" listesine {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"} ekleyin
# ilk alan adınız için bir sertifika kaydı olan "acme" bölümünü ekleyin
ployrix-gateway config apply gateway.json --note "HTTPS listener ve ACME"
```

Bir API token'ıyla iki adım da `config_write`'tan fazlasını ister. `acme` bölümü bir host yolu (`storage_dir`) ve dışarıya giden bir uç nokta (`directory_url`) belirler; `--target 127.0.0.1:8080` ise trafiği bu makineye gönderir. İkisini de yalnızca bir sahip (owner) yapabilir ve bir sahibin API token'ı ancak `settings` kapsamını da taşıyorsa sahip sayılır; HTTPS için ayrıca `certificates` kapsamı gerekir. Panele sahip olarak giriş yaptığınızda token kapsamı söz konusu değildir. Bu kapsamları taşımayan bir token şu mesajlarla reddedilir (çıkış kodu 6):

- `certificates` yoksa: `domain add` (HTTPS varsayılandır) `this needs the Certificates permission` diyerek, `acme` bölümünü ekleyen ya da değiştiren bir belgenin `config apply` komutu ise ``changing `acme` needs the Certificates permission`` diyerek durur.
- `settings` yoksa: sahip mesajı. `acme` bölümü `/acme/directory_url: only an owner may set host paths, sockets and outbound endpoints (site roots under /var/www, /srv or the panel's sites folder excepted)` mesajını, `--target 127.0.0.1:8080` ise `target 127.0.0.1:8080: only an owner may send traffic to this machine, link-local or cloud metadata addresses (...)` mesajını verir. Bir sahibin token'ında mesaj ``This API token belongs to an owner but lacks the `settings` scope: an owner's token acts as the owner only with `settings`; use one that has it, or sign in`` ile, sahip olmayan bir hesabın token'ında ``That needs an owner account: signed in, or an owner's API token with the `settings` scope`` ile biter.

Kurulum programına bir panel host adı verirseniz ikisini de (443 listener'ını ve ACME ayarlarını) sizin için ekler. Host adı vermezseniz ikisini de eklemez. 80 ve 443 portları boş ve internetten erişilebilir olmalıdır.

Varsayılan kanonik ad `www`'dur. `--canonical apex`, `www`'yu yalın ada yönlendirir; `--canonical none` ikisini de olduğu gibi bırakır; `--status 301|302|307|308` HTTP'den HTTPS'e yönlendirmenin durum kodunu seçer. Aynı komutu yeniden çalıştırmak hiçbir şeyi değiştirmez: `nothing to change` yazar ve yeni bir sürüm kaydetmez. `--dry-run` gerçek çalıştırmayla aynı denetimleri (doğrulama ve yetkiler dahil) yapar ve hiçbir şey kaydetmez; yani geçen bir deneme, gerçek çalıştırmada da geçer.

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Tarayıcı "çok fazla yönlendirme" diyor. | İki yönlendirme birbirine işaret ediyor ya da uygulamanız da yönlendirme yapıyor. Kanonik adresin sahibi olarak tek bir yeri seçin ve `curl -i` ile adım adım denetleyin. |
| Yönlendirme yanlış host'a gidiyor. | `to` yanlış yazılmış. Path içermeyen bir origin olmalıdır. |
| `permanent` ve `status` çelişiyor. | `permanent: true` ile birlikte `status` değerini `302` ya da `307` verdiniz. Birini kaldırın. |

## Sonraki adım

- [Yönlendirme](/tr/configure/routing/)
- [Güvenlik ayarları](/tr/configure/security/): HSTS tarayıcılara yalnızca HTTPS kullanmalarını söyler.
