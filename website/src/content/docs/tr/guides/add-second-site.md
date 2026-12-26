---
title: İkinci bir site ekleme
description: "Tek gateway'den birden çok site sunun: yeni bir host adı, yeni bir uygulama ve her isteğin doğru yere gittiğini nasıl denetleyeceğiniz."
---

Bu rehberde zaten bir site sunan bir gateway'e ikinci bir site eklersiniz. İki site de aynı portları (80 ve 443) kullanır. Gateway her isteğin host adını okur ve isteği doğru uygulamaya gönderir.

Şunlara ihtiyacınız var: çalışan bir siteye sahip bir gateway ([Siteyi HTTPS arkasına alma](/tr/guides/https-lets-encrypt/)), aynı sunucuyu gösteren ikinci bir alan adı (bu rehberde `shop.example.org`) ve kendi özel portunda (`127.0.0.1:9090`) çalışan ikinci uygulama. Burada geçen kelimeler: [route (rota), host ve upstream (isteklerin iletildiği arka uç grubu)](/tr/start/concepts/).

Sonunda `example.com` birinci uygulamaya, `shop.example.org` ikinciye gider; her birinin kendi sertifikası vardır.

## 1. DNS'i sunucuya yönlendirin

`shop.example.org` için, `example.com` ile aynı adrese sahip bir `A` kaydı oluşturun (IPv6 kullanıyorsanız `AAAA` kaydı da). Denetleyin: `dig +short shop.example.org`.

:::tip[Tek form ya da tek komut]
Panelle ya da terminal arayüzüyle iş neredeyse bitti. Panelde **Routes**, sonra **Add a domain** seçin ya da komutu kullanın (sunucuda root olarak ya da bir token ile); ardından [4. adımla](#4-her-siteyi-deneyin) devam edin:

```bash
sudo ployrix-gateway domain add shop.example.org --target 127.0.0.1:9090
```

Adım 2 ve 3 aynısını elle yapar; headless modda böyle yaparsınız.
:::

## 2. Bir upstream, bir route ve bir sertifika ekleyin

Mevcut `gateway.json` dosyanızı alın ve üç şey ekleyin: yeni bir upstream, iki yeni route (biri HTTP, biri HTTPS için) ve `acme` bölümüne yeni ad. Panel ve terminal modunda mevcut olanı şu komut yazar:

```bash
ployrix-gateway config export --output gateway.json
```

Bu rehberdeki iki site için tam sonuç şöyle:

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "upstreams": [
    {"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]},
    {"id": "shop", "tenant": "me", "targets": [{"address": "127.0.0.1:9090"}]}
  ],
  "routes": [
    {"id": "app-http", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"], "action": {"type": "redirect_https"}},
    {"id": "app", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["example.com", "www.example.com"],
     "action": {"type": "forward", "upstream": "app"}},
    {"id": "shop-http", "tenant": "me", "listeners": ["web"],
     "hosts": ["shop.example.org"], "action": {"type": "redirect_https"}},
    {"id": "shop", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["shop.example.org"],
     "action": {"type": "forward", "upstream": "shop"}}
  ],
  "acme": {
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [
      {"name": "site", "hosts": ["example.com", "www.example.com"]},
      {"name": "shop", "hosts": ["shop.example.org"]}
    ]
  }
}
```

Bu ne yapar:

- İki site de listener'ları (dinleyici) paylaşır. Gateway route'u istekteki host adına göre seçer.
- Her sitenin kendi upstream'i vardır; böylece birini ötekine dokunmadan ölçekleyebilir ya da yeniden başlatabilirsiniz.
- Her sitenin kendi sertifikası vardır (`site` ve `shop`). Bir sertifika `site` gibi birkaç adı kapsayabilir ya da tek bir adı.
- Route `id`'leri benzersiz olmalıdır. İkinci route için `app` adını yeniden kullanmak reddedilir.

Tek kullanıcıysanız her şey için tek bir `tenant` (kiracı) kullanmak sorun değildir. Tenant, route'ları gruplayan bir addır ve bir host tek bir tenant'a aittir.

## 3. Denetleyin ve uygulayın

```bash
ployrix-gateway --check-config gateway.json
```

Beklenen çıktı:

```text
gateway.json: ok (2 listeners, 4 routes, 2 upstreams, 0 certificates)
```

Uygulamak için `sudo systemctl reload ployrix-gateway` (headless mod) ya da `ployrix-gateway config apply gateway.json` (panel ya da terminal modu) kullanın. Gateway yeni sertifikayı alırken ilk site hizmet vermeye devam eder.

`config apply` tüm yapılandırmanın yerine dosyayı koyar: dışa aktarılanda olup dosyada olmayan her şey, diğer siteleriniz dahil, o anda gider. `ployrix-gateway config history` önceki sürümleri listeler, `ployrix-gateway config rollback <sürüm> --yes` birini geri getirir.

## 4. Her siteyi deneyin

`curl`'e hangi adresi kullanacağını söyleyerek DNS yayılmadan önce de deneyebilirsiniz:

```bash
curl -i --resolve shop.example.org:443:203.0.113.10 https://shop.example.org/
curl -i --resolve example.com:443:203.0.113.10 https://example.com/
```

`203.0.113.10` yerine sunucunuzun adresini yazın. Her komut doğru uygulamanın sayfasını döndürmelidir. Bir isteğin hangi route'a gideceğini göndermeden görmek için:

```bash
ployrix-gateway route explain shop.example.org /
```

## Tek host adı üzerinde birkaç site

Bir host adını path'e göre de bölebilirsiniz. Örneğin `example.com/shop` adresini mağaza uygulamasına gönderin. Route'a `"path_prefix": "/shop"` ekleyin. Birden çok route uyuyorsa en uzun path kazanır. Bkz. [Yönlendirme](/tr/configure/routing/).

## Bir siteyi kaldırma

**Add a domain** formunun ya da `domain add` komutunun kurduklarını tek komut kaldırır. Panel modunda da terminal modunda da çalışır; şu haliyle yalnızca ne yapacağını gösterir:

```bash
sudo ployrix-gateway domain remove shop.example.org --dry-run
```

`--dry-run` olmadan aynısını gösterir ve devam etmeden önce sorar. Sitenin route'ları, sertifikası ve siteyle birlikte gelen upstream gider. Kendi kurduğunuz route'lar ve upstream'ler kalır, bir sitenin dosyaları da silinmez. Öteki siteler hizmet vermeye devam eder. Komut sonunda siteyi geri getirecek sürümü de söyler.

`*.example.org` ya da `*` için bir route'unuz varsa bundan sonra `shop.example.org` adına o yanıt verir. Komut bu route'u söyler; site bazı ziyaretçilere kapalıysa, örneğin bir adres listesiyle ya da parolayla, bunu en başta söyler. Bu koruma siteyle birlikte gider.

Elle kurduğunuz bir site geldiği yoldan gider: route'larını, upstream'ini ve `acme.certificates` içindeki kaydını `gateway.json` dosyasından çıkarın ([2. adım](#2-bir-upstream-bir-route-ve-bir-sertifika-ekleyin)), sonra dosyayı [3. adımdaki](#3-denetleyin-ve-uygulayın) gibi denetleyip uygulayın.

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Yeni site için gateway'in `404 Not Found` sayfası geliyor. | Hiçbir route bu host adını listelemiyor ya da host yanlış yazılmış. `route explain` çalıştırın. |
| Tarayıcı yeni site için ilk sitenin sertifikasını gösteriyor. | Yeni ad için sertifika henüz verilmedi ya da DNS buraya işaret etmiyor. `ployrix-gateway certificate list` komutuna bakın. |
| `--check-config`, bir host'un başka bir tenant'a ait olduğunu söylüyor. | Başka bir tenant o host için zaten bir route tanımlamış. |
| Yalnızca yeni site için `502` ya da `503`. | İkinci uygulama o portta çalışmıyor. `curl http://127.0.0.1:9090/` ile deneyin. |

## Sonraki adım

- [İki arka ucu yük dengeleme](/tr/guides/load-balance/)
- [www ve HTTP yönlendirmesi](/tr/guides/redirects/)
