---
title: TLS ve ACME
description: HTTPS'i kendi sertifikalarınızla ya da bir ACME otoritesinden otomatik alınan sertifikalarla sunun; DNS-01 ve joker sertifikalar dahil. Seçenekler, varsayılanlar ve sık yapılan hatalar.
---

HTTPS, her site adı için bir sertifika gerektirir. Gateway ona verdiğiniz sertifika dosyalarını kullanabilir ya da Let's Encrypt gibi bir ACME sertifika otoritesinden sertifikaları kendisi alıp yenileyebilir.

Bir sitede HTTPS istediğinizde, bir sertifikanın süresi dolmak üzereyken ya da bir joker sertifikaya (`*.example.com`) ihtiyaç duyduğunuzda bu sayfayı okuyun. Sonunda bir sertifika almanın iki yolunu, her birinin neye ihtiyaç duyduğunu ve gateway'in ne yaptığını nasıl göreceğinizi bilirsiniz. Sık karşılaşılan durumun kısa anlatımı için bkz. [Bir siteyi HTTPS'in arkasına alın](/tr/guides/https-lets-encrypt/).

Burada kullanılan ve [Kavramlar](/tr/start/concepts/#sertifika-sni-ve-tls) sayfasında açıklanan kelimeler: sertifika, SNI, ACME, HTTP-01, DNS-01.

Bir `https` listener'ı TLS'i sonlandırır. Sertifika SNI adına göre seçilir. Herhangi bir `https` listener'ı varsa `certificates` ya da `acme.certificates` içinde en az bir sertifika bulunmalıdır. Yoksa belge reddedilir: `an https listener needs at least one certificate`.

## Kendi sertifikalarınız

Sertifika satın alıyorsanız, kendi otoritenizi çalıştırıyorsanız ya da yenilemeyi başka bir araç yapıyorsa bunu kullanın.

```json
"certificates": [{
  "name": "site",
  "hosts": ["example.com", "www.example.com"],
  "cert_path": "/etc/ployrix-gateway/tls/site.pem",
  "key_path": "/etc/ployrix-gateway/tls/site.key"
}]
```

| Alan | Varsayılan | Anlamı | Kötü ayarlanırsa |
|---|---|---|---|
| `name` | yok, zorunlu | Bu sertifika için bir ad. | Aynı ad ikinci kez reddedilir. |
| `hosts` | yok, zorunlu | Sunduğu host adları (`*.` joker adlarına izin verilir). | Sertifikanın kapsamadığı bir host reddedilir. |
| `cert_path` | yok, zorunlu | PEM dosyasının mutlak yolu: önce sertifika, sonra ara sertifikalar. | Eksik bir ara sertifika bazı istemcilerin başarısız olmasına yol açar. |
| `key_path` | yok, zorunlu | PEM özel anahtarının mutlak yolu. | Sertifikayla eşleşmeyen bir anahtar reddedilir. |
| `default` | `false` | `true`: SNI'si hiçbir şeyle eşleşmeyen ya da SNI göndermeyen el sıkışmalarına cevap verir. En fazla bir sertifika varsayılan olabilir. | İki varsayılan reddedilir. |

- Yollar mutlak olmalıdır.
- Gateway sertifikanın listelenen her host için geçerli olduğunu ve anahtarın ona ait olduğunu denetler.
- Anahtar dosyasının modunu `0600` yapın. Grubun ya da başkalarının okuyabildiği bir anahtar bir uyarıyla yüklenir. Anahtar, gateway'i çalıştıran hesap tarafından okunabilmelidir.
- Dosyaları uygulamadan önce denetleyin: `ployrix-gateway --check-config gateway.json`, belgenin adını verdiği her sertifika dosyasını yükler.

Başka bir aracın yenilediği dosyalar yeniden yükleme gerekmeden alınır. Gateway dosyalara her `certificate_watch_interval_ms` sürede bakar (varsayılan `10000`; `0` kapatır). Yüklenemeyen bir çift reddedilir ve eski sertifika hizmet vermeye devam eder. Gateway'in asla yarım bir dosya okumaması için yeni dosyaları, eksiksiz bir dosyayı eskisinin üzerine yeniden adlandırarak yazın.

## Otomatik sertifikalar (HTTP-01)

Herkese açık bir site için olağan seçim budur. Gerekenler:

1. Her ad için bu sunucuyu gösteren DNS kayıtları.
2. İnternetten 80. porttan erişilebilen bir `http` listener'ı. Otorite oradan bir dosya alır.
3. Genellikle 443. portta bir `https` listener'ı.

Eksiksiz bir örnek:

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [
    {"id": "to-https", "tenant": "me", "listeners": ["web"],
     "hosts": ["example.com", "www.example.com"], "action": {"type": "redirect_https"}},
    {"id": "site", "tenant": "me", "listeners": ["websecure"],
     "hosts": ["example.com", "www.example.com"],
     "action": {"type": "forward", "upstream": "app"}}
  ],
  "acme": {
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [{"name": "site", "hosts": ["example.com", "www.example.com"]}]
  }
}
```

Bu ne yapar: 80. port ziyaretçileri HTTPS'e gönderir; otoritenin doğrulama isteği hariç, ona gateway kendisi cevap verir. 443. port siteyi `example.com` ve `www.example.com` için bir sertifikayla sunar. Gateway bu sertifikayı başlarken Let's Encrypt'ten ister, `storage_dir` içinde saklar ve süresi dolmadan yeniler.

| `acme` alanı | Varsayılan | Anlamı | Kötü ayarlanırsa |
|---|---|---|---|
| `directory_url` | yok, zorunlu | Otoritenin dizin adresi (`https://`). | Yanlış bir adres hiçbir zaman sertifika verilmemesi demektir. |
| `agree_to_terms` | yok, zorunlu | `true` olmalı: otoritenin hizmet koşullarını kabul edersiniz. | `false` reddedilir. |
| `contact` | yok | Otoritenin yazabileceği `mailto:` adresleri (süre dolma uyarıları). | Olmazsa uyarı almazsınız. |
| `storage_dir` | yok, zorunlu | Hesap anahtarı ve sertifikalar için mutlak klasör. Yalnızca sahibinin erişebileceği izinlerle oluşturulur. | Gateway'in yazamadığı bir klasör her siparişi başarısız kılar. |
| `renew_before_days` | `30` | Sertifikanın süresi bu kadar gün içinde doluyorsa yeniler. Ömrü bunun iki katından kısa olan sertifika, ömrünün yarısında yenilenir. | Çok küçük bir sayı bir hataya tepki vermek için zaman bırakmaz. |
| `ca_bundle` | sistem kökleri | Otoritenin kendi HTTPS'i için güvenilecek köklerin PEM dosyası (özel bir otorite). | |
| `certificates[].name` | yok, zorunlu | Sertifika için bir ad. | |
| `certificates[].hosts` | yok, zorunlu | İçine konacak adlar. | Bu sunucuyu göstermeyen bir ad doğrulamada başarısız olur. |
| `certificates[].challenge` | `http-01` | `http-01`, `tls-alpn-01` ya da `dns-01`. | Joker bir ad `dns-01` dışındakilerle reddedilir. |

Başarısız bir sipariş mevcut sertifikanın hizmet vermesine dokunmaz, `GET /certificates` içinde `failing` bildirir ve 5 dakika sonra yeniden dener; sonra bekleme süresini 24 saate kadar ikiye katlar. Hemen yeniden denemek için yönetim API'sinde `POST /acme/renew/<name>` ya da panel veya terminal modunda `ployrix-gateway certificate renew <name>` kullanın.

### Risksiz deneyin: deneme (staging) otoritesi

Let's Encrypt kaç sertifika verdiğini sınırlar. Yalnızca denerken `directory_url` olarak deneme dizinini kullanın: `https://acme-staging-v02.api.letsencrypt.org/directory`. Bu sertifikalara tarayıcılar güvenmez, ama tüm yol denenebilir. Hızlı mod bayraklarıyla `--acme-staging` kullanın, çalışınca da kaldırın.

Sonrasında gerçek sertifikalar için `directory_url` değerini `https://acme-v02.api.letsencrypt.org/directory` yapıp belgeyi uygulayın. Gateway her sertifikayı hemen yeniden ister ve yenisi gelene kadar eskisini sunar. `--staging` ile verilen bir `domain add` komutundan sonra bunun yolu şudur: `ployrix-gateway config export --output gateway.json`, yalnızca bu değişiklik, sonra `ployrix-gateway config apply gateway.json`. Panelde aynı ayar **Certificates**, **Managed (ACME)**, **Edit settings** altındadır.

### Neler olduğunu görün

Yönetim API'sine erişilebilen bir gateway'de (kurulum programının düzeninde bu bir sokettir):

```bash
sudo curl --unix-socket /run/ployrix-gateway/admin.sock \
  -H "Authorization: Bearer $(sudo cat /etc/ployrix-gateway/admin-token)" \
  http://localhost/certificates
```

Cevap her sertifikayı kaynağıyla (dosya ya da ACME), durumuyla, kalan gün sayısıyla, host adlarıyla ve varsa sorunla birlikte listeler. Panel ya da terminal modunda `ployrix-gateway certificate list` kullanın.

### Özel bir otorite

`acme.ca_bundle`, otoritenin kendi HTTPS uç noktası için güvenilecek köklerin PEM dosyasının mutlak yoludur. Hızlı mod: `--acme-ca <url>` ve `--acme-ca-bundle <pem>`.

## 80. port olmadan: TLS-ALPN-01

Bazı sağlayıcılar 80. portu engeller, bazı sunucularda da açılmaması gerekir. `"challenge": "tls-alpn-01"` ile otorite adı bunun yerine 443. porttaki bir TLS el sıkışmasında denetler:

```json
"certificates": [{"name": "site", "hosts": ["example.com"], "challenge": "tls-alpn-01"}]
```

İnternetten 443. portta erişilebilen bir `https` listener'ı (ya da `tcp` listener'ı) gerekir. `http` listener'ı gerekmez.

- Gateway'in önündeki CDN ya da yük dengeleyici TLS'i olduğu gibi geçirmelidir. TLS'i kendisi sonlandıran biri denetimi gateway'in yerine cevaplar ve sipariş başarısız olur.
- Joker adlarla çalışmaz: `dns-01` kullanın.
- Aynı adlara birden çok gateway hizmet veriyorsa `http-01` ya da `dns-01` kullanın. Düğümler birbirine yalnızca HTTP-01 denetimlerini iletir; bu yüzden gateway `tls-alpn-01` ile `cluster.challenge_peers` ayarını birlikte kabul etmez.

## Joker adlar ve DNS-01

Joker adlar `"challenge": "dns-01"` gerektirir. Gateway `_acme-challenge` TXT kayıtlarını bir DNS sağlayıcısının API'si üzerinden kendisi yayımlar:

```json
"acme": {
  "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
  "agree_to_terms": true,
  "storage_dir": "/var/lib/ployrix-gateway/acme",
  "dns_provider": {"provider": "cloudflare", "api_token_file": "/etc/ployrix-gateway/cloudflare.token"},
  "certificates": [{"name": "site", "hosts": ["example.com", "*.example.com"], "challenge": "dns-01"}]
}
```

Bu ne yapar: `example.com` adını denetlediğinizi kanıtlamak için gateway Cloudflare'in API'si üzerinden bir TXT kaydı ekler, otoritenin onu okumasını bekler ve kaldırır. Belirteç dosyası kimlik bilgilerini tutar. Her çağrıda okunur ve asla günlüğe yazılmaz. Modunu `0600` yapın.

Desteklenen `provider` değerleri: `cloudflare`, `digitalocean`, `hetzner`, `desec`, `gandi`, `vultr`, `linode`, `porkbun`, `hostinger` ve `route53`; diğer hepsi için [`rfc2136` ve `acme_dns`](#başka-bir-dns-sağlayıcısı). Kimlik bilgileri sağlayıcıya göre değişir (bir API belirteci ya da `porkbun` ve `route53` için `ID:SECRET`). Her sağlayıcının izinlerini gösteren tablo [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#dnsprovider-acmedns_provider) dosyasındadır. Belirtece yalnızca bu bölgenin DNS kayıtlarını düzenleme hakkı verin.

### Başka bir DNS sağlayıcısı

**Ad sunucusunu siz çalıştırıyorsanız** (BIND, Knot, PowerDNS): gateway ona imzalı güncellemeler gönderir.

```json
"dns_provider": {"provider": "rfc2136", "server": "ns1.example.com", "api_token_file": "/etc/ployrix-gateway/acme.key"}
```

Anahtar dosyasını `tsig-keygen -a hmac-sha256 acme-key` yazar. BIND'de anahtara yalnızca doğrulama kayıtlarını değiştirme izni verin:

```
key "acme-key" { algorithm hmac-sha256; secret "…"; };
zone "example.com" {
  type primary;
  file "example.com.zone";
  update-policy { grant acme-key name _acme-challenge.example.com. TXT; };
};
```

**Sağlayıcınızın API'si yoksa**: bir [acme-dns](https://github.com/joohoi/acme-dns) sunucusu çalıştırın ya da güvendiğiniz birini kullanın ve doğrulama adını bir kez oraya yönlendirin.

1. Kaydolun ve yanıtı saklayın: `curl -X POST https://auth.example.org/register > /etc/ployrix-gateway/acme-dns.json`
2. DNS sağlayıcınızda `_acme-challenge.example.com` adını o dosyadaki `fulldomain` değerine giden bir CNAME yapın.
3. Sağlayıcıyı ayarlayın:

```json
"dns_provider": {"provider": "acme_dns", "api_url": "https://auth.example.org", "api_token_file": "/etc/ployrix-gateway/acme-dns.json"}
```

Birden çok alan adı için her birine ayrı kaydolun ve yanıtları tek bir nesnede toplayın: `{"example.com": {…}, "example.org": {…}}`.

**Bütün doğrulamalar için tek bölge**: `_acme-challenge.example.com` bir CNAME ise gateway kaydı onun gösterdiği yere koyar; bu her sağlayıcıda böyledir. Belirtecin o zaman yalnızca o tek bölgede yetkisi olması yeter. Joker kayıt içermeyen bir bölge kullanın: joker kaydın yanında yeni bir kayıt, adlarınızdan birini jokerin dışına çıkarabilir; gateway oraya yazmayı reddeder.

### Kanca

Bir sağlayıcı yerine, kayıtları yayımlayan bir HTTP uç noktası olan `dns_hook` verebilirsiniz (`POST <endpoint>/present` ve `/cleanup`). `dns_hook` ile `dns_provider` arasından birini kullanın, ikisini birden değil.

:::note
Sağlayıcı entegrasyonları her API'nin küçük bir benzerine karşı, Cloudflare ayrıca eksiksiz bir sertifika verme işlemiyle test edilmiştir. Her canlı servise karşı test edilmemiştir.
:::

## Birkaç gateway

Birkaç gateway aynı adları sunuyorsa diğer düğümlerin HTTP listener adreslerini `cluster.challenge_peers` içinde listeleyin. Bu düğümün bilmediği bir doğrulama isteği onlara sorulur. Bkz. [Düğümler](/tr/manage/nodes/).

## Sık karşılaşılan sorunlar

| Belirti | Olası neden | Bakın |
|---|---|---|
| Tarayıcı sertifikanın geçersiz olduğunu söylüyor. | Deneme otoritesi kullanılıyor ya da sertifika adı listelemiyor. | `directory_url` ve `hosts` değerlerini denetleyin. |
| Hiçbir zaman sertifika verilmiyor. | 80. port kapalı ya da DNS bu sunucuyu göstermiyor. | [Sorun giderme](/tr/operate/troubleshooting/#https-ve-sertifikalar) |
| `an https listener needs at least one certificate` | Bir `https` listener'ı var, sertifika yok. | `certificates` ya da `acme.certificates` ekleyin. |
