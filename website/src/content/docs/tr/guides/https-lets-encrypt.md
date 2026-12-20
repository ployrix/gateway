---
title: Bir siteyi HTTPS'in arkasına alın
description: "Gateway'in kendi aldığı ve yenilediği ücretsiz bir Let's Encrypt sertifikasıyla bir siteyi HTTPS üzerinden yayınlayın."
---

Bu rehberde `example.com` adlı bir siteyi HTTPS ile internete açarsınız. Gateway, Let's Encrypt'ten ücretsiz bir sertifika alır, süresi dolmadan yeniler, ziyaretçileri `http://` adresinden `https://` adresine yönlendirir ve trafiği uygulamanıza iletir.

Gateway'in kurulu olduğu bir sunucuya ([Sunucuya kurulum](/tr/guides/install-server/)), bir alan adına ve özel bir portu dinleyen bir uygulamaya ihtiyacınız var. Bu rehberde uygulama `127.0.0.1:8080` adresini dinliyor ve alan adı `example.com`. İkisini de kendinizinkilerle değiştirin. Yeni bir kelimeyle karşılaşırsanız [Kavramlar](/tr/start/concepts/) sayfasına bakın.

## Önce neler gerekir

1. **DNS.** `example.com` ve `www.example.com` kayıtları (tür `A`, IPv6 kullanıyorsanız `AAAA`) bu sunucunun genel adresini göstermelidir. Sertifika otoritesi bunu internet üzerinden denetler. Başka bir makineden kontrol edin: `dig +short example.com`.
2. **Portlar.** 80 ve 443. portlara internetten erişilebilmelidir. Yalnızca HTTPS istiyor olsanız bile 80. port gerekir: otorite doğrulama sınamasını oradan alır. Güvenlik duvarı kullanıyorsanız ikisine de izin verin (örneğin `sudo ufw allow 80/tcp` ve `sudo ufw allow 443/tcp`). Kurulum programı güvenlik duvarınıza asla dokunmaz.
3. Özel bir adreste **çalışan bir uygulama.** Deneyin: `curl -i http://127.0.0.1:8080/`.

## 1. Önce staging otoritesiyle deneyin

Let's Encrypt, bir ad için haftada yalnızca sınırlı sayıda sertifika verir. Hata yapıp çok kez yeniden denerseniz bir süre kendinizi kilitleyebilirsiniz. Denerken staging otoritesini kullanın: sınırları geniştir, ama verdiği sertifikalara tarayıcılar güvenmez. Her şey çalışınca 6. adımda gerçek otoriteye geçersiniz.

## 2. Yapılandırmayı yazın

Staging otoritesi için hazırlanmış eksiksiz bir `gateway.json`:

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
    "directory_url": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [{"name": "site", "hosts": ["example.com", "www.example.com"]}]
  }
}
```

Her parçanın görevi:

- İki listener (dinleyici): düz HTTP için 80. portta `web`, HTTPS için 443. portta `websecure`.
- `app` upstream'i (isteklerin iletildiği arka uç sunucu grubu) sizin uygulamanızdır.
- `to-https` route'u (rota) iki adınıza gelen her düz HTTP isteğini HTTPS'e yönlendirir. Otoritenin doğrulama sınamasını gateway kendisi yanıtlar, bu yüzden yönlendirme onun önüne geçmez.
- `site` route'u HTTPS isteklerini uygulamanıza iletir.
- `acme`, gateway'e `site` adlı ve iki ad için de geçerli bir sertifika almasını söyler. ACME, sertifika otoritelerinin sertifikaları otomatik vermek için kullandığı protokoldür. `agree_to_terms` değeri `true` olmalıdır: Let's Encrypt abone sözleşmesini kabul ettiğiniz anlamına gelir. `contact`, bir sorun olursa Let's Encrypt'in size yazabileceği adrestir. `storage_dir`, hesap anahtarının ve sertifikanın saklandığı yerdir.

`example.com`, `www.example.com`, `ops@example.com` ve hedef adresi kendinizinkilerle değiştirin.

Headless modda kurduysanız kurulum programı `/etc/ployrix-gateway/gateway.json` dosyasını `web` listener'ıyla zaten oluşturmuştur. Onu koruyun, `websecure` ve gerisini ekleyin.

## 3. Dosyayı denetleyin

```bash
ployrix-gateway --check-config gateway.json
```

Beklenen çıktı:

```text
gateway.json: ok (2 listeners, 2 routes, 1 upstreams, 0 certificates)
```

ACME sertifikaları henüz yok, bu yüzden sertifika sayısı `0`'dır. Bir sorun varsa bir yol yazdırılır, örneğin `routes[1].action.upstream: unknown upstream 'app'`.

## 4. Uygulayın

**Headless mod:**

```bash
sudo cp gateway.json /etc/ployrix-gateway/gateway.json
sudo systemctl reload ployrix-gateway
```

**Panel veya terminal modu:** CLI'yi kullanın ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/) sayfasına bakın):

```bash
ployrix-gateway config apply gateway.json --dry-run
ployrix-gateway config apply gateway.json
```

`--dry-run` biçimi nelerin değişeceğini gösterir, hiçbir şey uygulamaz. Terminal modundaki bir sunucuda belirteç olmadan `sudo ployrix-gateway config apply gateway.json` olduğu gibi çalışır.

Gateway sertifikayı isterken günlüğü izleyin:

```bash
sudo journalctl -u ployrix-gateway -f
```

## 5. Sonucu kontrol edin

Düz HTTP yönlendirmelidir:

```bash
curl -i http://example.com/
```

Beklenen çıktı (ilk satırlar):

```text
HTTP/1.1 308 Permanent Redirect
location: https://example.com/
```

Staging otoritesiyle `https://` tarayıcıda sertifika uyarısı gösterir ve `curl`, `-k` vermezseniz reddeder. Bu beklenen bir durumdur:

```bash
curl -ik https://example.com/
```

Sertifika listesine bakın. Panel veya terminal modunda:

```bash
ployrix-gateway certificate list
```

Her sertifikayı, kaynağını, durumunu, kalan gün sayısını ve varsa bir sorunu gösterir. Panel yoksa yönetim API'sine soketi üzerinden sorun:

```bash
sudo curl --unix-socket /run/ployrix-gateway/admin.sock \
  -H "Authorization: Bearer $(sudo cat /etc/ployrix-gateway/admin-token)" \
  http://localhost/certificates
```

## 6. Gerçek otoriteye geçin

Staging sertifikası çalışınca `directory_url` değerini `https://acme-v02.api.letsencrypt.org/directory` yapın ve yeniden uygulayın (4. adım). Gateway production dizininden hemen yeni bir sertifika sipariş eder ve yenisi alınana kadar staging sertifikasını sunmaya devam eder. O zamana kadar `certificate list` sertifikayı, alındığı dizinle birlikte `reorder pending` olarak gösterir. Tarayıcılar yenisine güvenir.

## Çalışmazsa

| Belirti | Olası neden | Ne yapmalı |
|---|---|---|
| Sertifika hiç görünmüyor ve durum `failing`. | DNS buraya işaret etmiyor ya da 80. port internetten kapalı. | `dig +short example.com` komutunu denetleyin ve 80. portu başka bir makineden deneyin. |
| 80 veya 443. port kullanımda. | Başka bir web sunucusu portu tutuyor. | `sudo ss -ltnp 'sport = :80'` kimin tuttuğunu gösterir. Onu durdurun. |
| `an https listener needs at least one certificate` | `https` listener'ı var ama `certificates` ya da `acme.certificates` yok. | `acme` bölümünü ekleyin. |
| Gerçek otoriteye geçince tarayıcı uyarı veriyor. | Sipariş başarısız olduğu için eski staging sertifikası sunulmaya devam ediyor. | Nedeni için sertifika listesine ve günlüğe bakın. |

Gateway başarısız bir siparişi 5 dakika sonra yeniden dener, sonra her seferinde daha uzun bekler; en çok 24 saat. Hemen yeniden denemek için: `ployrix-gateway certificate renew site` ya da yönetim API'sinde `POST /acme/renew/site`. Ayrıntılar [Sorun giderme](/tr/operate/troubleshooting/) sayfasında.

## Dosyasız: tek satır

Hızlı bir deneme için dosyayı atlayabilirsiniz:

```bash
sudo ployrix-gateway --proxy example.com=127.0.0.1:8080 --email ops@example.com --acme-staging
```

Gerçek otoriteyi kullanmak için `--acme-staging` bayrağını kaldırın. Bu bayrakların ürettiği belgeyi yazdırmak için `--print-config` ekleyin ve onu başlangıç dosyası olarak saklayın.

## Sonraki adım

- [İkinci bir site ekleme](/tr/guides/add-second-site/)
- [www ve HTTP'yi yönlendirme](/tr/guides/redirects/)
- [TLS ve ACME](/tr/configure/tls-acme/): joker sertifikalar ve kendi sertifikalarınız için.
