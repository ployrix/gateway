---
title: Giriş sayfasını koruma
description: Giriş sayfasında parola denemelerini giriş koruyucusuyla durdurun; yönetim alanının önüne bir parola istemi ya da adres izin listesi ekleyin.
---

Bu rehberde bir giriş sayfasını parola denemelerine karşı korursunuz. Binlerce parola deneyen bir betik birkaç denemeden sonra durdurulur ve geldiği adres bir süre reddedilir. İki basit ek katman da öğrenirsiniz: yönetim alanının önünde bir parola istemi ve oraya erişebilecek adreslerin listesi.

Uygulamanıza çalışan bir route (rota) ile bağlı bir gateway'e ihtiyacınız var. Örnekte WordPress benzeri bir site kullanılır, ama aynı ayarlar `POST` gönderen her giriş formuna uyar. Burada geçen kelime: [middleware (ara katman)](/tr/start/concepts/). Ayarlar [Güvenlik ayarları](/tr/configure/security/) sayfasındadır.

## 1. Yapılandırmayı yazın

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [
    {"id": "admin", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
     "path_prefix": "/admin",
     "middlewares": {
       "ip_allowlist": ["203.0.113.0/24"],
       "login_guard": {"paths": ["/admin/login"], "max_failures": 5, "window_seconds": 300, "ban_seconds": 900}
     },
     "action": {"type": "forward", "upstream": "app"}},
    {"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
     "middlewares": {
       "login_guard": {"paths": ["/login"], "max_failures": 5, "window_seconds": 300, "ban_seconds": 900}
     },
     "action": {"type": "forward", "upstream": "app"}}
  ]
}
```

Bu ne yapar:

- `admin` route'u `/admin` altındaki her şeyi karşılar. En uzun eşleşen path kazanır; bu yüzden `site` route'undan önceliklidir. Yalnızca `203.0.113.0/24` içindeki adresler girebilir; diğer herkes `403` alır. Bunu ofisinizin ya da VPN'inizin aralığıyla değiştirin.
- Her iki route'ta da giriş koruyucusu, giriş path'ine gelen `POST` isteklerini sayar. 5 dakika içinde 5'ten fazla deneme yapan bir istemci adresi 15 dakika boyunca `429 Too Many Requests` ile reddedilir.
- `site` route'undaki diğer her şeye dokunulmaz.

WordPress sitesi için path yerine hazır ayarı kullanın: `"login_guard": {"preset": "wordpress"}`. Bu ayar `/wp-login.php` adresini sayar ve reddedilen istemciyi `/xmlrpc.php` adresinden uzak tutar.

`max_failures` değerini dikkatli seçin. Path'e gelen her `POST` sayılır, başarılı da olsa başarısız da; çünkü gateway uygulamanızın ne karar verdiğini göremez. Beş deneme yanlış yazan kişiler için yeterlidir, bir betik için ise çok azdır.

## 2. Denetleyin ve uygulayın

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

## 3. Çalıştığını görün

Yedi yanlış giriş gönderin:

```bash
for i in $(seq 1 7); do curl -s -o /dev/null -w '%{http_code} ' -X POST -d 'u=a&p=b' -H 'Host: example.com' http://localhost/login; done; echo
```

Beklenen çıktı (önce uygulamanızın cevabı, sonra yasak):

```text
200 200 200 200 200 429 429
```

Yasaktan önceki durum kodları uygulamanızın verdiği cevaplardır (burada `200`; sizinki `302` ya da `401` olabilir). Sınıra ulaşan deneme hâlâ geçer, sonrakiler reddedilir. Reddedilen cevap, kalan süreyi saniye olarak veren `Retry-After` başlığını taşır.

## İsteğe bağlı: yönetim alanının önünde parola istemi

`admin` route'unun middleware'lerine `basic_auth` ekleyin. Hash, bir bcrypt hash'idir. Şu komutla üretebilirsiniz: `htpasswd -nbB admin 'your password' | cut -d: -f2`:

```json
"basic_auth": [{"username": "admin", "hash": "$2y$10$bYNACGKBox7nLfo5PzzQ..b4m0xkpPgcLSVY4No4Kj/897JcORwd."}]
```

Basic auth'u yalnızca HTTPS üzerinden kullanın. Yanlış parola, aynı route'taki giriş koruyucusu için başarısız deneme sayılır.

## Authelia ya da Authentik ile tek oturum açma (isteğe bağlı)

`forward_auth` ile gateway her isteği bir giriş servisine sorar. Servis sıradan bir upstream'dir. Giriş sayfasının da **`forward_auth` olmayan** kendi route'u olur:

```json
"upstreams": [
  {"id": "app", "tenant": "main", "targets": [{"address": "10.0.0.5:8080"}]},
  {"id": "authelia", "tenant": "main", "targets": [{"address": "10.0.0.6:9091"}]}
],
"routes": [
  {"id": "login", "tenant": "main", "listeners": ["websecure"], "hosts": ["auth.example.com"],
   "action": {"type": "forward", "upstream": "authelia"}},
  {"id": "app", "tenant": "main", "listeners": ["websecure"], "hosts": ["app.example.com"],
   "middlewares": {"forward_auth": {
     "upstream": "authelia", "path": "/api/authz/forward-auth",
     "response_headers": ["Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email"]}},
   "action": {"type": "forward", "upstream": "app"}}
]
```

Giriş yapmamış ziyaretçi `auth.example.com` adresine gönderilir ve giriş yaptıktan sonra geri döner. Uygulama, listelenen başlıkları alır, örneğin `Remote-User`. Ziyaretçinin bu adlarla gönderdiği başlıklar her zaman silinir.

**Authentik** için "Forward auth (single application)" modunda bir proxy provider oluşturun ve:

- `path` değerini `/outpost.goauthentik.io/auth/traefik` yapın, `X-authentik-username` ve `X-authentik-groups` gibi başlıkları listeleyin,
- korunan host'a, Authentik upstream'ine giden ve `forward_auth` içermeyen, `"path_prefix": "/outpost.goauthentik.io"` olan ikinci bir route ekleyin. Giriş işlemi bu adrese döner.

Servisi aynı makinede ya da özel bir ağda tutun veya upstream'ine [`https://` adresi](/tr/configure/upstreams/#uygulamaya-https-ile-bağlanma) verin. Servis çalışmıyorsa ziyaretçiler `503` alır, uygulamaya asla ulaşamaz.

## Gateway'in gerçek adresleri gördüğünden emin olun

Gateway'in önünde bir yük dengeleyici ya da CDN varsa tüm istemciler aynı görünür ve tek bir saldırgan herkesi yasaklatır. Listener'da (dinleyici) `trusted_proxies` ayarlayın. Bkz. [Güvenlik ayarları](/tr/configure/security/#güvenilen-proxyler).

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Hiç kimse reddedilmiyor. | `paths` içindeki path, formun gönderildiği path değil. Tarayıcının ağ sekmesinden denetleyin. Karşılaştırma çözülmüş (decoded) path üzerinden yapılır. |
| Gerçek kullanıcılar `429` alıyor. | `max_failures` çok küçük ya da tüm kullanıcılar tek adresi paylaşıyor (bir vekil sunucu). |
| `forward_auth` olan bir route `503` veriyor. | Giriş servisine ulaşılamıyor. Gateway'in günlüğü denediği adresi yazar. |
| `/admin` için herkes `403` alıyor. | `ip_allowlist` sizin adresinizi içermiyor. Gateway'in ne gördüğüne bakın: `curl -s https://ifconfig.me`. |

## Sonraki adım

- [WAF'ı açma](/tr/guides/waf/)
- [Bir route'a hız sınırı koyma](/tr/guides/rate-limit/)
