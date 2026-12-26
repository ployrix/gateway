---
title: Bir rotaya hız sınırı koyun
description: Bir istemcinin bir rotaya saniyede kaç istek gönderebileceğini sınırlayın ve engellenen istemcinin ne aldığını görün.
---

Bu rehberde bir API rotasını, bir istemci ortalama saniyede en fazla 5 istek gönderebilsin diye sınırlarsınız; kısa süreli patlamalarda 10 isteğe kadar izin verilir. Daha fazla gönderen istemci, hakkı yeniden dolana kadar `429 Too Many Requests` ile reddedilir.

Çalışan bir route'u (rota) olan bir gateway'e ihtiyacınız var. Hız sınırını API'ler, arama sayfaları, kayıt formları ve bir betiğin çok hızlı vurabileceği her yer için kullanın. Büyük saldırılara karşı güvenlik duvarının yerini tutmaz: uygulamanızı gürültü yapan tek bir istemciden korur.

## Nasıl çalışır

Gateway her istemci adresi için bir "kova" tutar. Kova en fazla `burst` jeton alır ve her `period_seconds` sürede `average` kadar yeni jeton kazanır. Her istek bir jeton harcar. Jeton kalmayınca gateway `429` yanıtı verir ve istek uygulamanıza hiç ulaşmaz. IPv6 istemcileri /64 ağlarına göre sayılır.

## 1. Yapılandırmayı yazın

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "routes": [{
    "id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["api.example.com"],
    "middlewares": {"rate_limit": {"average": 5, "burst": 10}},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Ne yapar: her istemci adresi aynı anda 10 istek gönderebilir (burst), sonra saniyede 5. Yalnızca `api` rotası sınırlanır. Diğer rotalara dokunulmaz. Belgedeki `listeners` (dinleyiciler), `upstreams` (isteklerin iletildiği arka uç sunucu grupları), `middlewares` (rotada çalışan denetimler) ve `tenant` (kiracı) anlamları için [Kavramlar](/tr/start/concepts/) sayfasına bakın.

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `average` | zorunlu | Dönem başına eklenen jeton. 1 ile 1.000.000 arası. |
| `burst` | zorunlu | Kovanın boyutu. 1 ile 1.000.000 arası. |
| `period_seconds` | `1` | Dönem. 1 ile 3.600 arası. "Dakikada 100" için `average: 100` ile `period_seconds: 60` kullanın. |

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

## 3. Deneyin

15 hızlı istek gönderin ve durum kodlarını yazdırın:

```bash
for i in $(seq 1 15); do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: api.example.com' http://localhost/; done; echo
```

Beklenen çıktı:

```text
200 200 200 200 200 200 200 200 200 200 429 429 429 429 429
```

İlk 10 istek geçer (burst), sonra kova boşalır. Bir saniye bekleyip yeniden deneyin: bazı istekler yine geçer. Engellenen istek, kısa bir metin sayfasıyla `429 Too Many Requests` yanıtını alır.

## Önemli: istemci adresi

Sınır, gateway'in gördüğü adresi sayar. İki durumda dikkatli olun:

- **Bir yük dengeleyicinin veya CDN'in arkasında** her istek dengeleyicinin adresinden gelir; bu yüzden tüm ziyaretçiler tek bir kovayı paylaşır ve birlikte engellenir. Dengeleyiciyi listener'ın (dinleyici) `trusted_proxies` alanına yazın; gateway böylece dengeleyicinin ilettiği adresi kullanır. Bkz. [Güvenlik ayarları](/tr/configure/security/#güvenilen-proxyler).
- **Aynı adresin arkasındaki ziyaretçiler** (bir ofis, bir mobil ağ) bir kovayı paylaşır. Onlara yetecek bir burst seçin.

## Diğer anahtarlar

Varsayılan olarak kova istemci adresine aittir (`"key": "ip"`). API kimlik doğrulaması olan bir rotada tüketici başına (`consumer`), API anahtarı başına (`api_key`) ya da belirteç sahibi başına (`subject`) sayabilirsiniz. Bu sınırlar `Retry-After`, `RateLimit-Policy` ve `RateLimit` başlıklarını da gönderir. Bkz. [API ve AI gateway](/tr/configure/api-ai/).

## Tüm gateway için sınırlar

Hız sınırı rota başınadır. Tüm gateway için bağlantıları, istek boyutlarını ve aşırı yükü sınırlamak için [Hız sınırları ve bağlantı sınırları](/tr/configure/limits/) sayfasına bakın.

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| Hiçbir şey engellenmiyor. | Eşleşen rota bu değil. `ployrix-gateway route explain api.example.com /` komutunu çalıştırın ve middleware'lere bakın. |
| Herkes aynı anda engelleniyor. | Gateway tüm ziyaretçiler için tek bir adres görüyor (öndeki bir vekil sunucu). `trusted_proxies` ayarlayın. |
| Sınırı değiştirdikten sonra sıfırlanmıyor. | Değiştirilen bir `rate_limit` ya da yeni bir rota boş kovalarla başlar. Değişmeyen bir sınır, uygulamalar arasında durumunu korur. |

## Sonraki adım

- [Giriş sayfasını koruma](/tr/guides/protect-login/)
- [Hız sınırları ve bağlantı sınırları](/tr/configure/limits/)
