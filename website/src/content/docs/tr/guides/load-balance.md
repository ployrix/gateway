---
title: İki arka ucu yük dengeleme
description: Bir sitenin isteklerini uygulamanızın iki kopyası arasında paylaştırın ve çalışmayan kopyayı sağlık kontrolleriyle otomatik olarak devreden çıkarın.
---

Bu rehberde uygulamanızın iki kopyasını çalıştırır ve gateway'in istekleri aralarında paylaştırmasını sağlarsınız. Bir de sağlık kontrolü eklersiniz. Kopyalardan biri çalışmayı bırakınca gateway ona istek göndermeyi keser ve ziyaretçiler bunu fark etmez.

Çalışan bir siteye sahip bir gateway'e ve uygulamanızın iki kopyasına ihtiyacınız var; örneğin `10.0.0.5:8080` ve `10.0.0.6:8080` (kendi adreslerinizle değiştirin). Her kopyanın `/health` adresinde `200` ile cevap veren bir sayfası olmalı. Burada geçen kelimeler: [upstream (isteklerin iletildiği arka uç grubu), target (gruptaki tek bir arka uç) ve sağlık kontrolü](/tr/start/concepts/).

Sonunda hangi kopyanın sağlıklı olduğunu nasıl göreceğinizi ve bir kopyayı bakım için nasıl devreden çıkaracağınızı bilirsiniz.

## 1. Her kopyanın sağlık sayfasını deneyin

```bash
curl -i http://10.0.0.5:8080/health
curl -i http://10.0.0.6:8080/health
```

İkisi de başarılı bir durum koduyla (`200`) cevap vermelidir. Gateway `2xx` ve `3xx` kodlarını sağlıklı sayar. Giriş isteyen ya da `404` dönen bir sayfa kopyanın ölü görünmesine yol açar.

## 2. Yapılandırmayı yazın

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{
    "id": "app", "tenant": "me",
    "targets": [{"address": "10.0.0.5:8080"}, {"address": "10.0.0.6:8080"}],
    "balancing": "least_connections",
    "health_check": {"path": "/health", "interval_ms": 5000, "timeout_ms": 2000,
                     "healthy_threshold": 1, "unhealthy_threshold": 2}
  }],
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Bu ne yapar:

- İki target trafiği paylaşır. `least_connections` ile yeni bir istek, o anda en az isteği işleyen kopyaya gider. (Varsayılan `round_robin` ise sırayla dağıtır ve yavaş ya da hata veren kopyadan kaçınır.)
- Gateway her 5 saniyede her kopyaya `GET /health` sorar ve en fazla 2 saniye bekler. Art arda 2 başarısızlıktan sonra kopya devreden çıkar. 1 başarıdan sonra geri döner.
- Bunun yanında, hiçbir ayar gerekmeden, art arda 5 gerçek isteği karşılayamayan bir kopya (örneğin bağlantı reddedilirse) sağlık kontrolü ne derse desin 30 saniye dışarıda bırakılır. Geriye kalan son kopya bu yolla asla dışarıda bırakılmaz.
- Bir kopya daha güçlüyse target'ına `"weight": 2` ekleyin. O zaman yaklaşık iki kat istek alır.

## 3. Denetleyin ve uygulayın

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

Bu, bir dosyayı okuyan gateway içindir (headless mod ya da `--config` ile kendiniz başlattığınız gateway). Panel ve terminal modunda böyle bir dosya yoktur ve `config apply` diğer siteleriniz dahil tüm yapılandırmayı değiştirir. Mevcut yapılandırmadan başlayın, bu rehberdeki parçaları ona ekleyin, sonra denetleyip uygulayın. Sunucunun kendisinde `sudo` kullanın; başka bir bilgisayardan komut bir API belirteci ister ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# running.json dosyasını düzenleyin ve yukarıda gösterilen parçaları ekleyin
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "iki kopya"
```

`ployrix-gateway config history` önceki sürümleri listeler, `ployrix-gateway config rollback <sürüm> --yes` birini geri getirir.

## 4. Durumu görün

```bash
ployrix-gateway upstream list
```

Bu komut her upstream'in her target'ını, sağlık durumunu ve verdiği cevapları sınıflara göre gruplayarak yazar. Yönetim API'sini gerektirir (panel ya da terminal modu). Gateway'in yönetim API'sinde aynı veri `GET /upstreams/app` adresindedir. Terminal arayüzünde Upstreams ekranıdır (`3` tuşu).

## 5. Bir arıza deneyin

Kopyalardan birini durdurun ve birkaç istek gönderin:

```bash
for i in $(seq 1 10); do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: example.com' http://localhost/; done
```

Başta gateway durdurulan kopyayı yine seçebilir. Ona bağlanamaz; hiçbir şey gönderilmediği için istek diğer kopyaya gider. Yaklaşık 10 saniye içinde sağlık kontrolü durdurulan kopyayı sağlıksız işaretler ve tüm istekler diğerine gider. Beklenen çıktı: on kez `200`.

Durdurduğunuz kopyayı yeniden başlattığınızda, bir sonraki başarılı kontrolden sonra trafik almaya başlar.

## Bir kopyayı bilerek devreden çıkarma

Tek bir kopyayı hiçbir istek başarısız olmadan güncellemek için:

1. Target'ını `gateway.json` dosyasından çıkarın (ya da `/health` sayfasını başarısız yapın).
2. Dosyayı uygulayın. Gateway yeni istekleri diğer kopyaya gönderir.
3. Kopyayı güncelleyin, sonra geri ekleyin.

## Tüm kopyalar çalışmıyorsa

Ziyaretçiler `503` (kullanılabilir target yok) ya da `502` alır. Bunun yerine kullanılacak bir `fallback` upstream tanımlayın (örneğin "birazdan döneceğiz" diyen bir sayfa):

```json
{"id": "app", "tenant": "me", "targets": [{"address": "10.0.0.5:8080"}], "fallback": "sorry"}
```

Fallback, aynı tenant'a (kiracı) ait bir upstream olmalı ve kendi fallback'i bulunmamalıdır.

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Uygulamadan hemen sonra her istek `503` alıyor. | Sağlık yolu hata döndürüyor. Yeni bir target ancak kontrolleri geçtikten sonra trafik alır. Yolu `curl` ile deneyin. |
| Tüm istekler tek kopyaya gidiyor. | Diğer kopya sağlıksız. `upstream list` çıktısına bakın. |
| İstekler kopya değiştirince ziyaretçiler girişini kaybediyor. | Uygulama oturumları bellekte tutuyor. Her ziyaretçiyi tek kopyada tutmak için upstream'e `"sticky": {}` ekleyin ya da oturumları paylaşın. |

## Sonraki adım

- [Upstream'ler ve yük dengeleme](/tr/configure/upstreams/): yeniden denemeler, zaman aşımları ve yansıtma.
- [Sorun giderme](/tr/operate/troubleshooting/)
