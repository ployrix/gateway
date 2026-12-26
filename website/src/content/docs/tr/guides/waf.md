---
title: WAF'ı açın
description: Seçtiğiniz rotaları bir web uygulaması güvenlik duvarından geçirin; önce algılama modunda, sonra engelleme modunda.
---

Web uygulaması güvenlik duvarı (WAF) her isteği okur ve saldırıya benzeyenleri reddeder: SQL enjeksiyonu, betik enjeksiyonu, yol hileleri. Bu rehberde WAF'ı başlatır, bir route'u (rota) algılama (detect) modunda ondan geçirir (yalnızca kayıt tutar), bulduklarına bakar ve sonra engelleme (block) moduna geçersiniz.

Gateway kendisi hiçbir inceleme yapmaz. WAF, gateway'in yanında çalışan ayrı bir kapsayıcıdır; Coraza içinde OWASP Core Rule Set 4.25.2 çalıştırır. `waf` politikası olan bir route ondan geçer. Politikası olmayan route'lara dokunulmaz. Sunucuda Docker'a, çalışan bir route'a ve sabitlenmiş bir WAF imajına (`ployrix/waf:4.25.2-r1`) ihtiyacınız var. Bu, ikinci bir program gerektiren tek rehberdir: kapsayıcının dosyaları için [bağımsız kurulum rehberini](https://github.com/ployrix/gateway/blob/main/docs/STANDALONE.md) okuyun.

## Parçalar nasıl bağlanır

```text
client -> gateway -> WAF (127.0.0.1:18080) -> your application
```

Gateway korunan isteği WAF'a gönderir, WAF onu inceler ve route'un upstream'ine (isteklerin iletildiği arka uç sunucu) iletir. Yanıtlar aynı yoldan döner. WAF yalnızca `127.0.0.1` üzerinde dinler ve yalnızca gateway'den gelen bağlantılara hizmet verir.

## 1. WAF'ı başlatın

Deponun `deploy/waf/` klasöründeki dosyaları kullanın: Docker Compose için `compose.yaml`, systemd için `ployrix-gateway-waf.service`. İkisi de imajı kendi hesabıyla, salt okunur ve fazladan ayrıcalık olmadan çalıştırır. Panel modunda panel, WAF'ın yapılandırmasını belgenizden üretir ve sizin yerinize yükler. Paneli `--waf-admin-socket /run/ployrix-waf/admin.sock --waf-log /var/log/ployrix-waf/waf.log --waf-trusted-proxy 127.0.0.1` ile başlatın. Son seçenek zorunludur: WAF başka herkesin bağlantısını `421` ile reddeder.

## 2. WAF'ı belgeye ekleyin, algılama modunda

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:8080"}]}],
  "waf": {"address": "127.0.0.1:18080", "health_port": 18081},
  "routes": [{
    "id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
    "waf": {"mode": "detect"},
    "action": {"type": "forward", "upstream": "app"}
  }]
}
```

Ne yapar: üst düzeydeki `waf`, WAF'ın nerede olduğunu ve sağlık portunun hangisi olduğunu söyler. Route'un `waf` politikası onu bu route için açar. `detect` modunda WAF, engelleyeceği şeyleri kaydeder ve hiçbir şeyi engellemez.

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `waf.address` (üst düzey) | yok, zorunlu | WAF'ın dinlediği yer: `ip:port` veya `ad:port`. Asla bir Unix soketi değil. |
| `waf.health_port` | `8081` | Sağlık dinleyicisinin portu. |
| `waf.fail_mode` | `closed` | WAF kapalıyken: `closed`, engelleyen route'lar için `503` yanıtı verir; `open`, istekleri incelemeden uygulamaya gönderir. Algılama her zaman açık kalır (fail open). |
| `waf.check_interval_ms` | `5000` | Gateway'in sağlık portunu ne sıklıkla denetlediği. Art arda üç başarısız denetim kapalı sayılır. |
| route `waf.mode` | yok, zorunlu | `off` (dosyada kalır, inceleme yok), `detect` veya `block`. |
| route `waf.paranoia` | CRS varsayılanı | Engelleme kurallarının ne kadar sıkı olduğu, 1 ile 4 arası. Yüksek seviye daha çok şey bulur ve daha çok yanlış alarm verir. |
| route `waf.inbound_threshold` | `5` | Bir isteğin reddedildiği anomali puanı, 1 ile 100 arası. |
| route `waf.profile` | `none` | `wordpress`, WordPress ile çakıştığı bilinen kuralları kaldırır. |
| route `waf.exclusions` | yok | Meşru bir istek işaretlenirse bir yol için bir kuralı ya da değişkeni kaldırır. |

Dosyayı denetleyin ve uygulayın:

```bash
ployrix-gateway --check-config gateway.json
sudo systemctl reload ployrix-gateway
```

Bu, bir dosyayı okuyan gateway içindir (headless mod ya da `--config` ile kendiniz başlattığınız gateway). Panel ve terminal modunda böyle bir dosya yoktur ve `config apply` diğer siteleriniz dahil tüm yapılandırmayı değiştirir. Mevcut yapılandırmadan başlayın, bu rehberdeki parçaları ona ekleyin, sonra denetleyip uygulayın. Sunucunun kendisinde `sudo` kullanın; başka bir bilgisayardan komut bir API belirteci ister ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)):

```bash
ployrix-gateway config export --output running.json
# running.json dosyasını düzenleyin ve yukarıda gösterilen parçaları ekleyin
ployrix-gateway config validate running.json
ployrix-gateway config apply running.json --note "WAF"
```

`ployrix-gateway config history` önceki sürümleri listeler, `ployrix-gateway config rollback <sürüm> --yes` birini geri getirir.

## 3. Bulduklarına bakın

Açıkça kötü bir istek ve normal bir istek gönderin:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: example.com' "http://localhost/?q=1%20union%20select%20password%20from%20users"
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: example.com' http://localhost/
```

Algılama modunda ikisi de geçirilir. WAF'ın günlüğü `/var/log/ployrix-waf/waf.log`, eşleşen kuralları adlandırır. Panelde WAF olayları kural kimlikleri, yöntem ve sorgusuz yol ile listelenir. Algılama modunu gerçek trafikle birkaç gün çalıştırın. Kendi kullanıcılarınızın normal isteklerini işaretleyen kurallara bakın.

## 4. Yanlış alarmları kaldırın

Meşru bir isteği bir kural işaretliyorsa tüm güvenlik duvarını değil, yalnızca o kuralı o yerde kaldırın:

```json
"waf": {"mode": "detect", "exclusions": [
  {"rule_id": 942100, "path_prefix": "/search", "comment": "search box takes free text"}
]}
```

## 5. Engelleme moduna geçin

Olaylarda yalnızca gerçek saldırılar kalınca `"mode": "detect"` değerini `"mode": "block"` yapın ve yeniden uygulayın. Aynı kötü istek artık bir başvuru numarası taşıyan bir sayfayla `403` alır.

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| Korunan bir route'ta `503`. | WAF kapalı ve `fail_mode` `closed`. Kapsayıcıyı ve sağlık portunu denetleyin. |
| WAF'tan `421`. | Bağlantı gateway'in adresinden gelmedi. `--waf-trusted-proxy` ayarlayın. |
| Yapılandırmayı uygulama (apply) `503` ile reddediliyor. | WAF'ın yönetim soketi yanıt vermiyor ama sağlık portu veriyor; yani eski bir yapılandırmayla çalışıyor. Soketi ve izinlerini denetleyin. |
| Meşru istekler engelleniyor. | `detect` moduna dönün, günlükte kuralı bulun, bir istisna ekleyin. |

## Sonraki adım

- [Güvenlik ayarları](/tr/configure/security/)
- [Doctor](/tr/operate/doctor/)
