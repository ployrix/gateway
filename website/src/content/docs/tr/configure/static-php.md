---
title: Statik siteler ve PHP
description: Diskteki dosyaları sunun ve PHP'yi PHP-FPM üzerinden çalıştırın; her seçenek, varsayılanı ve neyin ters gidebileceğiyle.
---

Gateway bir siteyi arkasında hiçbir arka uç programı olmadan kendisi sunabilir: HTML, CSS, JavaScript ve resimlerden oluşan bir klasör (statik site) ya da WordPress gibi bir PHP uygulaması. Bu sayfa ikisini de anlatır.

Bir belge sitesi, tek sayfalık bir uygulama ya da var olan bir PHP sitesi için kullanın. Sonunda bir klasördeki dosyaları sunan bir rotanız olur ve bir dosyanın var olduğu halde neden `404` cevabı verebileceğini bilirsiniz. Kısa bir anlatım için bkz. [Statik dosya sunma](/tr/guides/static-files/).

## Statik site

Statik site, eylemi `static` olan bir rotadır.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "routes": [{
    "id": "docs", "tenant": "me", "listeners": ["web"], "hosts": ["docs.example.com"],
    "action": {"type": "static", "root": "/srv/docs", "fallback": "/index.html",
               "cache_control": "public, max-age=300"}
  }]
}
```

Bu ne yapar: `docs.example.com/guide/start.html` isteği `/srv/docs/guide/start.html` dosyasını döndürür. `/` isteği `/srv/docs/index.html` dosyasını döndürür. Dosyası olmayan bir path, 200 durum koduyla `/index.html` döndürür (böylece tek sayfalık bir uygulama yönlendirmeyi tarayıcının içinde yapabilir). Her dosya `Cache-Control: public, max-age=300` ile gönderilir, böylece tarayıcılar onu beş dakika saklar.

| Alan | Varsayılan | Anlamı | Kötü ayarlanırsa |
|---|---|---|---|
| `root` | yok, zorunlu | Klasörün mutlak yolu. | Göreli bir yol reddedilir. Gateway'in okuyamadığı bir klasör her dosya için `404` cevabı verir. |
| `index` | `["index.html"]` | Bir klasör için sırayla denenen dosyalar. | |
| `fallback` | yok | Hiçbir şey eşleşmediğinde 200 durum koduyla sunulan dosya (tek sayfalık uygulamalar). Olmazsa bulunamayan bir dosya `404` olur. | Fallback varken bir bağlantıdaki yazım hatası `404` yerine ana sayfayı gösterir. |
| `cache_control` | yok | Her dosyayla gönderilen `Cache-Control` başlığı. | Değişen dosyalarda uzun bir `max-age`, ziyaretçilerin eski dosyaları görmesine yol açar. |

İstekteki path `root` ile birleştirilir: `/guide/start.html` isteği `<root>/guide/start.html` dosyasıdır. Ayrıca çıkarılacak bir "önek" yoktur. Bir siteyi `/docs` altında istiyorsanız dosyaları kök klasörün `docs` alt klasörüne koyun.

`root` bir bağlantı olabilir ya da yolunda bir bağlantı bulunabilir; dağıtım araçlarının `current` bağlantısı gibi (`/srv/site/current/public`). Bağlantıyı değiştirdiğinizde yeni sürüm, yeniden yükleme gerekmeden bir saniye içinde sunulur. Bağlantı root'a ya da gösterdiği klasörün sahibi olan hesaba ait olmalıdır. Değilse her dosya `404` verir ve nedeni günlükte yazar.

### Asla sunulamayanlar

`root` dışındaki hiçbir şeye ulaşılamaz. Ne `..` ne de sembolik bir bağlantı onun dışına çıkabilir. Gizli dosyalar (`.` ile başlayan bir path parçası) `/.well-known/` dışında asla sunulmaz. Kaynak dosyalar, anahtarlar, veritabanları, yedekler, günlükler ve ortam dosyaları da asla sunulmaz. Bunlar `404` cevabı verir.

Bir dosya var ama `404` alıyorsanız sırasıyla şunlara bakın: dosya adı nokta ile başlamıyor, uzantısı engellenen türlerden biri değil ve gateway'in hesabı dosyayı ve üstündeki her klasörü okuyabiliyor.

### Gateway'i kim çalıştırır

Kurulum programıyla gateway `ployrix-gateway` sistem hesabıyla çalışır. Bu hesap `root` klasörünü okuyabilmelidir:

```bash
sudo -u ployrix-gateway ls /srv/docs
```

Bu komut `Permission denied` yazarsa klasörün sahibini ya da izinlerini değiştirin.

Panel ya da terminal modu varsa bu size söylenir. Bir klasörden site planladığınızda (`domain add`, `app setup` ya da sihirbazlar) gateway önce klasöre bakar. Klasör yoksa, açılamıyorsa, başlangıç sayfası yoksa ya da içinde statik bir sitenin çalıştırmadığı PHP varsa plan bunu yazar. `ployrix-gateway status`, kullanımda olup açılamayan klasörleri listeler.

### `/home` altındaki siteler

Panel ya da terminal modu varsa sitenin dosyalarını `/srv` ya da `/var/www` altına koyun. `/home` altındaki bir klasör orada reddedilir (`is a protected location`) ve bunu değiştiren bir ayar yoktur.

Headless modda `/home` altında bir site olabilir, ama kurulum programının systemd birimi gateway'i ev klasörlerinin dışında tutar. Bir ek yapılandırma dosyasıyla (drop-in) okumasına izin verin: `sudo systemctl edit ployrix-gateway` komutunu çalıştırın, şu satırları ekleyin ve servisi yeniden başlatın.

```ini
[Service]
ProtectHome=read-only
```

Gateway'in hesabı ayrıca yoldaki her klasöre girebilmelidir.

## PHP sitesi

PHP asla gateway'in içinde çalışmaz. `.php` dosyaları, FastCGI konuşan ayrı bir program olan PHP-FPM'de çalışır ve gateway isteği ona aktarır. PHP-FPM'in kurulu ve çalışıyor olması gerekir.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "routes": [{
    "id": "blog", "tenant": "me", "listeners": ["web"], "hosts": ["blog.example.com"],
    "action": {"type": "php", "root": "/srv/blog", "fpm": "unix:/run/php/fpm.sock",
               "front_controller": "/index.php", "no_php_under": ["/wp-content/uploads"]}
  }]
}
```

Bu ne yapar: var olan bir `.php` dosyası PHP-FPM'de çalışır. Var olan diğer dosyalar statik dosya olarak sunulur. Dosyası olmayan her şeyi `/index.php` karşılar (WordPress ve Laravel böyle çalışır). `/wp-content/uploads` altındaki PHP dosyaları asla çalışmaz; böylece yüklenen bir betik çalıştırılamaz.

| Alan | Varsayılan | Anlamı |
|---|---|---|
| `root` | yok, zorunlu | Sitenin mutlak yolu. |
| `fpm` | yok, zorunlu | PHP-FPM'in `unix:/absolute/path` ya da `host:port` adresi. |
| `index` | `["index.php", "index.html"]` | Bir klasör için denenen dosyalar. |
| `front_controller` | yok | Dosyası olmayan path'ler için betik. `.php` ile bitmeli. Olmazsa bulunamayan bir dosya `404` olur. |
| `no_php_under` | yok | `.php` dosyalarının asla çalışmadığı önekler (yüklemeler). |
| `timeout_ms` | `60000` | PHP'nin yanıt başlıkları için en uzun bekleme. |
| `fpm_root` | `root` | Farklıysa PHP-FPM'in gördüğü belge kökü (başka bir kapsayıcıdaki PHP). |
| `max_connections` | yok | PHP-FPM'e aynı anda en fazla bağlantı; en çok havuzun `pm.max_children` değeri kadar. |
| `cache_control` | yok | Statik dosyalar için `Cache-Control`. |

PHP-FPM çalışmıyorsa ziyaretçiler `502` ya da `503` alır. Soket yolunu `ls -l /run/php/` ile denetleyin.

### Gateway'in sokete erişmesine izin verme

Paketten kurulan bir PHP-FPM, soketini yalnızca dağıtımın web sunucusuna açar. Debian ve Ubuntu'da bu, `www-data` grubudur. Gateway kendi hesabıyla çalışır ve soketi açamaz: PHP çalıştığı ve yol doğru olduğu halde ziyaretçiler `502` alır; günlükte `cannot reach PHP-FPM` satırı `Permission denied` ile birlikte görünür.

Gateway'in servisine soketin grubunu verin:

```bash
sudo systemctl edit ployrix-gateway
```

Bir düzenleyici açılır. Şu iki satırı ekleyip kaydedin:

```ini
[Service]
SupplementaryGroups=www-data
```

Ardından servisi yeniden başlatın:

```bash
sudo systemctl restart ployrix-gateway
```

Gateway artık bu grubun okuyabildiği dosyaları da okuyabilir; kurulum programı bunu bu yüzden kendiliğinden yapmaz. Güncelleme ve onarım bu iki satıra dokunmaz.

Fedora ve Red Hat'te PHP havuzu grup yerine hesap adı kullanır ve soket `root`'undur: `/etc/php-fpm.d/www.conf` dosyasındaki `listen.acl_users` satırına `ployrix-gateway` ekleyin ve PHP-FPM'i yeniden başlatın. `ls -l` web sunucusununkinden başka bir grup gösteriyorsa aynısını havuzun kendi dosyasında yapın. Servise `root` grubunu asla vermeyin: yoksa internete açık olan program, bu gruba açık her dosyayı okuyabilir.

PHP bir portta dinliyorsa (`host:9000`) bunların hiçbiri gerekmez.

## Panelden site yükleme

Panel ya da terminal modunda bir site arşivi (`.tar.gz`, `.tgz`, `.tar` ya da `.zip`) yükleyip onun bir sürümünü sunabilirsiniz:

```bash
ployrix-gateway site list
```

Komutlar `site list|upload|serve|delete` şeklindedir. Bir arşiv yalnızca düz dosyalar ve klasörler içerebilir: bağlantılar, mutlak adlar ve şifreli arşivler reddedilir. Bir rotanın sunduğu sürüm silinemez: önce başka bir sürümü sunun. Bkz. [MANAGE.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MANAGE.md#static-sites).
