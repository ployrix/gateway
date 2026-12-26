---
title: Kavramlar
description: Bu rehberde kullanılan kelimeler; her biri kısa bir tanım ve küçük bir örnekle. Bir kez okuyun, yeni bir kelimeyle karşılaşınca dönün.
---

Bu sayfa rehberin geri kalanında karşılaşacağınız kelimeleri açıklar: listener, route, upstream, target, tenant, middleware, sağlık kontrolü, sertifika, ACME, WAF, yönetim belirteci ve daha fazlası. Her birinin kısa bir tanımı ve küçük bir örneği vardır. Terimleri çoğunlukla İngilizce haliyle bırakıyoruz, çünkü yapılandırma dosyasında ve komutlarda böyle geçiyorlar; ilk kullanımda Türkçe karşılığını veriyoruz.

Hepsini ezberlemeniz gerekmez. Diğer sayfalar bir kelimeyi ilk kullandıklarında buraya bağlantı verir. Bu sayfayı bitirdiğinizde bir `gateway.json` dosyasını okuyup her parçanın ne yaptığını söyleyebilirsiniz.

Ters vekil sunucuyu (reverse proxy) hiç kullanmadıysanız: internet ile uygulamalarınız arasında duran bir programdır. Ziyaretçiler vekil sunucuyla konuşur. Vekil sunucu uygulamalarınızla konuşur. Uygulamalarınız özel bir portta, sertifikasız ve herkese açık bir adres olmadan kalabilir.

## Yapılandırma belgesi

Gateway tek bir JSON belgesiyle, genellikle `gateway.json` adlı bir dosyayla yapılandırılır. Gateway'in yaptığı her şey orada yazar: nerede dinler, hangi siteleri tanır, trafik nereye gider.

- `version` değeri `1` olmalıdır.
- Bilinmeyen alanlar reddedilir. Yanlış yazılmış bir anahtar hatadır, asla yok sayılmaz.
- Adlar (`name`, `id`, `tenant`) 1 ile 128 karakter arasıdır ve `a-z`, `0-9`, `.`, `_`, `-` karakterlerinden oluşur. Harf veya rakamla başlar. Büyük harf kullanılmaz.
- Gateway belgeyi kullanmadan önce bütünüyle denetler. Bir şey yanlışsa hiçbir şey değişmez ve trafik eski yapılandırmayla akmaya devam eder.

Olabilecek en küçük tam belge:

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "backend:80"}]}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["*"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

Ne yapar: gateway 80. portta düz HTTP kabul eder (`web` listener'ı). Her istek, hangi host adıyla gelirse gelsin (`"*"`), `app` adlı arka uç grubuna gönderilir (`site` rotası). Grubun tek bir arka ucu var: `backend:80`. Sonraki bölümler her kelimeyi açıklar.

## Listener (dinleyici)

Listener, gateway'in bağlantı kabul ettiği bir sokettir: bir adres ve port, bir de beklenen trafik türü.

```json
{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}
```

| Alan | Anlamı | Değerler |
|---|---|---|
| `name` | Rotaların ona başvurduğu ad. | Yukarıdaki kurala uyan bir ad. |
| `address` | IP adresi ve port. `0.0.0.0`, "bu makinenin tüm IPv4 adresleri" demektir. | `ip:port`, örneğin `0.0.0.0:443` |
| `protocol` | Listener'ın konuştuğu protokol. | `http` (düz), `https` (TLS), `tcp` (diğer servisler), `udp` (datagramlar) |

`https` listener'ı TLS'i sonlandırır: trafiği çözer ve SNI'ye göre sertifika seçer. `tcp` listener'ı veritabanları gibi HTTP konuşmayan servisler, `udp` listener'ı DNS gibi datagram kullananlar içindir. Port başka bir program tarafından kullanılıyorsa gateway portu bağlayamaz ve yapılandırmayı reddeder: bkz. [Sorun giderme](/tr/operate/troubleshooting/).

## Host, path ve route (rota)

Bir isteğin **host**'u (ziyaretçinin yazdığı site adı, örneğin `example.com`) ve **path**'i (ondan sonraki kısım, örneğin `/blog/1`) vardır. Rota şunu söyler: bu host ve path'e sahip isteklere şunu yap.

```json
{"id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
 "path_prefix": "/api", "action": {"type": "forward", "upstream": "api"}}
```

Bir rota şunları belirtir:

- geçerli olduğu `listeners`,
- eşleştiği `hosts`: tam bir ad (`example.com`), tek seviyeli joker (`*.example.com`) ya da başka bir rotanın almadığı her host için `*`,
- isteğe bağlı `path_prefix` (varsayılan `/`),
- bir `action` (eylem): ne yapılacağı. Başlıcaları `forward` (bir upstream'e ilet), `redirect_https`, `redirect` (sabit bir adrese), `respond` (sabit bir durum kodu), `static` (klasörden dosya), `php` ve `ai`.

Birden çok rota uyabiliyorsa en özgül olan kazanır. Bkz. [Yönlendirme](/tr/configure/routing/).

## Upstream ve target (hedef)

**Upstream**, aynı isteklere cevap verebilen arka uçlardan oluşan bir gruptur. **Target**, gruptaki tek bir arka uçtur: `10.0.0.5:8080` gibi bir adres ya da `backend:80` gibi bir ad.

```json
{"id": "app", "tenant": "me",
 "targets": [{"address": "10.0.0.5:8080", "weight": 2}, {"address": "10.0.0.6:8080"}]}
```

`forward` eylemli bir rota bir upstream'i adlandırır. Upstream'in birden çok hedefi varsa gateway istekleri aralarında paylaştırır. Buna **yük dengeleme** denir. `weight`, bir hedefin ne kadar büyük pay alacağını söyler. Bkz. [Upstream'ler](/tr/configure/upstreams/).

## Sağlık kontrolü

Sağlık kontrolü bir hedefe "yaşıyor musun?" diye sorar; böylece gateway çalışmayan hedefe istek göndermeyi bırakır.

- **Etkin** sağlık kontrolü, gateway'in zamanlayıcıyla gönderdiği bir istektir; örneğin her 5 saniyede `GET /health`. Hedef trafiği ancak kontrolü geçtikten sonra alır.
- **Pasif** sağlık ayarı (`passive_health`) gerçek isteklere bakar. Art arda birkaç kez başarısız olan hedef bir süre dışarıda bırakılır.

```json
"health_check": {"path": "/health"}
```

## Tenant (kiracı)

Her rota ve upstream'in bir `tenant`'ı vardır. Bir rota yalnızca kendi tenant'ının upstream'ine iletebilir. Bir host adı tek bir tenant'a aittir. Bu, çok sayıda ekip tek gateway'i paylaştığında ekipleri birbirinden ayırır. Tek kullanıcıysanız her yerde `me` gibi tek bir ad kullanın.

## Middleware (ara katman)

Middleware, bir rotada çalışan bir denetim ya da değişikliktir: IP izin listesi, hız sınırı, başlıklar, sıkıştırma, önbellek, giriş koruması, kimlik doğrulama. Rotanın `middlewares` anahtarı altında durur ve sabit bir sırayla çalışır: bkz. [Bir istek nasıl ilerler](/tr/start/request-flow/).

```json
"middlewares": {"rate_limit": {"average": 20, "burst": 40}}
```

## Sertifika, SNI ve TLS

TLS, `https://` adresini güvenli yapan şeydir: trafiği şifreler ve sitenin söylediği site olduğunu kanıtlar. Kanıt bir **sertifikadır**: tarayıcının güvendiği bir otorite tarafından imzalanmış, "bu anahtar `example.com`'a aittir" diyen bir dosya. Eşleşen **özel anahtar** ikinci bir dosyadır ve gizli kalmalıdır.

Bir sunucu çoğu zaman birçok siteyi barındırır. Bu yüzden tarayıcı, bağlantının başında sunucuya hangi adı istediğini söyler. Buna **SNI** (Server Name Indication) denir. Gateway doğru sertifikayı seçmek için onu kullanır.

Gateway'e sertifika dosyaları verebilirsiniz (`certificates`) ya da sertifikaları kendisinin almasını sağlayabilirsiniz (`acme`).

## ACME, HTTP-01, DNS-01 ve joker sertifikalar

**ACME**, Let's Encrypt gibi sertifika otoritelerinin sertifikaları otomatik vermek için kullandığı protokoldür. Gateway bu protokolü konuşur. Hangi adları istediğinizi söylersiniz, sertifikaları gateway alır ve yeniler.

Otorite önce adı sizin denetlediğinizi görmek ister. Bir sınama (challenge) koyar:

- **HTTP-01**: otorite sitenizden düz HTTP ile küçük bir dosya çeker. Gateway bunu bir `http` listener'ında cevaplar. 80. portun internetten erişilebilir olması ve genel DNS'in gateway'i göstermesi gerekir. Joker sertifika veremez.
- **TLS-ALPN-01**: otorite 443. porta bir TLS bağlantısı açar ve gateway el sıkışmada cevap verir. 80. portu kapalı sunucular içindir. Joker sertifika veremez.
- **DNS-01**: gateway, DNS sağlayıcınızın API'siyle adın DNS bölgesine bir TXT kaydı yazar. Güvenlik duvarı arkasında çalışır ve **joker** sertifika (`*.example.com`, her tek seviyeli alt alan adı için geçerli) almanın yoludur.

```json
"certificates": [{"name": "site", "hosts": ["example.com", "*.example.com"], "challenge": "dns-01"}]
```

Bkz. [TLS ve ACME](/tr/configure/tls-acme/).

## Web uygulaması güvenlik duvarı (WAF)

WAF, istekleri okur ve saldırıya benzeyenleri engeller; örneğin SQL enjeksiyonu. Gateway istekleri kendisi incelemez. `waf` politikası olan bir rota, gateway'in yanında çalışan ayrı bir WAF programına (bir OWASP Core Rule Set motoru) yönlendirilir. Politikası olmayan rotalara dokunulmaz. Bkz. [WAF'ı açma](/tr/guides/waf/).

## Yönetim API'si, yönetim belirteci ve panel

Gateway'in küçük bir **yönetim API'si** vardır: durumu okumak ve yapılandırmayı değiştirmek için yerel bir HTTP arayüzü. Varsayılan olarak `127.0.0.1:9901` üzerinde dinler. Uç noktalarının çoğu bir **yönetim belirteci** ister: bir dosyada tutulan uzun bir sır (en az 32 karakter). `Authorization: Bearer <belirteç>` olarak gönderilir. Bkz. [Yönetim API dinleyicisi](/tr/manage/admin-api/).

**Yönetim paneli**, web arayüzü olan ayrı bir programdır: `ployrix-gateway-admin`. Uygulanan her belgeyi numaralı bir sürüm olarak saklar; böylece karşılaştırabilir ve geri alabilirsiniz. Kurulum programı panel modunda onu kurar.

## Roller, API belirteçleri ve kapsamlar

Panelde her kişinin bir **rolü** olan bir hesabı vardır:

| Rol | Kısaca |
|---|---|
| Viewer (izleyici) | Okur. |
| Operator | Okur; rotaları, upstream'leri, middleware'leri ve sertifikaları değiştirir; canlı istekleri izler. |
| Administrator | Ayrıca hesapları ve ayarları yönetir, denetim kaydını okur. |
| Owner (sahip) | Yedekler dahil her şey. |

**API belirteci**, bir betiğin bir hesap adına çalışmasını sağlar. **Kapsam** (scope), belirteçteki tek bir izindir: `read`, `config_write`, `certificates`, `users`, `settings`, `backups`, `audit` veya `requests`. Belirteç yalnızca verdiğiniz kapsamları alır. Bkz. [Yönetim paneli](/tr/manage/admin-panel/) ve [CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/).

## Yapılandırma sürümleri ve son geçerli yapılandırma

Panelle uygulanan her belge numaralı bir **sürüm** olarak kaydedilir. İki sürümü karşılaştırabilir ve eskisine dönebilirsiniz. Gateway ayrıca son geçerli belgenin kendi kopyasını durum klasöründe tutar (`last-known-good.json`). Gateway başlarken dosya bozuksa o kopyayı kullanır.

## Sürüm anahtarı ve imza

Her sürüm imzalıdır. Sürümün `manifest.json` dosyası her programı SHA-256 özetiyle listeler; `manifest.json.sig` onun üzerindeki Ed25519 imzasıdır. **Sürüm anahtarı**, imzayı denetleyen açık anahtardır. Kurulum programında gömülüdür ve imzalamadığı hiçbir şeyi kabul etmez. Bkz. [Kurulum](/tr/install/).

## Reload, drain ve durum klasörü

- **Reload** (`SIGHUP` ya da `systemctl reload ployrix-gateway`): gateway dosyasını yeniden okur ve bağlantıları kesmeden ona geçer.
- **Drain** (boşaltma): `SIGTERM` gelince gateway yeni bağlantı kabul etmeyi bırakır ve açık olanların bitmesini `--drain-seconds` süresine kadar (varsayılan 30) bekler.
- **Durum klasörü** (`--state-dir`): gateway'in `last-known-good.json` dosyasını tuttuğu yer. ACME hesapları ve sertifikaları `acme` bölümündeki `storage_dir` içine gider.

## Sonraki adım

- Parçaların birlikte nasıl çalıştığını görün: [Bir istek nasıl ilerler](/tr/start/request-flow/).
- Deneyin: [Hızlı başlangıç](/tr/start/quick-start/).
- Burada bulamadığınız bir kelime: [Sözlük](/tr/reference/glossary/).
