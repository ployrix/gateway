---
title: Bir istek nasıl ilerler
description: Bir isteği ziyaretçinin tarayıcısından gateway üzerinden arka uca ve geri takip edin; hangi durum kodunun ne anlama geldiğini öğrenin.
---

Bu sayfa bir isteği ziyaretçinin tarayıcısından gateway üzerinden uygulamanıza ve geri takip eder. Yolu bildiğinizde bir sorunun nereden geldiğini ve hangi ayarın onu değiştirdiğini görmek kolaylaşır.

[Kavramlar](/tr/start/concepts/) sayfasındaki kelimeleri bilmeniz gerekir. Sonunda adımların sırasını, gateway'in her adımda neyi denetlediğini ve hangi durum kodunun (`400`, `404`, `429`, `502`, `503`, `504`) hangi adıma ait olduğunu bilirsiniz.

## Resim

```text
  Ziyaretçi (tarayıcı, uygulama, curl)
      |
      |  1. bir adrese ve porta bağlanır
      v
  LISTENER ..................... bağlantıyı kabul eder (bağlantı sınırları)
      |
      |  2. TLS (yalnızca https listener'ları): sertifika SNI'ye göre seçilir
      v
  İSTEĞİ OKUMA ................. host ve path belirsiz olmamalı (400, 405, 421)
      |
      |  3. hangi rota?
      v
  ROTA EŞLEME .................. önce host, sonra path, sonra method ve başlıklar (404)
      |
      |  4. denetimler ve değişiklikler
      v
  MIDDLEWARE'LER ............... izin listesi, hız sınırı, giriş koruması, yönlendirme,
      |                          kimlik doğrulama, sınırlar, önbellek, başlıklar, WAF
      |  5. ne yapılacak?
      v
  EYLEM ........................ forward | redirect_https | redirect | respond | static | php | ai
      |
      |  6. yalnızca "forward" için
      v
  UPSTREAM ..................... arka uç grubu
      |
      |  7. sağlıklı bir hedef seçilir; bağlanamazsa başka hedef denenir
      v
  TARGET ....................... uygulamanız  (502, 503, 504 buradan gelir)
      |
      |  8. cevap; yanıt başlıkları, sıkıştırma, hata sayfaları
      |     ve güvenlik başlıklarından geçerek döner
      v
  Ziyaretçi
```

## 1. Listener: kapı

Ziyaretçi bir adrese ve porta bağlanır. Orada bir [listener](/tr/start/concepts/) bağlıysa gateway bağlantıyı kabul eder. Burada sınırlar geçerlidir: listener başına (varsayılan 10.000) ve istemci adresi başına (varsayılan 256) açık bağlantı sayısı. Bkz. [Hız ve bağlantı sınırları](/tr/configure/limits/).

O portta dinleyen yoksa ziyaretçinin bağlantısı reddedilir. Bu bir HTTP cevabı değildir. Listener'ı ve güvenlik duvarını kontrol edin.

## 2. TLS: kilit

`https` listener'ında gateway bir TLS el sıkışması başlatır. Tarayıcı site adını (SNI) gönderir, gateway onu kapsayan sertifikayı seçer. Hiçbir sertifikanın kapsamadığı bir ad isteyen tarayıcı, varsa `"default": true` işaretli sertifikayı alır. Bkz. [TLS ve ACME](/tr/configure/tls-acme/).

Ziyaretçi ve gateway protokolde de anlaşır: HTTP/2 ya da HTTP/1.1. Düz `http` listener'ları HTTP/1.1 konuşur.

## 3. İsteği okuma

Gateway istek satırını ve başlıkları okur. İki şekilde okunabilecek bir isteği reddeder. Uygulamanızı oyunlardan böyle korur:

| Cevap | Neden |
|---|---|
| `400` | Path'te nokta segmentleri (`..`), kodlanmış eğik çizgi, NUL baytı gibi şeyler var ya da URL'deki host ile `Host` başlığı uyuşmuyor. |
| `405` | Method `CONNECT` veya `TRACE`. |
| `414` | URL çok uzun. |
| `421` | TLS'te host, SNI'yle seçilen sertifikaya ait değil. |
| `431` | İstek satırı ve başlıklar çok büyük. |

Tam liste: [Yönlendirme](/tr/configure/routing/#gateway-pathleri-nasıl-okur).

## 4. Rota eşleme: bu hangi site?

Şimdi gateway uyan [rotayı](/tr/start/concepts/) arar. Şu sırayla karşılaştırır:

1. Host. Tam ad, tek seviyeli jokerden (`*.example.com`) üstündür; ikisi de her şeyi yakalayan `*`'dan üstündür.
2. `priority` (yüksek olan kazanır).
3. Path. Tam path önek'ten, uzun önek kısa önek'ten üstündür.
4. `methods` olan rota, sonra daha çok `headers` koşulu, sonra daha çok `query` koşulu olan rota.
5. Rota `id`'si; böylece sıra asla şansa bağlı olmaz.

Hiçbir rota uymazsa ziyaretçi gateway'in yerleşik sayfasıyla `404` alır. Gateway'in kendi sayfasıyla gelen `404`, "bu host ve path için rota yok" demektir ve uygulamanızla ilgisi yoktur.

## 5. Middleware'ler: denetimler ve değişiklikler

Önce, varsa, [engelleme listesine](/tr/configure/security/#ziyaretçileri-her-yerde-engelleme) bakılır: listedeki bir istemci her rotada `403` alır.

Rotanın middleware'leri sabit bir sırayla çalışır. İsteği reddeden bir denetim isteği burada bitirir ve arka uç onu hiç görmez.

| Aşama | Ne çalışır | Tipik ret |
|---|---|---|
| Bağlantı | Başlık ve gövde sınırları, yalnızca güvenilen vekillerden gelen `X-Forwarded-*`. | `431`, `413`, `408` |
| Erişim | `ip_denylist`, `ip_allowlist`, `countries`, `asn`, `rate_limit`, `login_guard`, `redirect` | `403`, `429`, yönlendirme |
| Kimlik doğrulama | `client_certificate`, sonra `basic_auth`, sonra `api_key`, `jwt`, `introspection`, `oidc`, `ldap`'tan biri; ya da tek başına `forward_auth` | `403` ya da `401`, giriş sayfasına yönlendirme |
| Yetkilendirme | Kapsamlar, kotalar, tüketiciye göre hız sınırları | `403`, `429` |
| Sınırlar | Rotanın ve tenant'ın eşzamanlı istek sınırları | `503` |
| Önbellek | Cevap önbellekte aranır. İsabet olursa yolculuk burada biter. | |
| İstek | `request_headers` ayarlanır. | |
| Upstream | Önce WAF, sonra eylem. | WAF'tan `403` |
| Cevap | `response_headers`, `browser_cache` | |
| Sıkıştırma | `compress` | |
| Bitiş | Hata sayfaları, `cors` başlıkları, güvenlik başlıkları, erişim günlüğü | |

Yalnızca erişim denetimlerinin sırası (`order` ile) değiştirilebilir. Geri kalanlar bilerek yerinde durur: örneğin kimlik doğrulama her zaman önbellekten önce gelir; böylece önbellekteki bir sayfa görmeye hakkı olmayan birine verilmez. Tam tablo: [MIDDLEWARE_ORDER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MIDDLEWARE_ORDER.md).

## 6. Eylem: ne olmalı

| `action.type` | Ziyaretçi ne alır |
|---|---|
| `forward` | Uygulamanızın cevabı (7. ve 8. adımlar). |
| `redirect_https` | Aynı adrese HTTPS üzerinden bir yönlendirme (`status` vermezseniz `308`). |
| `redirect` | Yapılandırmadaki sabit bir adrese yönlendirme (`status` vermezseniz `302`). |
| `respond` | Sabit bir durum kodu; örneğin bakım sayfası için `503`. Yönlendirme kodu olamaz; bunun için `redirect` kullanın. |
| `static` | Sunucudaki bir klasörden dosya. |
| `php` | PHP-FPM'in çalıştırdığı bir PHP betiğinin çıktısı. |
| `ai` | Yapılandırdığınız yapay zekâ sağlayıcıları üzerinde OpenAI uyumlu bir uç nokta (bkz. [API ve AI gateway](/tr/configure/api-ai/)). Önizleme: beta sürümlerinde yoktur. |

## 7. Upstream ve target: arka uç

`forward` için rota bir [upstream](/tr/start/concepts/) adlandırır. Gateway bir hedef seçer:

- Sağlık kontrolünü geçemeyen hedefleri atlar.
- Upstream'in `balancing` ayarına göre seçer: `round_robin` (varsayılan), `least_connections`, `consistent_hash` veya `strict_round_robin`.
- Bağlanır (en çok `connect_ms`, varsayılan 5 saniye bekler), isteği gönderir ve cevap başlıklarını bekler (en çok `response_header_ms`, varsayılan 60 saniye).
- Hedefe bağlanılamazsa istek sıradaki hedefe gider, çünkü henüz hiçbir şey gönderilmemiştir. Rotadaki `retry` politikası başka hataları da kapsar.

Bu adımda bir şey ters giderse ziyaretçi şunu görür:

| Cevap | Anlamı |
|---|---|
| `502 Bad Gateway` | Gateway denedi ama cevap alamadı: bağlantı reddedildi veya kesildi ya da bozuk bir cevap geldi ve denenecek hedef kalmadı. |
| `503 Service Unavailable` | Hiçbir hedef isteği alamadı: tüm hedefler sağlıksız ya da dışarıda, bir aşırı yük sınırına ulaşıldı ya da tek hedef bağlantıyı reddetti ve denenecek ikinci hedef yoktu. `Retry-After` başlığına bakın. |
| `504 Gateway Timeout` | Hedef cevap başlıklarını zamanında göndermedi (`response_header_ms`) ya da toplam süre (`total_ms`) doldu. |

Çalışmayan tek hedefle genellikle `503` görürsünüz. İkisi ya da daha fazlası çalışmıyorsa `502` görürsünüz. İkisi de "arka uca bakın" demektir.

## 8. Dönüş yolu

Cevap aynı rotadan geri gider. Gateway istediğiniz başlıkları ekler (`response_headers`), gövdeyi sıkıştırabilir, önbelleği doldurur, güvenlik başlığı olmayan cevaplara güvenlik başlıkları ekler ve erişim günlüğüne tek satır yazar.

## Kendiniz deneyin

Gateway'e bir isteğin hangi rotadan gideceğini, göndermeden sorun:

```bash
ployrix-gateway route explain example.com /api/users
```

Bunun için yönetim API'si gerekir (panel ya da terminal modu). Eşleşen rotayı ve middleware'lerinin çalışma sırasını yazar. Bkz. [Yönlendirme](/tr/configure/routing/#bir-isteği-açıklama).

## Sonraki adım

- [Sorun giderme](/tr/operate/troubleshooting/): anlamadığınız bir durum kodu veya mesaj.
- [Yönlendirme](/tr/configure/routing/): eşleme kuralları ayrıntılı olarak.
