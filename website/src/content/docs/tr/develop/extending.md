---
title: DNS sağlayıcısı veya middleware ekleme
description: Kod nerede ve mevcut olanlar nasıl bağlanmış.
---

Gateway, yeni bir DNS sağlayıcısı ya da yeni bir middleware birkaç bilinen yere eklenecek şekilde kurulmuştur. Bu sayfa o yerleri listeler; böylece tahmin etmek yerine mevcut birinin yapısını kopyalayabilirsiniz. Rust yazan katkıcılar içindir. Sonunda hangi dosyalara dokunacağınızı, sözleşmenin ne olduğunu ve değişikliğinizi hangi denetimlerin kanıtladığını bilirsiniz.

Mevcut bir örnekten başlayın ve yapısını kopyalayın. Sonunda [Derleme ve test](/tr/develop/build-and-test/) sayfasındaki denetimleri çalıştırın.

## ACME için bir DNS sağlayıcısı

Bir DNS-01 sağlayıcısı `_acme-challenge` TXT kayıtlarını yayımlar ve kaldırır.

1. `crates/config/src/lib.rs` içindeki `DnsProviderKind` türüne bir varyant ve onun `label()` değerini ekleyin.
2. Onu `crates/gateway/src/dns_provider/` içinde uygulayın. Birkaç sağlayıcı bir modülü paylaşır: kayıtları tek tek yöneten API'ler için `records.rs`, bir adın değerlerini tek bir set olarak saklayan API'ler için `rrsets.rs`. Diğerlerinin kendi dosyası vardır (`cloudflare.rs`, `hostinger.rs`, `route53.rs`, `rfc2136.rs`, `acme_dns.rs`).
3. Varyantı `crates/gateway/src/dns_provider/mod.rs` içindeki `run` fonksiyonunun `match` ifadesine ekleyin.
4. Sağlayıcının API'sinin küçük bir taklidine karşı bir test ekleyin (bkz. `fakes.rs`).
5. Şemayı yeniden oluşturun (aşağıda) ve sağlayıcının kimlik bilgilerini ve izinlerini `docs/CONFIGURATION.md` içinde belgeleyin.

Her sağlayıcının uyduğu sözleşme (`mod.rs` dosyasından):

- `present` TXT değerini yayımlar ve o adın diğer değerlerine dokunmaz.
- Zaten var olan bir değeri yayımlamak hata değildir.
- `cleanup` yalnızca o değeri kaldırır.
- Kimlik bilgileri dosyası her çağrıda okunur ve asla günlüğe yazılmaz.

## Bir middleware

Model olarak `security_headers` kullanın.

1. Ayar türünü ve doğrulamasını config crate'inde tanımlayın (`crates/config/src/security_headers.rs`). `deny_unknown_fields` kullanın.
2. Alanı rotanın `Middlewares` struct'ına ve `crates/config/src/lib.rs` içindeki `MiddlewareKind` türüne ekleyin; diğer middleware'lerin doğrulandığı yerde onu da doğrulayın.
3. Çalışma zamanı kısmını `crates/gateway/src/` içinde yazın (bkz. `security_headers.rs`) ve `crates/gateway/src/snapshot.rs` içinde derleyin; böylece bir istek yalnızca hazırlanmış bir değeri okur.
4. Onu aşama sırasına yerleştirin ve [MIDDLEWARE_ORDER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MIDDLEWARE_ORDER.md) dosyasını güncelleyin.
5. `crates/gateway/tests/` içinde, kötü niyetli durumu da kapsayan testler ekleyin.

## JSON Schema'yı yeniden oluşturma

Yayımlanan şema türlerle eşleşmelidir:

```bash
UPDATE_GATEWAY_SCHEMA=1 cargo test -p ployrix-gateway-config --features schema --test schema_file
```

Sonra testi değişken olmadan yeniden çalıştırın. Dosya eşit değilse başarısız olur.

Belgeleri ve `docs/CHANGELOG.md` dosyasını her zaman değişiklikle birlikte güncelleyin.

## İkisi için de geçerli kurallar

- Ayar türleri `deny_unknown_fields` kullanır; böylece yanlış yazılmış bir anahtar sessizce yok sayılmaz, hata olur.
- Doğrulama config crate'inde yaşar ve alanın yolunu adlandıran bir mesaj döndürür.
- Bir istek hazırlanmış bir değeri snapshot'tan okur. Sıcak yolda (hot path) asla ayar ayrıştırmaz veya bellek ayırmaz.
- Yalnızca her şeyin yolunda gittiği durum için değil, kötü niyetli durum için de bir test ekleyin.
- Program boyutunu öncesinde ve sonrasında kontrol edin; ağır bir bağımlılığı bir cargo feature'ının arkasına koyun ([Derleme ve test](/tr/develop/build-and-test/#özellikler)).
