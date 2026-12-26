---
title: Depo yapısı
description: Deponun crate'leri ve klasörleri, her birinin ne işe yaradığı.
---

Depo, birkaç ek klasörü olan tek bir Cargo workspace'idir. Bu sayfa bir haritadır: ürünün her parçasının arkasındaki kodu nerede arayacağınızı ve kodun izlediği fikirleri söyler. İlk değişikliğinizden önce okuyun. Sonunda hangi crate'in neyin sahibi olduğunu söyleyebilirsiniz.

```text
crates/config/        ployrix-gateway-config: the JSON schema and validation
crates/gateway/       ployrix-gateway: the data plane, control path, admin API and binary
crates/kubernetes/    the Kubernetes controller (Gateway API, Ingress)
crates/admin/         ployrix-gateway-admin: the panel, management API and CLI client
crates/doctor/        read-only diagnostics, run by `ployrix-gateway-admin doctor`
crates/installer/     ployrix-gateway-installer: interactive and unattended installer, terminal UI
apps/gateway-admin/   the admin panel (Svelte 5, TypeScript, Vite)
schemas/              gateway-config.schema.json
deploy/               examples, Docker Compose, systemd units, Kubernetes manifest, WAF build
docs/                 reference documents (this site is the guide)
scripts/              build, release, test and fuzz scripts
fuzz/                 fuzz targets
website/              this documentation site
```

Temel crate'ler (`ployrix-security`, `ployrix-gateway-waf`, `ployrix-smtp`) ortak kütüphanelerdir. Herkese açık depoda `crates/` altında bulunurlar.

## Kodu biçimlendiren fikirler

- **İstek başına tek snapshot.** Bir istek geçerli yapılandırma snapshot'ını bir kez yükler ve yalnızca onunla çalışır. İstek yolunda veritabanı çağrısı yoktur; snapshot'ı okumak ve route'u seçmek kilit almaz.
- **Atomik uygulama.** Kontrol yolu doğrular, sertifikaları yükler, yeni listener'ları bağlar ve sonra snapshot'ı tek adımda değiştirir.
- **Kontrol düzleminin kapanması trafiği durdurmaz.** Gateway'in hizmet vermek için panele asla ihtiyacı yoktur.
- **Tahmin etme, reddet.** Belirsiz host'lar, tehlikeli path'ler ve çelişen uzunluklar `400` alır. Hem uzunluk hem chunk bildiren istek chunk olarak okunur ve bağlantısı kapatılır (RFC 9112).
- **`unsafe` yok.** `unsafe_code` her crate'te yasaktır.

Düzlemler ve veri akışı için [ARCHITECTURE.md](https://github.com/ployrix/gateway/blob/main/docs/ARCHITECTURE.md) dosyasını okuyun. Tasarım kararları `docs/adr/` içinde kayıtlıdır.

## Bir şeyi nerede aramalı

| Değiştirmek istediğiniz | Bakılacak yer |
|---|---|
| Bir yapılandırma alanı ya da doğrulaması | `crates/config` |
| Bir isteğin nasıl yönlendirildiği ya da vekil sunucudan geçirildiği | `crates/gateway` |
| Gateway üzerindeki yönetim API'si | `crates/gateway` (yönetim API'si modülü) |
| Panelin hesapları, belirteçleri, geçmişi | `crates/admin` |
| Bir Doctor denetimi | `crates/doctor` |
| Bir kurulum programı ekranı ya da adımı | `crates/installer` |
| Bir panel sayfası | `apps/gateway-admin/src/pages` |
| Bu rehber | `website/src/content/docs` |
