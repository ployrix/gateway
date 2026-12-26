---
title: Sürümler ve imzalama
description: Bir sürüm nasıl derlenip imzalanır ve dosyaları neyi kanıtlar.
---

Bir sürüm, kullanıcının gateway'i kurmak ya da güncellemek için indirdiği dosyalar kümesidir. Dosyalar imzalıdır; böylece bir kurulum programı onların projeden geldiğini ve yolda değiştirilmediğini kanıtlayabilir. Bu sayfa bir sürümde ne olduğunu, nasıl yapıldığını ve nasıl denetleneceğini anlatır. Sürüm çıkaran bakımcılar ve imzanın neyi kanıtladığını bilmek isteyen herkes içindir.

## Sürüm nedir

Bir sürüm, bir dosya klasörü ve bu dosyaların imzalı tek bir listesidir:

- `linux-x86_64` ve `linux-aarch64` için programlar (statik musl programları); adları `ployrix-gateway-linux-<m>`, `ployrix-gateway-admin-linux-<m>` ve `ployrix-gateway-installer-linux-<m>`'dir, burada `<m>`, `uname -m` çıktısındaki gibi `x86_64` ya da `aarch64`'tür,
- her programın yanında bir CycloneDX SBOM,
- `BUILDINFO`,
- `manifest.json` ve imzası `manifest.json.sig` (Ed25519),
- `SHA256SUMS`,
- `install.sh`, sürüm açık anahtarı içine yazılmış tek satırlık kurulum programı. Manifest onu da listeler.

İş akışı bu kaynaklardan yapılan iki kapsayıcı imajı da yayınlar: `ghcr.io/ployrix/gateway:<sürüm>` ve Kubernetes denetleyicisini içeren `<sürüm>-kubernetes`. Her birinde ne olduğunu `scripts/features.sh` söyler.

Manifest her programı SHA-256 özetiyle listeler. Onun imzası tek güven köküdür. `SHA256SUMS` kolaylık içindir.

## Sürüm nasıl yapılır

Bir sürüm, varsayılan dalın bir commit'ine `vX.Y.Z[-pre]` etiketi (örneğin `v0.1.0-beta.1` veya `v0.1.0`) push edilerek yapılır. `.github/workflows/release.yml` iş akışı dosyaları hiçbir sırrı olmayan işlerde derler ve bir araya getirir. Tek bir iş (`sign`) manifesti imzalar ve yalnızca deponun kendi betiklerini çalıştırır. Sonra iş akışı yayımlar.

Aynı iki adım yerelde:

```bash
scripts/release.sh --assemble-only
scripts/release.sh --sign-only
```

En yeni kararlı sürüm (`vX.Y.Z`), hiç kararlı sürüm yokken de en yeni beta (`vX.Y.Z-beta.N`) en son GitHub sürümü olarak yayımlanır. Daha eski bir kararlı sürüm (eski bir sürüm hattına düzeltme) onun yerini almaz. Diğer her etiket (bir kararlı sürüm çıktıktan sonraki betalar, `-rc.N`, `-alpha`, `-dev`, başka herhangi bir ek) `--latest=false` ile ön sürüm olarak yayımlanır. Buna ve imajın `latest` ile `X.Y` etiketlerinin hangi sürümü göstereceğine `scripts/release-kind.sh` karar verir. Tek satırlık kurulum programı (`releases/latest/download/install.sh`) ve kurulu gateway'lerin güncelleme denetimi `releases/latest/` adresini okur; GitHub bu adresi asla bir ön sürüme yöneltmez. Sürümler SemVer'in sıraladığı gibi karşılaştırılır; böylece `0.1.0-beta.1` üzerindeki bir gateway'e `0.1.0-beta.2`, daha sonra da `0.1.0` önerilir.

Seçenekler için `scripts/release.sh --help` çalıştırın. Tekrarlanabilir bir test için imzalama zamanını sabitlemek üzere `SOURCE_DATE_EPOCH` ayarlayın.

Bir sürümün programlarını derlemek için sürüm açık anahtarı gerekir. `scripts/build-release-binaries.sh`, `PLOYRIX_GATEWAY_RELEASE_KEY` olmadan derlemeyi reddeder. Geliştirme için `--unsigned-dev` anahtarsız derler. Böyle programlar yayımlanamaz.

## Anahtarı koruyun

İmzalama anahtarı yalnızca `release` ortamının bir ortam sırrıdır. Ortamın zorunlu onaylayıcıları ve yalnızca `v*` etiketlerine izin veren bir dağıtım kuralı olmalıdır. Bir `v*` etiket kural kümesi (ruleset) kimin etiket oluşturabileceğini kısıtlar. Bu ayarlar olmadan iş akışındaki denetimler yalnızca hatalara karşı korur, yazma yetkisi olan birine karşı korumaz.

Depo ayarlarının tam listesi [CONTRIBUTING.md](https://github.com/ployrix/gateway/blob/main/CONTRIBUTING.md#releases) içindedir. Özel anahtarı o tek sır dışında çevrimdışı tutun. Onunla asla test yapmayın.

## Bir sürümü doğrulama

```bash
scripts/verify-release.sh <folder> --public-key <base64 key>
```

Derleme kaynağı kanıtları (build provenance attestations) `gh attestation verify` ile denetlenebilir. Bkz. [Kurulum](/tr/install/) ve [SECURITY.md](https://github.com/ployrix/gateway/blob/main/SECURITY.md).

## İmza neyi kanıtlar

- Dosyalar sürüm işinin ürettikleridir: manifestteki her özet eşleşir.
- Manifest, açık yarısı `install.sh` ve kurulum programının içine yazılmış sürüm anahtarıyla imzalanmıştır.
- Kaynağın hatasız olduğunu kanıtlamaz. Dosyaların nereden geldiğini kanıtlar. Bunun için SBOM bağımlılıkları listeler ve kanıtlar dosyaları derlemeye bağlar.

`verify-release.sh` başarısız olursa kurmayın: çıktı eşleşmeyen dosyayı adlandırır.
