---
title: Derleme, test ve lint
description: Her katkıcının pull request açmadan önce çalıştırdığı komutlar.
---

Bu sayfa gateway'in kodunu değiştirenler içindir. Derleme, denetleme ve test komutlarını ve bir pull request'in uyması gereken kuralları listeler. Pull request açmadan önce zorunlu denetimleri çalıştırın. Sonunda değişikliğinizin derlendiğini, her lint'ten ve her testten geçtiğini ve projenin boyut ve güvenlik kurallarına uyduğunu bilirsiniz.

Kararlı bir Rust araç zincirine ihtiyacınız var (`Cargo.toml` içindeki `rust-version`, edition 2024). Yönetim paneli için ayrıca Node.js 24 ve pnpm 10 gerekir.

## Derleme

```bash
cargo build --workspace --locked
```

## Zorunlu denetimler

Pull request açmadan önce bunları çalıştırın:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/check-features.sh
cargo test --workspace --locked
cargo deny check
```

- `scripts/check-features.sh`, gateway crate'inin her feature yapılandırmasında clippy'yi `-D warnings` ile çalıştırır: workspace olduğu gibi, varsayılan feature'lar olmadan, her feature tek başına ve tüm feature'lar. Bağımlılıkları kilitlemek için ona `--locked` verin.
- `cargo test --workspace --all-features --locked`, `http3`, `otel`, `kubernetes` ve diğer isteğe bağlı feature'ları da test eder. Uzun sürer.
- `cargo deny check` güvenlik duyurularını, lisansları ve kaynakları denetler.

## Özellikler

Bağımlılıklar workspace `Cargo.toml` dosyasında varsayılan feature'lar olmadan tanımlanır. Program boyutu bir hedeftir: yeni bir bağımlılığın neye mal olduğunu yazın (öncesi ve sonrası sürüm boyutu) ve ağır olanları bir cargo feature'ının arkasına koyun.

## Fuzzing

```bash
scripts/fuzz.sh              # fuzz/Cargo.toml içindeki her hedef, her biri 60 saniye
scripts/fuzz.sh 120 path     # tek hedef, 120 saniye
scripts/fuzz.sh --list       # hedefleri listeler
```

Nightly araç zinciri ve `cargo-fuzz` gerekir. Bir hedef çöktüğünde ya da `fuzz/artifacts` altında bir girdi bıraktığında başarısız olur.

## Daha fazlasını isteyen testler

Bazı testler Docker ya da bir Kubernetes kümesi ister. Onları `scripts/` içindeki betikler çalıştırır: `k8s-e2e.sh`, `swarm-e2e.sh`, `systemd-test.sh`, `wp-cache-e2e.sh` ve `installer-e2e.sh`.

Sürüm ve CI araçlarının kendi denetimleri vardır. Yalnızca bash, git ve openssl gerektirirler:

```bash
scripts/check-workflows.sh
scripts/test-check-workflows.sh
scripts/test-check-release-ref.sh
scripts/test-release-kind.sh
scripts/test-verify-release.sh
scripts/test-fuzz-script.sh
```

## Pull request'ler

- Bir değişikliği odaklı tutun; onsuz başarısız olan testlerle birlikte. Güvenlikle ilgili değişiklikler kötü niyetli durum için bir test ister.
- `unsafe` yasaktır. Testler dışında `unwrap` yok. `todo!` yok.
- Kullanıcıların görebileceği değişiklikler için belgeleri ve `docs/CHANGELOG.md` dosyasını (en üstteki "Unreleased" altında; en üstte bir sürüm varsa bu bölümü siz ekleyin) güncelleyin. Ölçmediğiniz sayıları yazmayın.
- Her commit bir sign-off ister (`git commit -s`). Bu, [Developer Certificate of Origin](https://developercertificate.org/) belgesini onaylar. CLA yoktur.

Bkz. [CONTRIBUTING.md](https://github.com/ployrix/gateway/blob/main/CONTRIBUTING.md).

## Push etmeden önce: kontrol listesi

| Adım | Komut | Beklenen |
|---|---|---|
| Biçim | `cargo fmt --all -- --check` | Çıktı yok. |
| Lint | `cargo clippy --workspace --all-targets --locked -- -D warnings` | Uyarı yok: uyarılar hatadır. |
| Her feature seti | `scripts/check-features.sh` | Hatasız biter. |
| Testler | `cargo test --workspace --locked` | Her crate için `test result: ok`. |
| Bağımlılıklar | `cargo deny check` | `advisories ok, bans ok, licenses ok, sources ok`. |

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| Clippy yalnızca bir feature setinde başarısız oluyor | Yalnızca bir feature ile kullanılan kod bir `cfg` ister. Hangi set olduğunu `scripts/check-features.sh` gösterir. |
| Şema testi başarısız oluyor | Bir yapılandırma türünü değiştirdiniz: şemayı yeniden oluşturun ([DNS sağlayıcısı veya middleware ekleme](/tr/develop/extending/#json-schemayı-yeniden-oluşturma)). |
| Bir Docker testi başlamıyor | Docker çalışmıyor ya da bir port zaten kullanımda. |
