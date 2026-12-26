---
title: Kaynaktan
description: "Gateway'i, yönetim panelini ve kurulum programını Cargo ile kaynaktan derleyin, özellikleri seçin ve sonucu çalıştırın."
---

Kaynaktan derlemek size kendi yaptığınız, tam olarak seçtiğiniz özellikleri içeren bir program verir ve kodu değiştirmenize olanak tanır. Cargo, Rust'ın derleme aracıdır: `Cargo.lock` içinde sabitlenmiş bağımlılıkları indirir ve programı derler. Sonunda makinenizde `ployrix-gateway` (isterseniz yönetim paneli programı ve kurulum programı da) olur. Bir sürüm (release) derlemesi birkaç dakika sürer ve ilk derleme çok şey indirir.

Kararlı bir Rust araç zincirine ihtiyacınız var (`rustup` ile kurun). Gereken sürüm, `Cargo.toml` içindeki `rust-version` değeridir (edition 2024).

## Derleme

```bash
git clone https://github.com/ployrix/gateway.git && cd gateway
cargo build --release --locked -p ployrix-gateway
./target/release/ployrix-gateway --version
```

## Çalıştırma

```bash
./target/release/ployrix-gateway --proxy :8080=3000
```

Bu komut 8080 portunda her host adına cevap verir ve istekleri `127.0.0.1:3000` adresine iletir. Bu bayrakların ürettiği belgeyi görmek için `--print-config` ekleyin.

Sürümün yazdırıldığını ve gateway'in dinlediğini görmelisiniz. 3000. portta bir şey sunulurken `curl http://127.0.0.1:8080/` ile deneyin. Durdurmak için Ctrl+C'ye basın.

Gerçek bir yapılandırma için bir dosya kullanın ve önce onu denetleyin:

```bash
./target/release/ployrix-gateway --check-config gateway.json
./target/release/ployrix-gateway --config gateway.json --state-dir ./state
```

## Cargo özellikleri

Varsayılanlar `acme`, `post-quantum`, `hosting`, `compression`, `cache`, `geoip`, `api-gateway` ve `mimalloc` özellikleridir. Ekleyebileceğiniz diğer özellikler (yayınlanan programlarda ve imajlarda `docker`, `http3`, `brotli`, `zstd`, `otel` ve `dns-check` da vardır):

| Özellik | Ekledikleri |
|---|---|
| `docker` | Docker etiketlerinden, Swarm'dan, Consul'dan ve Nomad'dan rotalar. |
| `ai-gateway` | Önizleme, beta programlarında ve imajlarında yok: [AI gateway](/tr/configure/api-ai/#önizleme-ai-gateway-beta-derlemelerinde-yok). Yönetim panelinin sayfaları için `--features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway` ile derleyin. |
| `kubernetes` | Kubernetes denetleyicisi. Yayınlanan programlarda yoktur, kendi imajı vardır: `<sürüm>-kubernetes`. |
| `http3` | QUIC üzerinden HTTP/3. |
| `otel` | OpenTelemetry iz (trace) aktarımı. |
| `brotli`, `zstd` | Daha fazla yanıt sıkıştırma yöntemi. |
| `dns-check` | DNS-01 için DNS yayılım denetimi. |

Birden çok özellik için virgülle ayırın. Varsayılan bir özelliği çıkarmak için `--no-default-features` kullanın ve istediklerinizi listeleyin; en küçük programı bu verir. Bir özellik olmadan derlenen program, o özelliği gerektiren bir yapılandırmayı özelliğin adını veren bir mesajla reddeder. `cargo build --release --locked -p ployrix-gateway --features docker,http3` varsayılanlara iki özellik ekler.

Örnek:

```bash
cargo build --release --locked -p ployrix-gateway --features docker,http3
```

Ağır bağımlılıklar bilerek özelliklerin arkasındadır: program boyutu projenin bir hedefidir. Bir özellik olmadan derlenen program, onu gerektiren belgeleri reddeder.

## Yönetim paneli ve kurulum programı

Panel, yönetim programına gömülü bir Svelte uygulamasıdır. İçinde olmasını istiyorsanız önce paneli derleyin:

```bash
cd apps/gateway-admin && pnpm install --frozen-lockfile && pnpm build && cd ../..
cargo build --release --locked -p ployrix-gateway-admin -p ployrix-gateway-installer
```

Derlenmiş panel olmadan yönetim API'si çalışır ve `/` bunu söyler.

Bu şekilde derlenen bir programda sürüm anahtarı yoktur. Kurulum programı yalnızca `--allow-unsigned` ile kurar. Bkz. [Kurulum](/tr/install/).

Derleme, test ve lint komutları için bkz. [Derleme ve test](/tr/develop/build-and-test/).

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| `package requires rustc ...` | Araç zinciri `rust-version` değerinden eski. `rustup update stable` çalıştırın. |
| Panel sayfası panelin derlenmediğini söylüyor | Önce Svelte uygulamasını derleyin (`pnpm build`), sonra yönetim programını yeniden derleyin. |
| `--locked` başarısız oluyor | Kilit dosyası uyuşmuyor. Sürümler için `--locked` bayrağını kaldırmayın: temiz bir checkout kullanın. |
| Kurulum programı kurmayı reddediyor | Derlemede sürüm anahtarı yok. Yukarıda dendiği gibi, kendi derlemeniz için `--allow-unsigned` ekleyin. |
