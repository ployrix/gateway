---
title: GitOps ve CI
description: "Gateway yapılandırmasını Git'te tutun, değişiklikleri pull request'lerde gözden geçirin ve bir API belirteciyle bir pipeline'dan uygulayın."
---

GitOps, yapılandırmanın bir Git deposunda yaşaması ve bir pipeline'ın (otomatik iş hattı) onu uygulaması demektir. Bir değişiklik, insanların gözden geçirdiği bir pull request'tir ve pipeline onu gateway'e ulaşmadan önce denetler. Kimin neyi neden değiştirdiğinin bir geçmişine ve elle yapılmış değişiklikleri bulmanın bir yoluna sahip olursunuz.

Yapılandırmayı birden fazla kişi düzenliyorsa ya da bir değişiklik canlıya çıkmadan önce gözden geçirme istiyorsanız kullanın. Sonunda bir pull request dosyanızı doğrular ve değişikliği önizler, bir birleştirme (merge) de onu uygular. Bunun için panel ya da terminal kipi gerekir: pipeline yönetim API'siyle CLI üzerinden konuşur ([Komut satırı](/tr/manage/cli/)).

Yönetim CLI'si yapılandırmayı yönetim API'si üzerinden bir API belirteciyle okur ve değiştirir. API'nin doğrulaması, sürüm denetimi ve denetim kaydı paneldeki gibi uygulanır. Her uygulama numaralı bir sürüm olur; bu yüzden hatalı bir birleştirme `ployrix-gateway config rollback <version> --yes` ile geri alınır.

## Kelimeler

| Kelime | Anlamı |
|---|---|
| Sürüm | Yapılandırmanın panelin sakladığı numaralı bir kopyası. Her uygulama bir tane oluşturur. |
| `--base` | Değişikliğinizin yapıldığı sürüm. Çalışan sürüm o zamandan beri değiştiyse uygulama reddedilir (çıkış `4`); böylece başkasının değişikliğinin üzerine asla yazmazsınız. |
| Sapma (drift) | Çalışan yapılandırma Git'teki dosyadan farklıdır (`config diff` için çıkış `5`). |

## Belirteç oluşturma

**Users and access → API tokens** altında işin ihtiyaç duyduğu kapsamlarla bir belirteç oluşturun:

| İş | Kapsamlar |
|---|---|
| Pull request'te doğrulama ve fark | `read` |
| Birleştirmeden sonra uygulama | `read`, `config_write` (sertifikalar değişiyorsa ayrıca `certificates`) |

`read` ve `config_write` taşıyan bir belirteç, bir Operator'ün değiştirebildiği şeyleri değiştirebilir. Sahiplere ayrılmış değişiklikler, belirteç bir sahibe ait değilse ve ayrıca `settings` taşımıyorsa reddedilir. O belirteci sıradan bir pipeline'a vermeyin.

Belirteci CLI'ye bir dosyada (`--token-file`, kip 600 veya 400) ya da `$PLOYRIX_GATEWAY_TOKEN` içinde verin. Panel adresi `--url` ya da `$PLOYRIX_GATEWAY_URL` ile verilir.

## Komutlar

| Komut | Ne yapar | Çıkış |
|---|---|---|
| `config validate <file>` | Sunucu doğrular; hiçbir şey değişmez. | 0 geçerli, 3 geçersiz |
| `config diff <file>` | Çalışan yapılandırmayı dosyayla karşılaştırır. | 0 aynı, 3 şemaya uymuyor, 5 farklı |
| `config apply <file> [--base <v>] [--note <text>] [--dry-run]` | Doğrular, değişiklikleri gösterir, yeni bir sürüm olarak uygular. | 0 uygulandı, 3 geçersiz, 4 sürüm değişti |
| `config export [--output <file>]` | Anahtarları sıralanmış çalışan belge. | 0 |
| `config history` | Sürümler: numara, zaman, yazan, not. | 0 |
| `config rollback <version> [--yes]` | Önceki bir sürümü yeni bir sürüm olarak yeniden uygular. `--yes` olmadan yalnızca farkları gösterir. | 0 |

## İş akışı

Çalışan yapılandırmadan başlayın:

```bash
ployrix-gateway config export --output gateway.json
```

Dosya yapılandırmanın tamamı olur. Panele giden yolu (panelin kendi route'larını, onların upstream'ini, listener'ını ya da sertifikasını) içermeyen bir dosya `3` çıkış koduyla reddedilir, çünkü ondan sonra panele kimse ulaşamaz. İleti neyin eksik olduğunu söyler. `--without-panel` onu yine de uygular.

Her pull request'te:

```bash
ployrix-gateway config validate gateway.json
ployrix-gateway config apply gateway.json --dry-run
```

Bunun için yalnızca `read` taşıyan bir belirteç yeter. Deneme çalıştırması dosyayı doğrular, farkları gösterir ve `0` ile çıkar; gerçek uygulamanın izinlerinin denetlenmediğini de söyler (`--json` ile `"permissions_checked": false`). Uygulamayı yapan belirtecin yapamayacağı bir değişiklik, birleştirmeden sonra çıkış `6` ile reddedilir.

Gateway'in dosyayı çalıştırıp çalıştıramayacağını, örneğin yeni bir listener'ın portunun boş olup olmadığını yalnızca gerçek uygulama ortaya çıkarır. Her deneme çalıştırması bunu söyler; `--json` ile liste `not_checked` alanındadır.

Birleştirmeden sonra, değişikliğin planlandığı sürüm üzerine uygulayın:

```bash
ployrix-gateway config apply gateway.json --base "$REVIEWED_VERSION" --note "git $GITHUB_SHA"
```

Çıkış `4`, çalışan yapılandırmanın değiştiği anlamına gelir. Yeniden dışa aktarın, birleştirin, tekrarlayın.

Git dışında yapılan değişiklikleri düzenli aralıklarla bulun:

```bash
ployrix-gateway config diff gateway.json    # çıkış 5: sapma
```

## GitHub Actions örneği

```yaml
name: gateway
on:
  pull_request:
    paths: [gateway.json]
  push:
    branches: [main]
    paths: [gateway.json]
jobs:
  check:
    if: github.event_name == 'pull_request'
    runs-on: ubuntu-latest
    env:
      PLOYRIX_GATEWAY_URL: ${{ vars.GATEWAY_URL }}
      PLOYRIX_GATEWAY_TOKEN: ${{ secrets.GATEWAY_READ_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - run: ployrix-gateway config validate gateway.json
      - run: ployrix-gateway config apply gateway.json --dry-run
  apply:
    if: github.event_name == 'push'
    runs-on: ubuntu-latest
    environment: production
    env:
      PLOYRIX_GATEWAY_URL: ${{ vars.GATEWAY_URL }}
      PLOYRIX_GATEWAY_TOKEN: ${{ secrets.GATEWAY_WRITE_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - run: ployrix-gateway config apply gateway.json --note "git ${{ github.sha }}"
```

Çalıştırıcının (runner) `ployrix-gateway` programına ve panele ağ erişimine ihtiyacı vardır. Gateway'in yanındaki kendi barındırdığınız bir çalıştırıcı, paneli internete açmaktan kurtarır.

## Dışa aktarılan belgedeki sırlar

`config_write` belirteciyle yapılan bir dışa aktarma, basic-auth özetlerini ve istek başlığı değerlerini içerir. O depoyu özel tutun. `read` belirteciyle yapılan bir dışa aktarma bunları `(redacted)` olarak gösterir. `config validate` ve `config apply`, bir özetin ya da başlık değerinin yerinde bu sözcüğün bulunduğu dosyayı çıkış `3` ile reddeder, çünkü değer artık bu sözcük olurdu. `read` belirteci bu değerleri göremez: `config diff` onları `not compared` olarak listeler. Değişen bir parolanın fark edilmesi gerekiyorsa `config_write` belirteci kullanın.

## Çalışmazsa

| Belirti | Olası sebep |
|---|---|
| Çıkış `6` | Belirtecin süresi dolmuş, `config_write` kapsamı yok ya da bu değişikliği yapamaz: bazı değişiklikler sahiplere ayrılmıştır. |
| Çıkış `3` | Dosya geçersiz. Çıktı alanın adını verir. |
| Her çalıştırmada çıkış `4` | Biri yapılandırmayı panelde de değiştiriyor. Yeniden dışa aktarın ve birleştirin. |
| Zamanlanmış çalıştırmada çıkış `5` | Git dışında bir değişiklik yapıldı. Hangisinin doğru olduğuna karar verin, sonra uygulayın ya da dosyayı güncelleyin. |

Tam rehber: [GITOPS.md](https://github.com/ployrix/gateway/blob/main/docs/admin/GITOPS.md).
