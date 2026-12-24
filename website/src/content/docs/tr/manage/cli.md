---
title: Komut satırı (CLI)
description: ployrix-gateway ve ployrix-gateway-admin programlarının tüm komut grupları, nasıl bağlanılacağı ve betikler için çıkış kodları.
---

Komut satırı, yönetim panelinin yaptığı her şeyi bir terminalden ya da bir betikten yapar: rotaları değiştirir, bir yapılandırma uygular, bir sertifikayı yeniler, önbelleği temizler. Otomasyon için ve tarayıcısı olmayan sunucular için kullanın. Sonunda gateway'inize karşı bir komut çalıştırabilir ve çıkış kodunu okuyabilirsiniz.

Bir belirtecin adım adım kurulumu için bkz. [CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/).

## Programlar

| Program | Nedir |
|---|---|
| `ployrix-gateway` | Vekil sunucu. Yönetim kelimelerini de yanındaki programlara iletir. |
| `ployrix-gateway-admin` | Panel (`serve`), panelin makinesinde çalışan komutlar ve yönetim istemcisi. |
| `ployrix-gateway-installer` | Kurulum, yükseltme, onarım, kaldırma ve terminal arayüzü. |

`ployrix-gateway <word> ...` şu kelimeler için kardeş programı çalıştırır. `setup`, `manage`, `update` ve `uninstall` kurulum programına gider. `status`, `config`, `route`, `upstream`, `topology`, `domain`, `app`, `middleware`, `container`, `certificate`, `site`, `cache`, `rollout`, `migrate`, `node`, `security`, `settings`, `diagnostics`, `traffic`, `doctor`, `backup` ve `user` yönetim programına gider. Her program kullanımını `--help` ile yazdırır.

## Bağlanma

Yönetim komutları yönetim API'siyle konuşur (panelinkiyle ya da panel ve terminal kipinde sunucudaki root soketiyle). Root soketinde, root olarak belirteç gerekmez; başka yerden bir API belirtecine ihtiyaç duyarlar.

| Seçenek | Anlamı | Varsayılan |
|---|---|---|
| `--token-file <file>` | Belirteci içeren dosya. `600` kipini kullanın. | `$PLOYRIX_GATEWAY_TOKEN_FILE`, yoksa `$PLOYRIX_GATEWAY_TOKEN` |
| `--url <address>` | Panelin adresi. Düz `http://` yalnızca loopback için kabul edilir. | `$PLOYRIX_GATEWAY_URL`, yoksa `http://127.0.0.1:9443` |
| `--ca-file <file>` | Panelin sertifikası için özel bir sertifika otoritesi. | yok |
| `--json` | Makinenin okuyabileceği çıktı. | metin |

Belirteç asla bir argümandan alınmaz, çünkü argümanlar süreç listelerinde görünür. Terminal kipinde kurulmuş bir sunucuda `sudo ployrix-gateway route list` belirteç gerektirmez: root'un soketini kullanır.

```bash
export PLOYRIX_GATEWAY_TOKEN_FILE=~/.config/ployrix/gateway.token   # kip 600
ployrix-gateway status
```

## Komut grupları

| Grup | Örnek |
|---|---|
| Durum | `ployrix-gateway status` |
| Yapılandırma | `ployrix-gateway config apply gateway.json --dry-run` |
| Rotalar | `ployrix-gateway route list` |
| Bir isteği açıklama | `ployrix-gateway route explain example.com /api/users` |
| Yeniden denemeler ve yansıtma | `ployrix-gateway route retries site --attempts 3 --statuses 502,503` |
| Upstream'ler | `ployrix-gateway upstream list` |
| Topoloji | `ployrix-gateway topology` |
| Alan adları | `ployrix-gateway domain add example.com --target 127.0.0.1:8080 --tenant me` |
| Uygulamalar | `ployrix-gateway app setup site wordpress` |
| Middleware kümeleri | `ployrix-gateway middleware list` |
| Sertifikalar | `ployrix-gateway certificate list` |
| Statik siteler | `ployrix-gateway site list` |
| Önbellek | `ployrix-gateway cache stats --tenant me` |
| Kanarya | `ployrix-gateway rollout set app 10 --canary 10.0.0.9:8080` |
| Kapsayıcılar | `ployrix-gateway container list` |
| Doctor | `ployrix-gateway diagnostics run --domain example.com` |
| Trafik | `ployrix-gateway traffic routes` |
| Canlı istekler | `ployrix-gateway traffic requests --refused` |
| Düğümler | `ployrix-gateway node list` |
| İçe aktarma | `ployrix-gateway migrate nginx nginx.conf --dry-run` |
| Güvenlik | `ployrix-gateway security posture` |
| Ayarlar | `ployrix-gateway settings show` |

Bazı grupların daha fazla alt komutu vardır:

- `config`: `validate <file>`, `diff <file>`, `apply <file> [--dry-run] [--note <text>] [--base <version>]`, `export [--output <file>]`, `history` (her sürümün durumuyla: uygulandı, reddedildi ya da uygulanmadı), `show <version>`, `rollback <version> [--yes]`, `remove-unavailable [--dry-run] [--yes]` (AI gateway'i olmayan bir derlemeye yükseltmeden sonra: bu derlemenin sunamadığı parçaları önce listeler, sonra kaldırır; böylece düzenlemeler yeniden çalışır. Her `ai` rotası kalır ve 503 ile cevap verir; istekleri başka bir rotaya gitmeliyse onu kendiniz silin).
- `route`: `list`, `show`, `put <route> <file>`, `delete <route> --yes`, `explain <host> <path>`.
- `certificate`: `list`, `import`, `renew <name>`, `prune`.
- `site`: `list`, `upload`, `serve`, `delete`.
- `domain`: `add <ad> (--upstream <id> | --target <host:port>) [--canonical www|apex|none] [--no-https] [--status 301|302|307|308] [--tenant <t>] [--dry-run]`. HTTPS ile (varsayılan) yapılandırmada önce 443 portunda bir `https` listener'ı ve bir `acme` bölümü bulunmalıdır; yoksa önce `no HTTPS listener; add one (port 443) first`, sonra `certificates are not set up: configure ACME (Certificates) first` diyerek durur. Panel host adı verilmeden kurulan bir panelde ikisi de yoktur. Alan adını zaten listeleyen bir `acme` sertifika kaydı yeniden kullanılır (eksik bir ad ona eklenir). Bir API token'ıyla bu makinedeki bir `--target` ve `acme` bölümü yalnızca sahibe (owner) açıktır: bir sahibin token'ı `config_write` dışında `settings` kapsamını (HTTPS için `certificates` kapsamını da) taşımalıdır. `certificates` yoksa komut `this needs the Certificates permission` diyerek durur (`acme` bölümünün `config apply` komutu ise ``changing `acme` needs the Certificates permission`` diyerek); `settings` yoksa sahip mesajını alır: `... only an owner may ...` ve ardından ``This API token belongs to an owner but lacks the `settings` scope: an owner's token acts as the owner only with `settings`; use one that has it, or sign in``. Tekrar çalıştırma `nothing to change` yazar ve sürüm kaydetmez; `--dry-run` yetkiler dahil gerçek çalıştırmanın denetimlerini yapar. Bkz. [www ve HTTP yönlendirme](/tr/guides/redirects/#komut-satırıyla).
- `cache`: `purge`, `stats`.
- `backup`: `create`, `list`, `verify`, `restore` (bkz. [Yedekleme ve geri yükleme](/tr/manage/backup/)).

Bir şeyi değiştiren komutlar önce farkı yazdırır. Hiçbir şey uygulamamak için `--dry-run` ekleyin. Tam tablo [CLI.md](https://github.com/ployrix/gateway/blob/main/docs/admin/CLI.md) dosyasındadır.

## Bir komutun hangi belirteç kapsamına ihtiyaç duyduğu

Bir belirteç kapsamlar taşır: `read`, `config_write`, `certificates`, `users`, `settings`, `backups`, `audit` ve `requests`. Belirtecin sahip olmadığı bir kapsama ihtiyaç duyan komut `6` ile çıkar ve bunu söyler. `security posture` ve `security tokens` komutları `users` iznini gerektirir (Administrator ya da Owner rolü, ya da `users` kapsamlı bir belirteç); yoksa `6` ile çıkar. Yalnızca sahibin yapabileceği değişiklikler (örneğin bir modülü açıp kapatmak) bir sahibe ait olan ve `settings` kapsamını taşıyan bir belirteç gerektirir. Belirteçler panelde Security, API tokens altında oluşturulur. Terminalin root soketinde oluşturulamazlar.

## Çıkış durumu

| Kod | Anlamı |
|---|---|
| `0` | Tamam |
| `1` | Hata (bağlantı, sunucu hatası, hatalı bir yerel dosya) |
| `2` | Yanlış komut satırı |
| `3` | Yapılandırma doğrulamadan geçmedi |
| `4` | Çakışma: sürüm değişti. Yeniden okuyup tekrar deneyin. |
| `5` | Sapma (drift) bulundu (`config diff`, `node list`) |
| `6` | İzin reddedildi: belirteç bilinmiyor, süresi dolmuş ya da bir kapsamı eksik |
| `7` | Kritik bir bulgu (`security posture`, `diagnostics run`) |

Bir betik bunları doğrudan kullanabilir:

```bash
ployrix-gateway config diff gateway.json; test $? -eq 5 && echo "the running configuration differs from the file"
```

## Panelin makinesinde

Bunlar panelin veri klasörünün bulunduğu yerde çalışır (`--data-dir`, varsayılan `/var/lib/ployrix-gateway-admin`):

```bash
ployrix-gateway-admin user list
ployrix-gateway-admin user create admin@example.com --role administrator
ployrix-gateway-admin backup create
ployrix-gateway-admin node invite edge1 --address 10.0.0.7:9901
ployrix-gateway-admin doctor --config /etc/ployrix-gateway/gateway.json
```

`user create`, `--role owner|administrator|operator|viewer` alır. Yeni hesap, parolasını belirlemesi için tek kullanımlık bir bağlantı alır.

## Vekil sunucu ve kurulum programı

```bash
ployrix-gateway --check-config gateway.json
ployrix-gateway --proxy example.com=127.0.0.1:3000 --print-config
ployrix-gateway-installer status
```
