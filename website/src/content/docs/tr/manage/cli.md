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

`ployrix-gateway <word> ...` şu kelimeler için kardeş programı çalıştırır. `setup`, `manage`, `update` ve `uninstall` kurulum programına gider. `status`, `config`, `route`, `upstream`, `topology`, `domain`, `app`, `middleware`, `container`, `certificate`, `site`, `cache`, `rollout`, `migrate`, `node`, `security`, `settings`, `diagnostics`, `traffic`, `alert`, `doctor`, `backup` ve `user` yönetim programına gider. Her program kullanımını `--help` ile yazdırır. `ployrix-gateway commands` bütün komutları listeler, `ployrix-gateway <word> --help` ise birine ait satırları gösterir.

## Bağlanma

Yönetim komutları yönetim API'siyle konuşur (panelinkiyle ya da panel ve terminal kipinde sunucudaki root soketiyle). Root soketinde, root olarak belirteç gerekmez; başka yerden bir API belirtecine ihtiyaç duyarlar.

| Seçenek | Anlamı | Varsayılan |
|---|---|---|
| `--token-file <file>` | Belirteci içeren dosya. `600` kipini kullanın. | `$PLOYRIX_GATEWAY_TOKEN_FILE`, yoksa `$PLOYRIX_GATEWAY_TOKEN` |
| `--url <address>` | Panelin adresi. Düz `http://` yalnızca loopback için kabul edilir. | `$PLOYRIX_GATEWAY_URL`, yoksa `http://127.0.0.1:9443` |
| `--ca-file <file>` | Panelin sertifikası için özel bir sertifika otoritesi. | yok |
| `--json` | Makinenin okuyabileceği çıktı. | metin |

Belirteç asla bir argümandan alınmaz, çünkü argümanlar süreç listelerinde görünür. Gateway'in kendi sunucusunda `sudo ployrix-gateway route list` belirteç gerektirmez: root'un soketini kullanır.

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
| Alan adları | `ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos` |
| Uygulamalar | `ployrix-gateway app setup domain-example-com wordpress --root /var/www/wp --fpm unix:/run/php/php-fpm.sock` |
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
| İçe aktarma | `ployrix-gateway migrate nginx sites.conf --dry-run` |
| Güvenlik | `ployrix-gateway security posture` |
| Ayarlar | `ployrix-gateway settings show` |

Bazı grupların daha fazla alt komutu vardır:

- `config`: `validate <file>`, `diff <file>`, `apply <file> [--dry-run] [--note <text>] [--base <version>]`, `export [--output <file>]`, `history` (her sürümün durumuyla: uygulandı, reddedildi ya da uygulanmadı), `show <version>`, `rollback <version> [--yes]`, `remove-unavailable [--dry-run] [--yes]` (AI gateway'i olmayan bir derlemeye yükseltmeden sonra: bu derlemenin sunamadığı parçaları önce listeler, sonra kaldırır; böylece düzenlemeler yeniden çalışır. Belirteçte `config_write` izni, modülün anahtarı da bu parçalar arasındaysa ayrıca `settings` izni olmalıdır. Her `ai` rotası kalır ve 503 ile cevap verir; istekleri başka bir rotaya gitmeliyse onu kendiniz silin).
- `route`: `list`, `show`, `put <route> <file>`, `delete <route> --yes`, `explain <host> <path>`.
- `certificate`: `list`, `import`, `renew <name>`, `prune`.
- `site`: `list`, `upload`, `serve`, `delete`.
- `domain`: `add <ad> (--target <adres> | --upstream <id> | --redirect-to <url> [--keep path|query|none]) [--canonical www|apex|none] [--no-https] [--status 301|302|307|308] [--tenant <t>] [--dry-run] [--agree-tos [--email <adres>] [--staging]]`. Hedef `10.0.0.5:8080`, `app:3000`, gateway'in kendi makinesi için yalnızca port ya da sitenin dosyalarının bulunduğu klasör olabilir; `--redirect-to` ise alan adının ziyaretçilerini başka bir siteye, her sayfayı oradaki aynı sayfaya gönderir (`--keep none`: hepsini sitenin ilk sayfasına). HTTPS'li ilk alan adı otomatik sertifikaları açar ve Let's Encrypt'in hizmet koşullarını kabul eden `--agree-tos`'u ister. Bir API token'ıyla bu ve bu makinedeki bir hedef yalnızca sahibe (owner) açıktır: bir sahibin token'ı `config_write` dışında `settings` kapsamını (HTTPS için `certificates` kapsamını da) taşımalıdır. Bkz. [www ve HTTP yönlendirme](/tr/guides/redirects/#panelden-ya-da-komut-satırından). `remove <ad> [--dry-run] [--yes]`, `add` komutunun ya da bir sihirbazın bir alan adı için kurduklarını kaldırır. Neyin gideceğini gösterir ve önce sorar; betikte `--yes` ekleyin. Bkz. [Bir siteyi kaldırma](/tr/guides/add-second-site/#bir-siteyi-kaldırma).
- `cache`: `purge`, `stats`.
- `backup`: `create`, `list`, `verify`, `restore` (bkz. [Yedekleme ve geri yükleme](/tr/manage/backup/)).

Bir şeyi değiştiren komutlar önce farkı yazdırır. Hiçbir şey uygulamamak için `--dry-run` ekleyin; deneme çalıştırması olmayan bir komut bu seçeneği reddeder ve hiçbir şey yapmaz. Tam tablo [CLI.md](https://github.com/ployrix/gateway/blob/main/docs/admin/CLI.md) dosyasındadır.

## Bir komutun hangi belirteç kapsamına ihtiyaç duyduğu

Bir belirteç kapsamlar taşır: `read`, `config_write`, `certificates`, `users`, `settings`, `backups`, `audit` ve `requests`. Belirtecin sahip olmadığı bir kapsama ihtiyaç duyan komut `6` ile çıkar ve bunu söyler. `security posture` ve `security tokens` komutları `users` iznini gerektirir (Administrator ya da Owner rolü, ya da `users` kapsamlı bir belirteç); yoksa `6` ile çıkar. Yalnızca sahibin yapabileceği değişiklikler (örneğin bir modülü açıp kapatmak) bir sahibe ait olan ve `settings` kapsamını taşıyan bir belirteç gerektirir. Belirteçler panelde **Users and access**, **API tokens** altında oluşturulur. Terminalin root soketinde oluşturulamazlar.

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
