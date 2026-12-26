---
title: Terminal arayüzü
description: Bir gateway'i ployrix-gateway manage ile tam ekran terminalden yönetin; tüm ekranlar ve tuşlar.
---

`ployrix-gateway manage` terminalinizde tam ekran bir arayüz açar. Rotaları, upstream'leri, sertifikaları ve geçmişi görür, klavyeyle değiştirirsiniz. Web paneliyle aynı yönetim API'sini kullanır; yetkilendirme, doğrulama ve denetim günlüğü aynıdır. Sonunda bir rotayı bulabilir, önizlemeyle değiştirebilir ve geri alabilirsiniz.

## Başlatma

Sunucunun kendisinde, panel modunda da terminal modunda da belirteç gerekmez:

```bash
sudo ployrix-gateway manage
```

Bu, yalnızca root'u kabul eden root soketine, `/run/ployrix-gateway-admin/root.sock`, bağlanır.

Belirteç uzaktan kullanım içindir. Başka bir bilgisayardan bir API belirteci kullanın ([nasıl alınır](/tr/guides/cli-token/)):

```bash
export PLOYRIX_GATEWAY_TOKEN_FILE=~/.config/ployrix/gateway.token   # mode 600
ployrix-gateway manage
ployrix-gateway manage --url https://gw-admin.example.com --ca-file ca.pem
```

Adres loopback değilse düz HTTP reddedilir.

## Ekranlar

Bir ekrana atlamak için rakam tuşuna basın ya da ekranlar arasında `←` `→` ok tuşlarıyla gezinin. `Tab` tuşları kenar çubuğuna geçirir ve geri getirir.

| Tuş | Ekran | Ne gösterir |
|---|---|---|
| `1` | Overview | Gateway'in durumu ve en önemli sayılar. |
| `2` | Routes | Her rota: host'lar, path'ler, eylem. |
| `3` | Upstreams | Upstream'ler, target'ları ve sağlıkları. |
| `4` | Certificates | Sertifikalar, kaynak, durum ve kalan gün. |
| `5` | Middleware | Middleware setleri ve nerede kullanıldıkları. |
| `6` | Security | Hesaplar, belirteçler ve güvenlik durumu. |
| `7` | Cache | Önbelleğin ne cevapladığı ve temizleme. |
| `8` | History | Yapılandırma sürümleri ve geri alma. |
| `9` | Diagnostics | Doctor bulguları, önizlenebilen bir düzeltmeyle. |
| `0` | Settings | Panelin sürümü, güncelleme durumu ve modüller. |

Altı ekrana daha `Tab` ya da komut paletiyle ulaşılır: Containers, Traffic, Topology, Nodes, Sites ve Inspector.

## Her yerde çalışan tuşlar

| Tuş | Eylem |
|---|---|
| `?` veya `F1` | Ekranın tüm tuşlarını gösterir. |
| `←` `→` | Ekran değiştirir. |
| `Tab` | Kenar çubuğuna geçer ve geri döner. |
| `1`-`9`, `0` | Bir ekrana atlar. |
| `↑` `↓` veya `j` `k` | Bir satır seçer. |
| `PgUp` `PgDn` | Bir sayfa kaydırır. |
| `Home` `End` veya `g` `G` | İlk ve son satır. |
| `Enter` | Seçili satırda işlem yapar. |
| `/` | Satırları süzer. `Esc` süzgeci temizler. |
| `<` `>` `S` | Sıralama sütununu ve yönünü değiştirir. |
| `:` veya `Ctrl-P` | Komut paleti. |
| `r` | Yeniler. |
| `Z` | Son değişikliği geri alır (önizlemeden sonra `y` tuşuna basın). |
| `E` | Seçili öğeyi `$EDITOR` düzenleyicinizde açar. |
| `M` | Fareyi açar veya kapatır; böylece metin seçebilirsiniz. |
| `q` veya `Ctrl-C` | Çıkar. |

## Tek tek ekranların tuşları

| Ekran | Tuşlar |
|---|---|
| Routes | `Enter` veya `e` düzenle, `n` yeni, `a` alan adı ekle, `m` middleware, `o` middleware sırası, `p` uygulama hazır ayarı, `d` sil |
| Upstreams | `Enter` veya `e` düzenle, `n` yeni, `c` canary, `d` sil |
| Certificates | `i` içe aktar, `n` yenile |
| Middleware | `m` seçili rotanın bir middleware'ini ekle ya da değiştir, `a` bir seti rotalara uygula, `x` bir seti sil |
| Cache | `p` temizle |
| History | `R` seçili sürüme geri dön |
| Diagnostics | `Enter` veya `f` düzelt: bir bulgunun önerdiği değişikliği önizle |
| Containers | `Enter` veya `a` bir kapsayıcı için rota ekle, `l` etiketler |
| Nodes | `s` eşitle, `i` davet et, `x` kaldır |
| Sites | `Enter` veya `s` bir sürümü sun, `c` yeni site, `u` yükle, `x` sil |
| Inspector | `Enter` veya `i` bir isteğin hangi rotayı izleyeceğini sor |

Formlarda: `Tab` veya `↑` `↓` alanlar arasında geçer, `←` `→` bir değer seçer, `Ctrl-O` bir klasör seçer, `Enter` önizlemeyi gösterir, `Esc` iptal eder.

## Değişiklikler önizlenir

Her değişiklik, uygulanmadan önce neyin değişeceğini gösterir: eklenen değerler yeşil, silinenler kırmızı, değişenler kehribar renginde. Alt satır tuşları söyler: `y` uygular, `Esc` yazdıklarınıza geri götürür, `n` değişikliği bırakır. Başka bir tuş hiçbir şey yapmaz; yanlışlıkla basılan bir tuş değişikliği ne uygular ne de siler. Değişiklik okuduğunuz sürüme karşı uygulanır; bu arada başka biri yapılandırmayı değiştirdiyse hiçbir şey değişmez ve yeniden okursunuz.

## Deneyin

1. Rotaları görmek için `2` tuşuna basın. Süzmek için `/` tuşuna basıp bir host adının bir kısmını yazın.
2. Bir rota seçip `e` tuşuna basın. Bir değeri değiştirip `Enter` tuşuna basın.
3. Önizlemeyi okuyun. Uygulamak için `y`, bir şeyi değiştirmek için `Esc`, vazgeçmek için `n` tuşuna basın.
4. History için `8` tuşuna basın. Yeni sürüm en üsttedir. Bir değişikliğin hemen ardından geri almak için `Z` tuşuna basın ya da daha eski bir sürüm seçip `R` tuşuna basın.

## Renkler ve görünüm

Açık renkli bir arka plan için `PLOYRIX_GATEWAY_THEME=light` ayarlayın. `NO_COLOR` ayarlıysa renk kullanılmaz. `kill -9` sonrasında terminal bozuk kalırsa `reset` çalıştırın.

Tam başvuru: [MANAGE.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MANAGE.md).
