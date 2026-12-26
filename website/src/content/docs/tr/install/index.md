---
title: Kurulum
description: Ployrix Gateway'i Linux sunucuya tek komutla kurun, sürümü doğrulayın ve kurulum programının neyi nereye koyduğunu öğrenin.
---

Bu sayfa gateway'i çalıştırmanın yollarını, Linux kurulum programının neye ihtiyaç duyduğunu, sürümlerin nasıl doğrulandığını ve diskinize ne yazıldığını anlatır. Kurulum programının ekran ekran anlatımı için [Sunucuya kurulum](/tr/guides/install-server/) rehberine bakın.

Bir yöntem seçer, çalıştırır ve sonunda açılışta başlayan, yönetebileceğiniz bir gateway elde edersiniz.

| Yöntem | Ne zaman |
|---|---|
| Bu sayfa: Linux kurulum programı | systemd'li bir Linux sunucunuz var ve yönetim paneli ya da yönetilen bir servis istiyorsunuz. |
| [Docker ve Compose](/tr/install/docker/) | Kapsayıcı çalıştırıyorsunuz. |
| [Kaynaktan](/tr/install/from-source/) | Kendiniz derlemek istiyorsunuz. |
| [Kubernetes](/tr/install/kubernetes/) | Gateway API denetleyicisi istiyorsunuz. |
| [Kubernetes Ingress](/tr/install/kubernetes-ingress/) | Kümenizde Ingress'ler var, örneğin ingress-nginx'ten. |

## Kurulum programının ihtiyaçları

- x86_64 veya aarch64 Linux, systemd ile.
- Root yetkisi (`sudo`).
- Boş 80 ve 443 portları. Onları başka bir web sunucusu kullanıyorsa kurulum programı [siz geçene kadar](/tr/guides/install-server/#başka-bir-web-sunucusunun-yanında) başka portlar önerir. Panel modunda panel ayrıca loopback üzerinde `9443` kullanır.
- Tek satırlık komut için: `sh`, coreutils (veya busybox), `grep`, `sed`, OpenSSL 3 veya yenisi ve `curl`.

Hiçbir şeyi değiştirmeden sunucuyu denetleyin:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- check
```

## Tek komutla kurulum

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```

Sunucuda hiçbir şey derlenmez. Betik sırayla şunları yapar:

1. Sunucuyu denetler: Linux, `x86_64` veya `aarch64`, systemd, root ve gereken araçlar. Eksik bir şey tek satırla adlandırılır ve henüz hiçbir şey indirilmemiştir.
2. Son sürümü GitHub Releases'tan özel bir geçici klasöre indirir. Yalnızca HTTPS.
3. Sürümü doğrular: `manifest.json` dosyasının Ed25519 imzasını betiğe gömülü sürüm anahtarıyla, sonra her programın SHA-256 özetini.
4. Sürümün kurulum programını çalıştırır. Doğrulama geçmeden indirilen hiçbir şey çalışmaz.
5. Geçici klasörü siler.

Argüman vermezseniz terminalinizde etkileşimli kurulum programı açılır. Gateway zaten kuruluysa aynı komut onu yükseltir. Kurulu olandan eski bir sürüm reddedilir.

`sh -s --` sonrasındaki argümanlar başka bir şey seçer:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- check                  # yalnızca sistem denetimi, bir şey değiştirmez
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status                 # ne kurulu, ne çalışıyor
curl -fsSL https://get.ployrix.com/gateway | sh -s -- --dry-run                   # yalnızca indir ve doğrula
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- --version 0.1.0-beta.2        # sabit bir sürüm
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --answers answers.json --admin-password-file pw.txt
```

`repair` ve `uninstall` da aynı şekilde çalışır ([Yükseltme, onarım, kaldırma](#yükseltme-onarım-kaldırma)).

| Seçenek | Ne yapar |
|---|---|
| `--version X.Y.Z` | Son sürüm yerine o sürümü kurar. |
| `--from <https adresi veya klasör>` | Sürümü bir yansıdan ya da sunucudaki bir klasörden alır (çevrimdışı). `PLOYRIX_GATEWAY_RELEASE_URL` de aynı işi görür. |
| `--dry-run` | Yalnızca indirir ve doğrular. Ne çalıştıracağını yazar. |
| `--allow-downgrade` | Kurulu olandan eski bir sürümü kabul eder ([Önceki sürüme dönme](/tr/manage/updates/#önceki-sürüme-dönme)). |

`https://get.ployrix.com/gateway`, son sürümün `install.sh` dosyasına yönlendirir. Bu ad yanıt vermezse dosyayı doğrudan kullanın: `https://github.com/ployrix/gateway/releases/latest/download/install.sh`.

### Önce oku

Root kabuğuna boru ile verilen betiğe geldiği gibi güvenilir. Çalıştırmadan önce okumak için:

```bash
curl -fsSLo install.sh https://github.com/ployrix/gateway/releases/latest/download/install.sh
less install.sh
sh install.sh --dry-run      # indirir ve doğrular, hiçbir şey değiştirmez
sudo sh install.sh
```

### Betik durursa

| Mesaj | Çözüm |
|---|---|
| `openssl is required (to verify the release's signature) and was not found; install it (apt-get install openssl, dnf install openssl, apk add openssl)` | OpenSSL kurun, sonra yeniden çalıştırın. |
| `OpenSSL 3.0 or newer is required` | OpenSSL'iniz eski. Güncelleyin. |
| `the installer cannot be run from ... (is that file system mounted noexec? set TMPDIR to a directory where programs may run)` | `/tmp` program çalıştırmaya izin vermiyor. Programların çalışabileceği bir klasör yapıp belirtin: `sudo mkdir -p /root/tmp`, sonra `curl -fsSL https://get.ployrix.com/gateway \| sudo env TMPDIR=/root/tmp sh`. |
| `run this as root` | `sudo` kullanın. |
| `systemd is not running on this machine` | Kurulum programı systemd servisleri yönetir. Kapsayıcıda [imajı](/tr/install/docker/) kullanın. |
| `there is no terminal for the interactive installer` | Cloud-init gibi terminalsiz bir ortamdasınız. Soru sormadan kurun (aşağıda). |

Daha fazlası: [Sorun giderme](/tr/operate/troubleshooting/).

## Sürümü elle almak

Bir sürüm; programları, `install.sh`, `manifest.json`, `manifest.json.sig` ve `SHA256SUMS` dosyalarını içeren bir klasördür. Sürümler GitHub Releases'ta `linux-x86_64` ve `linux-aarch64` için statik programlar olarak yayımlanır.

Sürümün tüm dosyalarını tek bir klasöre indirip sunucuya koyun. Kurulum programı programları yanında bulur. `sudo sh install.sh --from <klasör>` indirmeden o klasörden kurar.

Program adları platformu taşır: `ployrix-gateway-installer-linux-x86_64` veya `ployrix-gateway-installer-linux-aarch64` (aynı şekilde `ployrix-gateway-linux-<mimari>` ve `ployrix-gateway-admin-linux-<mimari>`). Addaki son kısım Linux'ta `uname -m` çıktısıyla aynıdır; bu yüzden `$(uname -m)` doğru dosyayı seçer. İndirilen dosya henüz çalıştırılabilir değildir: önce öyle yapın, sonra sunucuyu denetleyin. Bu hiçbir şeyi değiştirmez:

```bash
chmod +x ployrix-gateway-installer-linux-$(uname -m)
sudo ./ployrix-gateway-installer-linux-$(uname -m) check
```

Aşağıdaki komutlar bu adı kullanır. Panel ve terminal kipinde kurulum programı sunucuda ayrıca `ployrix-gateway-installer` adıyla saklanır ([Kurulumdan sonra](#kurulumdan-sonra) bölümüne bakın).

## Sürümü doğrulama

`manifest.json` her programı SHA-256 özetiyle listeler. `manifest.json.sig` onun Ed25519 imzasıdır. Güvenin kökü bu imzadır. `SHA256SUMS` kolaylık içindir ve imzalı değildir.

Kurulum programı bir şeyi değiştirmeden önce klasörü kendisi doğrular: imzayı içine derlenmiş sürüm anahtarıyla, sonra her programın özetini kontrol eder. Kurulu olandan eski sürümü reddeder. Tek satırlık betik aynı denetimi aynı kodla, kurulum programını çalıştırmadan önce yapar.

Elle denetlemek için, root olarak bir şey çalıştırmadan önce, depodaki betiği kullanın (bir klon gibi `scripts/install.sh` yanında olmalı):

```bash
scripts/verify-release.sh gateway-0.1.0-beta.2 --public-key <base64 anahtar>
```

Açık anahtar zaten güvendiğiniz bir yerden gelmeli. Resmi bir kurulum programı taşıdığı anahtarı yazar:

```bash
./ployrix-gateway-installer-linux-$(uname -m) release-key
```

Anahtarı denetlediğiniz klasörden değil, güvendiğiniz bir kaynaktan alın. Ayrıntı: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/SECURITY.md).

### `--allow-unsigned` ne demek

Sürüm anahtarı olmadan derlenmiş bir kurulum programı (geliştirici sürümü) hiçbir şeyi doğrulayamaz. Bunu söyler ve durur; `--allow-unsigned` verirseniz programları doğrulamadan kurar ve uyarı yazar. Resmi bir kurulum programında anahtar vardır ve `--allow-unsigned` reddedilir. Üretim sunucusunda kullanmayın.

## Modlar

| Mod | Ne çalışır | Nasıl yapılandırılır |
|---|---|---|
| `panel` (Gateway + Yönetim Paneli) | `ployrix-gateway` ve `ployrix-gateway-admin` (root soketiyle birlikte) | Panelde, geçmiş ve geri alma ile; sunucuda `sudo ployrix-gateway manage` belirteç istemez. |
| `terminal` (Gateway + terminal yönetimi) | `ployrix-gateway` ve yalnızca root'un erişebildiği bir soket üzerinde yönetim API'si | `sudo ployrix-gateway manage` ve CLI. Web paneli ve hesap yok. |
| `headless` (Yalnızca Gateway) | `ployrix-gateway` | `/etc/ployrix-gateway/gateway.json` dosyasını düzenleyin, sonra `systemctl reload ployrix-gateway`. |

Kurulum programı ayrıca "Connect to Ployrix Platform" seçeneğini listeler. Bunu kurulum programı yapmaz: sunucuyu Ployrix panosunda ekleyin ve gösterilen ajan komutunu çalıştırın.

## Etkileşimli kurulum

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m)
```

Bir terminal arayüzü sizi adım adım yürütür: denetimler, portlar, mod, host adları, panel için TLS, iki aşamalı doğrulamalı ve kurtarma kodlu ilk yönetici, isteğe bağlı e-posta ve güvenlik duvarı gözden geçirmesi. Servis kurulumu adımına kadar hiçbir şey yazılmaz. O adım başarısız olursa yaptığı değişiklikler geri alınır, geri alınamayan varsa söylenir. Kurulum programı güvenlik duvarınıza asla dokunmaz, yalnızca kural önerir. Her ekran [Sunucuya kurulum](/tr/guides/install-server/) rehberinde anlatılır.

## Soru sormadan kurulum

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) install --answers answers.json --admin-password-file pw.txt
```

Panel modu için asgari bir `answers.json`:

```json
{
  "mode": "panel",
  "hostname": "gw1",
  "panel_host": "admin.example.com",
  "tls": {"type": "acme", "email": "ops@example.com", "staging": false, "agreed_to_terms": true},
  "admin_email": "ops@example.com",
  "sources": {"kind": "none"}
}
```

`panel_host` olmadan panel yalnızca loopback üzerinde dinler (SSH tüneliyle ulaşın). Orada eklediğiniz ilk alan adı HTTPS dinleyicisini (443 portu) ve otomatik sertifikaları getirir ([www ve HTTP yönlendirme](/tr/guides/redirects/#panelden-ya-da-komut-satırından)).

Diğer anahtarlar isteğe bağlıdır, örneğin `smtp`, `update`, `breached_passwords` ve `"site_uploads": true`. `site_uploads` ile panel statik site yükleyebilir (varsayılan olarak kapalı; bkz. [Statik dosyalar](/tr/guides/static-files/#siteyi-güncelleme)). Tüm anahtarlar [INSTALLER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md) içinde listelenir.

Sırlar bir dosyadan ya da standart girdiden (`-`) okunur, asla argümandan değil. Parola dosyası `600` veya `400` kipinde düz bir dosya olmalıdır.

## Kurulumdan sonra

| Yol | Ne |
|---|---|
| `/usr/local/bin/ployrix-gateway`, `ployrix-gateway-admin` | Programlar. |
| `/etc/ployrix-gateway/gateway.json` | Yapılandırma (yalnızca headless mod). |
| `/etc/ployrix-gateway/admin-token` | Gateway'in yönetim API'sinin belirteci. |
| `/etc/ployrix-gateway/install.json` | Kurulum kaydı (kip, yanıtlar, kurulan programların özetleri). |
| `/usr/local/bin/ployrix-gateway-installer` | Panel ve terminal kipinde durum, onarım ve kaldırma için saklanan kurulum programı (headless kipte yok). |
| `ployrix-gateway.service`, `ployrix-gateway-admin.service`, `ployrix-gateway-host.path`, `ployrix-gateway-host.service` | systemd birimleri. Headless kipte yalnızca ilki vardır. Admin birimi paneldir; terminal kipinde yönetim hizmetidir. Host birimleri panelin isteklerini (yükseltme, rota kaynakları) yerine getirir. |
| `/var/lib/ployrix-gateway` | ACME verisi ve son geçerli yapılandırma. |
| `/var/lib/ployrix-gateway-admin` | Panel hesapları, oturumlar, geçmiş, denetim kaydı. |
| `/var/log/ployrix-gateway` | İsteklerin günlüğü: `access.log` ve ondan önceki dolu dosyalar ([Erişim günlüğü](/tr/operate/observability/#erişim-günlüğü)). |

Gateway'in yönetim API'si bir Unix soketinde, `/run/ployrix-gateway/admin.sock` üzerinde dinler; hiçbir ağ portunda değil. Panel, TLS'li bir host adı verene kadar `127.0.0.1:9443` üzerinde dinler. Bilgisayarınızdan ulaşmak için: `ssh -L 9443:127.0.0.1:9443 sunucu`, sonra `http://127.0.0.1:9443` adresini açın (panel başka bir adresi reddeder).

Durumu istediğiniz an görün:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status    # her kip
sudo ployrix-gateway-installer status                                 # panel ve terminal kipi, indirme yapmadan
```

## Yükseltme, onarım, kaldırma

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh                                # son sürüme günceller
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- repair                   # hizmetleri yeniden yazar ve başlatır
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall                # veriyi korur
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall --purge        # veriyi ve servis hesaplarını da siler
```

Aynı satır her kipte çalışır. Önce bir sürüm indirip doğrular: güncelleme için son sürümü; `repair`, `uninstall` ve `status` için kurulu olan sürümü. Panel ve terminal kipinde `sudo ployrix-gateway-installer repair`, `uninstall` ve `status` aynı işi indirme yapmadan görür.

Elinizde sürüm klasörü varsa kurulum programını o klasörde çalıştırın: yeni sürümün klasöründe `sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade`, kurulu sürümün klasöründe `repair`, `status` ya da `uninstall`.

Düz bir `uninstall`, geride bıraktıklarının (veri klasörleri, isteklerin günlüğü, oluşturduğu hesaplar, değiştirilen dosyalar, `/etc/ployrix-gateway/tls` içindeki panel sertifika dosyaları) küçük bir kaydını tutar. Sunucuda kurulum programının kopyası kalmaz. Veri klasörlerini, günlüğü ve hesapları sonradan silmek için yukarıdaki son satırı çalıştırın: o kaydı okur (düz `uninstall` bitince bu satırı yazdırır). Çalışan bir kurulumda `uninstall --purge` bunları tek seferde siler. Her iki sırada da kurulumdan sonra değiştirdiğiniz dosyalar korunur, bir hesap yalnızca kurulum programının verdiği kullanıcı kimliğini (UID) hâlâ taşıyorsa silinir ve çıktı korunanları adlarıyla bildirir.

`repair` ve yeniden kurulum systemd birimlerini yeniden yazar (headless bir yeniden kurulum `gateway.json` dosyasını da yazar). Orada sizin değiştirdiğiniz bir dosya önce sonuna `.bak` eklenmiş aynı ada kopyalanır (örneğin `/etc/systemd/system/ployrix-gateway.service.bak`) ve çıktı bu kopyayı adıyla bildirir. Uninstall ve purge bu kopyalara dokunmaz. Yeni bir sürümün yeni seçenekleri olabileceği için `upgrade` de birimleri yazar; ama gateway'in sizin değiştirdiğiniz birimini olduğu gibi bırakır ve onda eksik olan seçenekleri adlarıyla bildirir. Kendi seçeneklerinizin yeri, kurulum programının hiç dokunmadığı bir ek dosyadır (drop-in, `sudo systemctl edit ployrix-gateway`).

### Düz bir uninstall sonrasında yeniden kurulum

İlk seferki gibi yeniden kurun: sihirbazla ya da `install --answers answers.json` ile. Yeni kurulum, düz bir `uninstall` komutunun koruduklarını kaydının (`/etc/ployrix-gateway/uninstalled.json`) adlandırdığı biçimde yeniden kullanır: panelin hesapları parolaları ve ikinci doğrulama adımlarıyla, ayarları ve yapılandırma geçmişi, ayrıca gateway'in durumu. Korunan yapılandırma kendi sürümüyle gateway'e yeniden gönderilir; böylece geçmiş 1. sürümden yeniden başlamaz (gateway bunu reddederdi), korunan sürümden devam eder. Yanıtlardaki panel adresi ve SMTP ayarları korunanların üzerine yazılmaz; bunları panelde değiştirin.

**Panel, erişildiği biçimde sunulur.** Uninstall panele nasıl erişildiğini kaydeder (kayıttaki `exposure`: `panel_host`, `panel_port`, `http_port`, `https_port`, `tls`) ve yeniden kullanım paneli tam olarak öyle sunar: panel biriminin `--public-url` ve `--proxy-socket` değerleri, gateway'in panel soketine giden yönlendirmesi ve `__Host-` oturum çerezi birbirine bağlıdır. Korunan değerleri almak için bu anahtarları yanıtlara yazmayın (çıktı `The kept panel is served as it was: …` der) ya da eskisi gibi verin. Başka bir erişim isteyen yanıtlar (örneğin kendi ana makine adındaki bir panelden sonra TLS'siz loopback'teki panel) hiçbir şey değişmeden reddedilir; mesaj korunan değerleri verilecek anahtarlar olarak adlandırır ve yeni yanıtlarla baştan başlamak için `--fresh` önerir. Bu karşılaştırma yanıtların genel denetiminden önce yapılır; bu yüzden korunan bir ana makine adı için `"tls": null`, "the panel's hostname needs a certificate" yerine korunan sertifikayı ve `--fresh` seçeneğini adlandırır. Kurulum programının kurulu bir panele erişimi sonradan değiştiren bir komutu yoktur. Sihirbazdaki "Keep the existing accounts" panel ana makine adı ve sertifika adımlarını atlar ve korunan değerleri gösterir. `exposure` içermeyen bir kayıt (onu daha eski bir kurulum programı yazmıştır) panel kipinde yeniden kullanılmaz.

**Portlar korunan yapılandırmanınkilerdir.** Panel ve terminal kiplerinde gateway, uninstall öncesinde nerede dinliyorsa yine orada dinler. 8080 portundan 80 portuna taşındıysa bu, `http_port` ne derse desin 80 portudur. Çıktı ve sihirbaz bu portları gösterir. Birini başka bir program kullanıyorsa kurulum programı o programı adlandırır ve hiçbir şey kurmaz.

**Panelin sertifika dosyaları da korunur.** Panelin ana makine adı sertifikasını dosya olarak aldıysa korunan yapılandırma `/etc/ployrix-gateway/tls/admin-panel.crt` ve `.key` dosyalarını adlandırır ve gateway onlarsız bu yapılandırmayla başlamaz; bu yüzden düz bir `uninstall` onları SHA-256 değerleriyle birlikte kayda geçirip korur. Yanıtları sertifika dosyası veren bir yeniden kurulum onları denetlemeden değiştirir ve çıktısı korunan dosyaların denetlenmediğini ve kullanılmadığını söyler; korunan erişimi alan bir yeniden kurulum onları denetledikten sonra olduğu gibi kullanır: kayıt onları adlandırır, her biri kayıttaki SHA-256 değerinin söylediğini tam olarak içerir, klasörler ve sertifika root'a aittir ve başkası yazamaz, anahtar root'a ya da gateway'in hesabına aittir ve kipi 0600'dür, hiçbir bağ izlenmez. Korunan yapılandırma, panelin yönlendirmesi dahil, olduğu gibi sunulur. Dosyalar yoksa ya da denetimden geçmezse kurulum hiçbir şey değişmeden reddedilir: sertifikayı yanıtlarda verin ya da `--fresh` ile baştan başlayın. `--fresh` onları hiçbir zaman benimsemez: bunu söyler ve onları kullanılmadan olduğu gibi bırakır (dosya veren yanıtlar onları değiştirir).

**Önce korunan verinin kime ait olduğu denetlenir.** Uninstall, `ployrix-gateway` ve `ployrix-gw-admin` hesaplarının kullanıcı ve grup kimliklerini (UID, GID) kaydeder. Kaydın kendisine yalnızca root'un bıraktığı gibiyse güvenilir: hiçbir bağ izlenmeden okunur, en fazla 1 MiB'tır, kendisi ve `/etc/ployrix-gateway` root'a ait olmalı ve grup ya da başkaları yazamamalıdır. Root `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` ya da `/var/lib/ployrix-gateway-geoip` içinde bir şey açmadan önce kurulum programı şu durumlarda reddeder: kayıtlı bir kimlik artık başka bir hesaba ya da gruba aittir (sonradan kurulan bir paket, silinmiş bir servis hesabının kimliğini almış olabilir ve o hesap veriyi değiştirmiş olabilir); kayıtta kimlik yoktur (onu daha eski bir kurulum programı yazmıştır); ya da klasörlerden birinde sembolik bağ, FIFO, soket veya aygıt dosyası, ikinci adı olan bir dosya (hard link), bağlanmış (mount) bir şey, bu kimliklerden ya da root'tan başkasına ait bir öğe, grubun veya başkalarının yazabildiği ya da setuid veya setgid biti olan bir öğe vardır. Bu taramadan önce `install` bu klasörlerin her birini yalnızca root'a verir (root:root 0700); böylece hâlâ bir servis hesabıyla çalışan hiçbir şey, root onu değerlendirip açarken klasörü değiştiremez. Klasörün önceki sahibi ve kipi, klasörün tepesi gibi değerlendirilir; kurulum reddedilirse ya da başarısız olursa geri konur (geri alma kaydı klasör değiştirilmeden önce tutulur). Her klasör, onu okuyan ilk birim başlamadan hemen öncesine kadar root'ta kalır (gateway'in durumu ve ülke veritabanları gateway'den önce, çünkü gateway ikisini de okur; panelin verisi panelden önce); sonra, önceki kipi ne olursa olsun, temiz bir kurulumun bıraktığı gibi geri verilir: `/var/lib/ployrix-gateway` ve `/var/lib/ployrix-gateway-admin` kendi hesaplarına 0700 kipiyle, `/var/lib/ployrix-gateway-geoip` `ployrix-gw-admin:ployrix-gateway` 0750 olarak (gateway ülke veritabanlarını okur), içlerindeki her şey klasörün hesabına; her ülke veritabanı da panelin kendi indirmesinin bıraktığı gibi, `ployrix-gw-admin:ployrix-gw-admin` 0644. Kurulum bu arada öldürülürse (`kill -9`, elektrik kesintisi) klasörler root:root 0700 kalır ve kurulum kaydı olmaz; `repair` ve diğer komutlar o zaman `an install was interrupted; run the same `install` again` der ve aynı `install` komutu kurtarır; `status` bulduğu korunan veriyle birlikte `Not installed.` der ve `install`'u yeniden çalıştırmanın o veriyle devam ettiğini söyler. Panelin veritabanı ancak bundan sonra ve önce salt okunur açılır: hiçbir şey taşınmaz (migration çalışmaz), veritabanı ya da anahtar oluşturulmaz ve yanına hiçbir şey yazılmaz. Anahtar, veritabanı ve write-ahead log'u her biri bir kez, bağ izlenmeden ve beklemeden (`O_NOFOLLOW|O_NONBLOCK`) açılır, tek adlı normal dosya olmalı (yerlerindeki bir FIFO hemen reddedilir), panelin hesabına (hesap henüz yoksa uninstall'un kaydettiği kullanıcı kimliğine) ya da root'a ait olmalıdır; anahtar en fazla 64 KiB, veritabanı ve log'u her biri en fazla 1 GiB okunur (daha büyük bir dosya ya da kopyalanırken sınırı aşan bir dosya dosyayı, sınırı ve `--fresh`'i adlandırarak reddedilir) ve aynı tanımlayıcılardan root'un bu çalıştırmaya ait klasörüne, `/run/ployrix-gateway-installer/<süreç kimliği>` içine kopyalanır (0700, systemd sistemlerinde bellekte, hiçbir zaman `/tmp` değil); yalnızca kopya okunur, böylece denetimden sonra değiştirilen bir ad hiç açılmaz. Korunan hesapların özeti (gözetimsiz denetim ve sihirbazın "Earlier installation" ekranı) siz karar vermeden önce hiçbir şeyi değiştirmez, bu yüzden klasörleri root'a vermez: veritabanını yalnızca bu yolla okur. Çalıştırmanın klasörü kurulum programı bittiğinde, başarılı olsun ya da reddetsin, silinir; çöken ya da durdurulan çalıştırmaların klasörlerini bir sonraki çalıştırma siler. Böylece özet ve karardan önceki her denetim korunan klasörlere hiçbir şey yazmaz. Şeması panelin kendi migration'larının oluşturduğundan herhangi bir biçimde farklı olan veritabanı reddedilir (her nesnenin türü, adı, tablosu ve boşluklar dışında metni ile SQLite'ın sanal ve gölge tablolarıyla birlikte tablo listesi, bellekte yeniden çalıştırılan migration'larla karşılaştırılır; içindeki kod root olarak çalışırdı) ve root'un bağlantıları `PRAGMA trusted_schema=OFF` ile çalışır. Bir saldırıdan şüpheleniyorsanız `--fresh` ile baştan başlayın; oturumları sonlandırmak birinin veriye koyduğunu geri almaz. Uninstall'dan sonra silinmiş bir servis hesabı, kayıtlı kimliği hâlâ boşsa o kimlikle yeniden oluşturulur ve çıktı bunu söyler: arada başka bir hesap o kimliği almış olabilirse baştan başlayın.

**Korunan hesaplar sessizce tutulmaz, gösterilir.** Gözetimsiz kurulumda yönetici parolası gerekmez ve çıktı korunanları listeler: `Kept existing accounts: owners <e-postalar>; <n> other account(s); <n> live API token(s) and <n> session(s)`. Yanıtlardaki `admin_email` korunan bir sahip değilse bir `WARNING:` satırı bunu söyler: o adres için hesap oluşturulmaz. `--admin-password-file` ile yapılan bir yeniden kullanım reddedilir, çünkü o parola kullanılmazdı; mesaj iki yolu da açıklar: `--keep-accounts` korunan hesapları yine de tutar, `--fresh` (aşağıda) verdiğiniz sahiple baştan başlar. Varsayılan olarak yeniden kullanım korunan bütün oturumları sonlandırır, korunan bütün API belirteçlerini iptal eder, kullanılmamış parola sıfırlama bağlantılarını ve düğüm kayıt davetlerini geri çeker; hesaplar, parolalar ve ikinci doğrulama adımları kalır. `--keep-sessions` onları çalışır bırakır. Bu, panel başlamadan önceki son adımdır; böylece panel hiçbir zaman eski bir oturuma hizmet vermez. İptal, panel deposunun tek bir işleminde (transaction) yapılır; ortada çıkan bir hata hiçbir şeyi iptal etmez. Bu adımdan önce başarısız olan ya da reddedilen bir yeniden kullanım `No sessions or tokens were revoked.` der; bu adımdan sonra başarısız olan bir yeniden kullanım, bu iptallerin geçerli kaldığını söyler (`Not undone: …`). Korunan panele kayıtlı uzak gateway düğümlerinin yönetim sertifikaları geçerli kalır: çıktı ve sihirbaz sayılarını verir; bir düğümünkini iptal etmek için onu panelde (Nodes) ya da `sudo ployrix-gateway-admin node remove <ad>` ile kaldırın. Sihirbazda "Earlier installation" ekranı kipten hemen sonra, sahiple ilgili hiçbir sorudan önce gelir: sahipleri, diğer hesapları, geçerli API belirteçlerini ve oturumları gösterir ve iki seçenek sunar: "Keep the existing accounts" (sahip, parola ve iki adımlı doğrulama adımları atlanır; "End the kept sessions and revoke the kept API tokens, reset links and node invites" kutusu işaretlidir, `r` ya da bir tıklama işareti kaldırır) veya "Start fresh" (`--fresh` ile aynı, sahip adımlarıyla). Özet ekranı ardından "Kept existing accounts: …" der.

Kurulum programı ayrıca hiçbir şeyi değiştirmeden şu durumlarda da reddeder: `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` ya da `/var/lib/ployrix-gateway-geoip` var ama hiçbir uninstall kaydı onu adlandırmıyor, panelin verisi başka bir kipe (terminal ya da panel) ait ya da etkin bir sahibi yok, ya da gateway'in durumu (`/var/lib/ployrix-gateway`) panelin verisinin göndereceğinden daha yeni bir yapılandırma sürümü çalıştırmış (örneğin yalnızca panelin klasörünü taşıdıysanız). Her ret klasörü adlandırır, nedenini söyler ve baştan başlatan komutu verir:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --fresh --answers answers.json --admin-password-file pw.txt
```

`--fresh`, `/var/lib/ployrix-gateway-admin`, `/var/lib/ployrix-gateway` ve `/var/lib/ployrix-gateway-geoip` klasörlerini `<klasör>.old-<1970'ten beri saniye>` adıyla kenara taşır ve yeni bir sahiple kurar; hiçbir şey silinmez, taşınan klasörleri saklamak ya da silmek size kalır.

Bkz. [Güncelleme ve geri alma](/tr/manage/updates/).

Tüm ayrıntılar: [INSTALLER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md) ve [STANDALONE.md](https://github.com/ployrix/gateway/blob/main/docs/STANDALONE.md).
