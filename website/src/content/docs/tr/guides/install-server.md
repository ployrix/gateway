---
title: Sunucuya kurulum
description: Ployrix Gateway'i tek satırlık kurulum programıyla bir Linux sunucuya ekran ekran kurun; panel, terminal ve başsız (headless) kip anlatılır.
---

Bu rehberde Ployrix Gateway'i tek bir komutla bir Linux sunucuya kuracaksınız. Kurulum programı terminalde birkaç soru sorar, sonra gateway'i bir sistem hizmeti olarak kurar. Sonunda gateway çalışır, sunucu açılırken başlar ve onu nasıl yöneteceğinizi bilirsiniz.

systemd'li bir Linux sunucu (x86_64 veya aarch64), root erişimi (`sudo`) ve boş 80 ile 443 portları gerekir. Bu portları kullanan başka bir web sunucusu şimdilik kalabilir: bkz. [Başka bir web sunucusunun yanında](#başka-bir-web-sunucusunun-yanında). Yönetim panelini gerçek bir adreste çalıştırmak istiyorsanız DNS kaydı sunucuyu gösteren bir host adına da ihtiyacınız var.

## Başlamadan önce: bir kip seçin

Kurulum programı hangi kipi istediğinizi sorar. Fikrinizi değiştirirseniz sonradan yeniden kurabilirsiniz.

| Kip | Ne çalışır | Nasıl yönetirsiniz | Ne zaman seçilir |
|---|---|---|---|
| Gateway + Yönetim Paneli (`panel`) | Gateway ve yönetim paneli (bir web arayüzü). | Tarayıcıdan. Her değişiklik geri alınabilen numaralı bir sürüm olarak kaydedilir. Hesaplarda iki adımlı giriş vardır. | Web arayüzü ve birden çok kişi istiyorsanız. |
| Gateway + terminalden yönetim (`terminal`) | Gateway ve web sayfası ile ağ portu olmayan bir yönetim hizmeti. | Sunucuda `sudo ployrix-gateway manage` ya da CLI komutlarıyla. Panelle aynı geçmiş ve geri alma. | Terminalde çalışıyorsanız ve savunmanız gereken bir web arayüzü istemiyorsanız. |
| Yalnızca gateway (`headless`) | Yalnızca gateway. | `/etc/ployrix-gateway/gateway.json` dosyasını düzenleyip `sudo systemctl reload ployrix-gateway` çalıştırırsınız. | En küçük kurulumu istiyorsanız ve dosyayı kendi araçlarınızla yönetiyorsanız. |
| Ployrix Platform'a bağlan | Bu kurulum programı hiçbir şey kurmaz. | Sunucuyu bir Ployrix kontrol düzlemi yönetir. Kurulum programı, sunucuyu Ployrix panosunda eklemenizi ve gösterdiği ajan komutunu çalıştırmanızı söyler. | Ployrix platformunu kullanıyorsanız. |

## 1. Kurulum programını çalıştırın

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh
```

Bu komut sırasıyla şunları yapar:

1. Sunucuyu denetler: Linux, `x86_64` veya `aarch64`, systemd, root ve gereken araçlar (OpenSSL 3 veya daha yenisi, ayrıca `curl`). Bir şey eksikse hangisi olduğunu söyler; bu noktada henüz hiçbir şey indirilmemiştir.
2. En son sürümü yalnızca HTTPS üzerinden, özel bir geçici klasöre indirir.
3. Sürümü doğrular: `manifest.json` dosyasının Ed25519 imzasını betiğe yazılı sürüm anahtarıyla denetler, sonra her programın SHA-256 özetine bakar. Bu doğrulama geçmeden indirilen hiçbir şey çalışmaz.
4. Etkileşimli kurulum programını terminalinizde başlatır.
5. Geçici klasörü siler.

Önce betiği okumak mı istiyorsunuz? İndirin, okuyun, deneyin, sonra çalıştırın:

```bash
curl -fsSLo install.sh https://github.com/ployrix/gateway/releases/latest/download/install.sh
less install.sh
sh install.sh --dry-run      # download and verify only, change nothing
sudo sh install.sh
```

Hiçbir şey kurmadan sunucuyu denetlemek için: `curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- check`.

## 2. Kurulum programının sorularını yanıtlayın

Kurulum programı her adım için bir ekran gösterir. Başlıkta ne kadar ilerlediğiniz ("Step 6 of 16") bir ilerleme çubuğuyla görünür. Toplam kipe bağlıdır: panel kipinde panel host adı yoksa 16, varsa 17, terminal ve headless kipte 9 adım. 3. adımdan sonra seçiminize uyar. En az 100 sütun genişliğindeki bir terminalde adımları listeleyen bir kenar çubuğu da çıkar. "Service installation" adımına kadar sisteme hiçbir şey yazılmaz.

Her ekranda geçerli tuşlar:

| Tuş | İşlem |
|---|---|
| `Enter` | Sonraki adım (ekranda birkaç alan varsa sonraki alan). |
| `Esc` | Bir adım geri. İlk adımda ve özet ekranında `Esc` çıkar. |
| `Tab`, `↑`, `↓` | Alanlar arasında gezinme. |
| `←`, `→` | Seçenekler arasında seçim. |
| `Ctrl+U` | Alanı temizleme. |
| `Ctrl+C` | Çıkış. |

Fare de çalışır: bitmiş bir adıma dönmek için ona tıklayın ya da bir seçeneğe veya alana tıklayın.

### Adımlar, tek tek

| # | Ekran | Ne görürsünüz | Ne yaparsınız |
|---|---|---|---|
| 1 | System requirements | İşletim sistemi, mimari, root, systemd ve önceki bir kurulum için denetimler. | `Enter`. Bir denetim başarısızsa (başarısız olarak işaretlenir) önce onu düzeltin. Bir kurulum zaten varsa çıkın; onun yerine `upgrade`, `repair` veya `uninstall` çalıştırın. |
| 2 | Port conflicts | 80, 443 (panel için 9443) portlarının boş olup olmadığı, dolu olanı hangi programın kullandığı ve başka bir web sunucusunun ya da vekil sunucunun çalışıp çalışmadığı. | `Enter`. Dolu bir port için adım başka bir port sorar ve 8080 ile 8443'ü önerir ([Başka bir web sunucusunun yanında](#başka-bir-web-sunucusunun-yanında)). Ya da programı durdurun, sonra yeniden bakması için `Esc` ve `Enter`. |
| 3 | Installation mode | Yukarıdaki dört kip. | `←` `→` ile seçin, `Enter`. |
| 4 | Installation directories | Kurulum programının kullanacağı sabit sistem yolları. | Okuyun, sonra `Enter`. Değiştiremezsiniz: hizmetlerin yalıtımı bunlara bağlıdır. |
| 5 | Gateway hostname | Bu gateway için günlüklerde ve metriklerde görünen bir ad. | Harf, rakam, nokta, tire veya alt çizgiden oluşan bir ad yazın. Sunucunun adıyla önceden doldurulmuştur. |
| 6 | Admin panel address (panel kipi) | "Panel hostname" ve "Local port of the panel process". | Bir host adı (örneğin `admin.example.com`), gateway'in paneli 443. portta (ya da 2. adımda seçtiğiniz portta) HTTPS ile sunmasını sağlar. Boş bırakırsanız panel yalnızca `127.0.0.1` üzerinde dinler ve ona SSH ile ulaşırsınız. Bu durumda HTTPS listener'ını (443 portu) ve otomatik sertifikaları, panelde eklediğiniz ilk alan adı getirir ([www ve HTTP yönlendirme](/tr/guides/redirects/#panelden-ya-da-komut-satırından)). Yerel port varsayılan olarak `9443`'tür (1024 ile 65535 arası). |
| 7 | TLS certificate (host adı olan panel kipi) | İki seçenek: Let's Encrypt veya sertifika dosyaları. | Let's Encrypt: bir iletişim e-postası yazın, Let's Encrypt şartlarını kabul etmek için `Ctrl+T`'ye basın, sonra `Enter`. 80. portun erişilebilir olması ve host adının DNS kaydının buraya işaret etmesi gerekir. Dosyalar: sertifikanın (tam zincir, PEM) ve özel anahtarın mutlak yollarını yazın. |
| 8 | Administrator email (panel kipi) | İlk sahibin (owner) adresi. | Yazın. |
| 9 | Administrator password | Gizlenmiş bir alan. | 12 veya daha çok karakterli bir parola yazın. En iyisi bir parola cümlesidir; parola yöneticisinden yapıştırmak da olur. Zayıf parolalar ve bilinen veri ihlallerinde görülenler reddedilir. |
| 10 | Confirm password | Gizlenmiş bir alan. | Yeniden yazın. |
| 11 | Two-factor authentication | Terminalde çizilen bir QR kodu. Küçük bir pencerede önce ve tek başına gelir; `Tab` onu yeniden gösterir. Kod alanının yanında `Key:` satırı aynı sırrı metin olarak gösterir. | Kodu bir kimlik doğrulama uygulamasıyla okutun (ya da anahtarı yazın), sonra uygulamanın gösterdiği kodu girin. Kurulum programı devam etmeden önce onu denetler; yanlış kodda "that code does not match" görürsünüz ve bir sonraki kodu denersiniz. |
| 12 | Recovery codes | Bir kez gösterilen, tek kullanımlık on kod ve `[ ] I saved them` kutusu. | Güvenli bir yere kaydedin, sonra `s`'ye basın (kutu `[x]` olur), ardından `Enter`'a. |
| 13 | Email (SMTP) (panel kipi) | "No email (reset passwords with the local command)" veya "Send email through an SMTP server". | `←` `→` ile seçin. SMTP için: host, port (varsayılan 587), güvenlik (`tls`, `starttls`, `none`; varsayılan `starttls`), kullanıcı adı, parola (boş: yok), gönderen adresi. E-posta parola sıfırlama ve güvenlik bildirimleri için kullanılır. |
| 14 | Firewall and network | "TCP 80 and 443 must be reachable from clients" notu ve güvenlik duvarı için tek satır: `no active ufw, firewalld or nftables rules found` ya da bulunanlar ve TCP 80 ile 443'e izin veren komutlar. Let's Encrypt ile ayrıca "CA certificates": sistemde bir CA paketi (örneğin `/etc/ssl/certs/ca-certificates.crt`) yoksa bir uyarı, çünkü gateway o zaman sertifika alamaz. | Kurulum programı güvenlik duvarınızı asla değiştirmez. Gerekirse önerilen komutları kendiniz çalıştırın, sonra `Enter`. |
| 15 | Service installation | "Ready to install:" ve altında kip, sunucu adı, panel adresi, sahip (`two-factor on`), e-posta ve portlar. | Kurmak için `i`'ye basın. Sistemi değiştiren tek adım budur. Herhangi bir parça başarısız olursa yapılan değişiklikler geri alınır, geri alınamayan varsa söylenir. |
| 16 | Health checks | Ayrı bir ilerleme ekranı yoktur: `i`'den sonra buraya gelirsiniz. Yapılan adımlar ve her birinin yanında bir onay işareti görünür (panel kipinde: sürümü okuma, hizmet hesaplarını oluşturma, programları kurma, yönetim belirtecini yazma, yöneticiyi oluşturma, systemd birimlerini yazma, gateway'i ve paneli başlatıp sağlıklarını denetleme, kurulumu kaydetme). Sürüm anahtarı olmadan derlenmiş bir kurulum programı en üste `WARNING: --allow-unsigned` satırı ekler. | `Enter`. |
| 17 | Summary | Nereden giriş yapacağınız ve kurtarma yolları (aşağıya bakın). | Çıkmak için `Enter` veya `q`. |

Panel kipinde kurulum programı ayrıca statik site yüklemelerini sorar ("Static site uploads" ekranı). Varsayılan yanıt kapalıdır: açıksa panel, gateway'in statik bir site için sunduğu dosyaları yazabilir ([Statik dosya sunma](/tr/guides/static-files/#siteyi-güncelleme)). Buradaki ve tablodaki adım sayıları bu soruyu içermez; onunla panel kipinde bir adım daha vardır.

Panelin verisini koruyan düz bir `uninstall` sonrasında kipten sonra "Earlier installation" ekranı gelir: korunan sahipleri, diğer hesapları, geçerli API belirteçlerini ve oturumları gösterir; "Keep the existing accounts" (panel ana makine adı, sertifika, sahip, parola, iki adımlı doğrulama, kurtarma kodu ve e-posta adımları atlanır ve korunan panel erişimi gösterilir; "End the kept sessions and revoke the kept API tokens, reset links and node invites" kutusu işaretlidir, `r` ya da bir tıklama işareti kaldırır) ya da "Start fresh" (yukarıdaki adımlar, `install --fresh` gibi) seçilir. Tablo bu ekranı da saymaz; bkz. [Düz bir uninstall sonrasında yeniden kurulum](#düz-bir-uninstall-sonrasında-yeniden-kurulum).

Host adı olan panel kipi 17 adımın hepsini içerir. Host adı olmayan panel kipi 7. adımı atlar; bu yüzden ondan sonraki her ekranın başlığındaki numara bir eksiktir (yönetici e-postası "Step 7 of 16", özet "Step 16 of 16"). Terminal ve headless kipler 6 ile 13 arası adımları atlar ve 9 adımdan oluşur: sistem gereksinimleri, portlar, kip, dizinler, hostname, güvenlik duvarı, hizmet kurulumu, sağlık denetimleri, özet.

Özet kipe göre değişir. Host adı olmayan panel: kendi bilgisayarınızda çalıştıracağınız `ssh -L` komutu (SSH ile kurduysanız kullanıcınız ve sunucunun adresi içinde hazır gelir), ardından "open `http://127.0.0.1:9443` and sign in as <e-postanız>", `ployrix-gateway-installer status` ve "Locked out? On this server: `ployrix-gateway-admin user reset-password <email>`". Terminal: "Manage it on this server: `sudo ployrix-gateway manage`" ve yönetim soketi. Headless: "Edit `/etc/ployrix-gateway/gateway.json` and run `systemctl reload ployrix-gateway`". Portlar 80 ve 443 değilse özet onlara nasıl geçileceğini de söyler.

Kurulum 15. adımda başarısız olursa sebebi ve ardından `Everything the installer changed was undone.` satırını görürsünüz. Bkz. [Sorun giderme](/tr/operate/troubleshooting/).

### Başka bir web sunucusunun yanında

80 ya da 443 portunu NGINX, Apache ya da başka bir program kullanıyorsa gateway'i onun yanına kurabilir, deneyebilir ve sonra geçiş yapabilirsiniz. 2. adım programın adını söyler ve başka portlar sorar. Siteleriniz olduğu gibi çalışmaya devam eder.

Gateway 80 portunu alana kadar:

- Yeni sitelerinizi seçtiğiniz portta düz HTTP ile sunar. Birini sunucuda deneyin: `curl -si -H 'Host: example.com' http://127.0.0.1:8080/`.
- Sertifika almaz, çünkü Let's Encrypt 80 portuna sorar. HTTPS'li siteleri geçişten sonra ekleyin: o zamana kadar `domain add` onları geri çevirir (`--no-https` düz HTTP ile ekler), içe aktarma da raporunda adlarını verir. Host adı ve Let's Encrypt sertifikası olan bir panel de geçişten sonra açılır; host adı olmayan panel hemen çalışır.

Geçmek için öteki sunucuyu kalıcı olarak durdurun ve gateway'in listener'ının (dinleyici) adresini değiştirin. Aşağıdaki örnek NGINX ve 8080 portu içindir, panel ya da terminal kipinde:

```bash
sudo systemctl disable --now nginx
sudo ployrix-gateway config export --output gateway.json
sudo sed -i 's/"0\.0\.0\.0:8080"/"0.0.0.0:80"/' gateway.json
sudo ployrix-gateway config apply gateway.json
sudo rm gateway.json
```

Bu dosyada, parola özetleri (hash) dahil bütün yapılandırma vardır. `--output` ile yazıldığında onu yalnızca sahibi okuyabilir; son satır da dosyayı siler.

Bundan sonra eklediğiniz HTTPS'li ilk site 443 portundaki listener'ı getirir. Headless kipte adresi `/etc/ployrix-gateway/gateway.json` içinde değiştirin ve `sudo systemctl reload ployrix-gateway` çalıştırın; orada HTTPS listener'ını kendiniz yazarsınız.

Host adı olan bir panel kurulduğu portta kalır (`https://admin.example.com:8443`): kurulum programının bunu değiştiren bir komutu yoktur. O paneli 443 portunda istiyorsanız portları kurulumdan önce boşaltın. Geçişten sonra sertifikası kısa sürede gelmezse isteyin: `sudo ployrix-gateway certificate renew admin-panel`.

## 3. Kurulumdan sonra

Ne yapacağınız kipe bağlıdır.

**Panel kipi.** Özetteki adresi açın ve 8. ile 9. adımdaki e-posta ve parolayla, ayrıca kimlik doğrulama uygulamanızın koduyla giriş yapın (bir kurtarma kodu da bir kez işe yarar). Panel host adı yoksa önce SSH tünelini açın (özet, komutu kopyalamaya hazır gösterir), sonra `http://127.0.0.1:9443` adresine gidin. Tam olarak bu adresi kullanın ve bilgisayarınızda 9443. portu tutun: panel başka bir adreste açılan sayfaları reddeder ("this page is not open at the panel's address"):

```bash
ssh -L 9443:127.0.0.1:9443 your-server
```

**Terminal kipi.** Yönetim hizmetinin web sayfası yoktur ve hiçbir portta dinlemez. Sunucuda terminal arayüzünü açın:

```bash
sudo ployrix-gateway manage
```

Bkz. [Terminal arayüzünden yönetim](/tr/manage/terminal-ui/).

**Headless kip.** Kurulum programı, 80. portta `web` adlı tek bir listener (dinleyici) içeren küçük bir `/etc/ployrix-gateway/gateway.json` yazdı. Düzenleyin, denetleyin, yeniden yükleyin:

```bash
sudo nano /etc/ployrix-gateway/gateway.json
ployrix-gateway --check-config /etc/ployrix-gateway/gateway.json
sudo systemctl reload ployrix-gateway
```

İlk sitenizi [Bir siteyi HTTPS arkasına alma](/tr/guides/https-lets-encrypt/) rehberini izleyerek ekleyin.

Kurulu olanı ve çalışanı denetleyin. Gateway'i kuran satır bunu her kipte yapar. Panel ve terminal kipinde kurulum programı sunucuda da kalır; onunla indirme gerekmez:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- status    # her kip
sudo ployrix-gateway-installer status                                 # panel ve terminal kipi
```

Kipi ve her hizmetin etkin olup olmadığını yazar. Hizmetler systemd birimleridir: `ployrix-gateway.service` (her kipte), `ployrix-gateway-admin.service` (panel; terminal kipinde yönetim hizmeti) ve bu iki kipte ayrıca, panelin istediği işleri (örneğin yükseltme) yapan `ployrix-gateway-host.path` ile `ployrix-gateway-host.service`.

Her şeyin yeri: programlar `/usr/local/bin` içinde, yönetim belirteci ve kurulum kaydı (`install.json`) `/etc/ployrix-gateway` içinde (headless kipte ayrıca `gateway.json`), gateway'in durumu (sertifikalar, son geçerli yapılandırma) `/var/lib/ployrix-gateway` içinde, panelin verileri `/var/lib/ployrix-gateway-admin` içinde, isteklerin günlüğü `/var/log/ployrix-gateway` içindedir. Tam tablo [Kurulum](/tr/install/) sayfasındadır.

## Klavyesiz kurulum (gözetimsiz)

cloud-init, CI veya betikler için yanıtları bir dosyaya yazın ve kurulum programını soru sormadan çalıştırın. Parola, yalnızca sahibinin okuyabildiği bir dosyadan gelir:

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

```bash
(umask 077; printf '%s' 'a long passphrase of your choice' > pw.txt)
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- install --answers answers.json --admin-password-file pw.txt
```

Bu komut `admin.example.com` için Let's Encrypt sertifikalı panel kipini kurar ve ilk sahibi oluşturur. Sahibin henüz ikinci adımı (ikinci faktörü) yoktur: panel ilk girişte bunu ister. Parola dosyası normal bir dosya olmalı ve kipi `600` ya da `400` olmalıdır. Terminal kipi için `"mode": "terminal"` yazın ve parolayı çıkarın. `panel_host` olmadan, etkileşimli kurulumdaki gibi HTTPS listener'ı ve ACME ayarı eklenmez. `"site_uploads": true` statik site yüklemelerini açar. Alışılmış portları başka bir web sunucusu kullanıyorsa `"http_port": 8080` ve `"https_port": 8443` gateway'i başka portlara koyar ([Başka bir web sunucusunun yanında](#başka-bir-web-sunucusunun-yanında)). `install …` yerine `check --answers answers.json` yazarsanız yalnızca denetimler yapılır: dosyadaki portlar için ya da saklanan veriler kullanılacaksa onların yapılandırmasındaki portlar için. Yanıtlardaki yanlışlar da söylenir. Diğer anahtarlar [INSTALLER.md](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md) içinde listelenir.

## Güncelleme, onarım, kaldırma

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh                                # son sürüme günceller
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- repair                   # hizmetleri yeniden yazar ve başlatır
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall                # veriyi korur
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- uninstall --purge        # veriyi ve servis hesaplarını da siler
```

Bu, gateway'i kuran satırdır ve her kipte çalışır. Önce bir sürüm indirip doğrular: güncelleme için son sürümü; `repair`, `uninstall` ve `status` için kurulu olan sürümü. Panel ve terminal kipinde `sudo ployrix-gateway-installer repair`, `uninstall` ve `status` aynı işi indirme yapmadan görür.

İnternet erişimi olmayan bir sunucuda sürüm klasörü kullanın. Kurulum programını o klasörde çalıştırın: yeni sürümün klasöründe `sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade`, kurulu sürümün klasöründe `repair`, `status` ya da `uninstall`. Program klasörde `ployrix-gateway-installer-linux-x86_64` ya da `ployrix-gateway-installer-linux-aarch64` adıyla bulunur; `$(uname -m)` bu sunucuya uygun olanı seçer ve `chmod +x` indirilen dosyayı çalıştırılabilir yapar ([Kurulum](/tr/install/#sürümü-elle-almak)).

Düz bir `uninstall` verinizi ve değiştirilen dosyaları korur ve geride bıraktıklarını (veri klasörleri, isteklerin günlüğü, oluşturduğu hesaplar, değiştirilen dosyalar, `/etc/ployrix-gateway/tls` içindeki panel sertifika dosyaları) kaydeder. Sunucuda kurulum programının kopyası kalmaz. Veri klasörlerini, günlüğü ve hesapları sonradan silmek için yukarıdaki son satırı çalıştırın: o kaydı okur (düz `uninstall` bitince bu satırı yazdırır). Çalışan bir kurulumda `uninstall --purge` bunları tek seferde siler. Kurulumdan sonra değiştirdiğiniz dosyalar her iki durumda da korunur; bir hesap yalnızca kurulum programının verdiği kullanıcı kimliğini (UID) hâlâ taşıyorsa silinir. Çıktı korunanları adlarıyla bildirir.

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

## Sonraki adım

- [Bir siteyi HTTPS arkasına alma](/tr/guides/https-lets-encrypt/)
- [Kurulum sorunları](/tr/operate/troubleshooting/)
