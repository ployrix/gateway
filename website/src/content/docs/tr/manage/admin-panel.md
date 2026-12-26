---
title: Yönetim paneli
description: "Web paneli ve yönetim API'si: ilk giriş, hesaplar ve roller, iki adımlı giriş, geçiş anahtarları, API belirteçleri, oturumlar ve panel programının seçenekleri."
---

Yönetim paneli, gateway için bir web arayüzüdür. Orada rotaları, upstream'leri, sertifikaları, önbelleği, her yapılandırma sürümünün geçmişini ve denetim kaydını görür; JSON düzenlemek yerine formlarla değiştirirsiniz. Komut satırının ve terminal arayüzünün kullandığı bir yönetim API'si de vardır.

Gateway'i birkaç kişi yönetiyorsa ya da her değişikliğin denetlenmesini, numaralı bir sürüm olarak saklanmasını ve denetim kaydına geçmesini, geri almanın da bir tık uzakta olmasını istiyorsanız paneli kullanın. Sonunda panele ulaşabilir, giriş yapabilir, doğru rollerle hesaplar oluşturabilir ve bir betik için belirteç oluşturabilirsiniz. Kurulum programı paneli panel kipinde kurar ([Sunucuya kurulum](/tr/guides/install-server/)). Panel vekil sunucunun parçası değil, ayrı bir programdır: `ployrix-gateway-admin serve`. Panel çalışmasa da vekil sunucu trafiğe hizmet vermeye devam eder.

## Panele ulaşma

Panel kipinde kurulmuş bir sunucuda, ona bir host adı verene kadar panel loopback üzerinde (`127.0.0.1:9443`) dinler. Bilgisayarınızdan bir SSH tüneli kullanın:

```bash
ssh -L 9443:127.0.0.1:9443 server
```

Sonra tam olarak `http://127.0.0.1:9443` adresini açın: bilgisayarınızda 9443. portu tutun ve `localhost` değil `127.0.0.1` kullanın. Panel değişiklikleri, kurulumu ve oturum açmayı yalnızca kendi adresindeki (`--public-url`) sayfalardan kabul eder ve ret iletisi o adresi söyler. Kurulum programına bir panel host adı ve sertifika verdiyseniz, gateway'in kendisi paneli o adda HTTPS ile sunar.

## İlk giriş

Kurulum programı ilk sahibi (owner) cevaplarınızdan oluşturur ve sihirbazı ikinci adımı sizinle birlikte kurar: gösterdiği kurtarma kodlarını saklayın. Soru sormadan yapılan bir kurulumdan sonra panel ilk girişte bir tane kaydetmenizi ister (bkz. [İki adımlı giriş](#i̇ki-adımlı-giriş-ve-geçiş-anahtarları)).

Paneli kendiniz başlatırsanız ve hiç hesap yoksa, panel veri klasöründe (varsayılan `/var/lib/ployrix-gateway-admin`, kip `0600`) `setup-token` adlı bir dosyaya tek kullanımlık bir kurulum belirteci yazar. Paneli açın ve bu belirteçle ilk sahibi oluşturun.

## Panelde neler var

| Bölüm | Orada ne yaparsınız |
|---|---|
| Overview | Gateway'in durumunu ve sağlığını, bu panelden beslenen düğümleri görürsünüz ([Birden çok gateway](/tr/manage/nodes/)). |
| Traffic | Her rotanın saniyedeki istek sayısı ve bir isteğin hangi rotayı izleyeceği. |
| Live requests | Cevaplandıkça istekler ve birinin neden reddedildiği ([Canlı istek izleme](/tr/operate/observability/#canlı-istek-izleme)). |
| Cache | İsabet oranlarına bakar ve temizlersiniz. |
| Doctor | Denetimleri çalıştırır ve gözden geçirilmiş bir düzeltmeyi uygularsınız ([Doctor](/tr/operate/doctor/)). |
| Routing, Changes | Rotalar, upstream'ler, listener'lar, sertifikalar, middleware kümeleri, alan adları, uygulama hazır ayarları, diğer vekil sunuculardan içe aktarma yardımcısı ve karşılaştırma ile geri almalı sürüm geçmişi. |
| Containers | Docker sağlayıcısının okuduğu kapsayıcıları görür ve onlar için etiket yazarsınız. |
| Static sites | Site sürümleri yükler ve bir rotanın hangisini sunacağını seçersiniz. |
| Users and access | Hesaplar, API belirteçleri, oturumlar, denetim kaydı ve güvenlik duruşu (posture) denetimleri. |
| Settings | Sekmeler: Email (SMTP), Alerts ([Uyarılar](/tr/manage/alerts/)), Backups, Modules, System (güncellemeler ve ülke veritabanı) ve My account. |
| API Gateway | Tüketiciler (consumer), analizler ve kimlik sağlayıcıları (modül açıkken). |
| AI Gateway | Sağlayıcılar, modeller, fiyatlandırma, bütçeler, kullanım ve maliyet (önizleme: yalnızca `ai-gateway` özelliğiyle yapılan bir derlemede, yani beta derlemelerinde yok). |
| Web application firewall | Genel bakış, politikalar, olaylar ve WAF uç noktası (modül açıkken). |

Ne gördüğünüz rolünüze bağlıdır: örneğin bir Viewer, Settings sekmelerinden yalnızca ek izin gerektirmeyenleri görür. Kapalı bir modülün bölümleri gizlenir.

Her değişiklik uygulanmadan önce doğrulanır. Reddedilirse hiçbir şey değişmez ve nedenini görürsünüz. Uygulanan her değişiklik, yazanı ve bir notuyla numaralı bir sürümdür; böylece iki sürümü karşılaştırabilir ve geri alabilirsiniz.

## Roller

Her istek sunucuda hesabın rolüne göre denetlenir. Tarayıcıda bir düğmeyi gizlemek güvenlik değildir: sunucu yine de reddeder.

| Rol | Yapabilecekleri |
|---|---|
| Viewer | Durumu, rotaları, sertifikaları ve yapılandırmayı okumak. |
| Operator | Viewer'ın yapabildiği her şey; ayrıca rotaları, upstream'leri ve middleware'leri değiştirmek, sertifikaları yönetmek ve canlı istekleri izlemek. |
| Administrator | Operator'ün yapabildiği her şey; ayrıca hesapları, panel ayarlarını ve güvenlik ayarlarını yönetmek ve denetim kaydını okumak. Yedekler hariç. |
| Owner | Yedekler ve diğer sahipleri yönetmek dahil her şey. |

Bir Administrator yalnızca kendi rolünün altındaki rolleri yönetebilir; bu yüzden Administrator'lar birbirleri üzerinde işlem yapamaz. Kişilere işlerini yapmalarını sağlayan en düşük rolü verin.

Bazı değişiklikler, bir rol yapılandırmayı yazabilse bile sahiplere ayrılmıştır. Bunlar makineye ya da diğer güven sınırlarına dokunanlardır: makine yolları ve sertifika dosyaları, soketler, aynı makinedeki target'lar, dışa giden uç noktalar ve sır dosyaları, bir listener'ın `trusted_proxies`, `trust_all_peers` ve `proxy_protocol` ayarları ve `cluster` eşleri.

Panele gateway üzerinden ulaşılıyorsa, orada kimin cevap vereceğini belirleyen her şey de sahibindir: panelin rotaları, bağlı oldukları listener'lar ve aynı porttaki başka her listener ve host adının sertifikaları. Gateway, panelin host adını hiçbir portta başkasının her host için (`*`) olan rotasına vermez, çünkü tarayıcılar panelin çerezini host'un bütün portlarına gönderir: böyle bir istek 404 alır. Bir Operator yine de paneli ulaşılamaz hale getirebilir, örneğin adres engelleyerek. Sunucunun terminali ve SSH tüneli çalışmaya devam eder.

### Hesapları sunucudan yönetme

```bash
sudo ployrix-gateway-admin user list --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user create ops@example.com --role operator --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user revoke-sessions ops@example.com --data-dir /var/lib/ployrix-gateway-admin
```

`user create`, `--role owner|administrator|operator|viewer` alır ve yeni kişinin parola belirlemesi için tek kullanımlık bir bağlantı yazdırır. `revoke-sessions` bir kişinin her yerdeki oturumunu kapatır; örneğin bir dizüstü bilgisayar kaybolduktan sonra.

## İki adımlı giriş ve geçiş anahtarları

- **TOTP:** bir doğrulama uygulaması. Bir kod yalnızca bir kez çalışır. Beş yanlış denemeden sonra hesap bir süre kilitlenir. Kurulum programı on adet tek kullanımlık **kurtarma kodunu** bir kez gösterir. Onları güvenli bir yere kaydedin.
- **Geçiş anahtarları (passkey):** panel WebAuthn geçiş anahtarlarını destekler. Panelin adresinde IP adresi değil, bir host adı gerekir.
- **Parolalar** uzunluk, çeşitlilik ve bilinen veri sızıntıları açısından denetlenir. Sunucudan yalnızca parolanın SHA-1 özetinin ilk beş onaltılık hanesi çıkar. Dışarıya erişimi olmayan bir sunucuda `--breached-passwords off` kullanın.

Erişiminizi kaybederseniz sunucuda kurtarın (root ya da panelin hesabı gerekir). Her komut 15 dakika geçerli tek kullanımlık bir bağlantı yazdırır:

```bash
sudo ployrix-gateway-admin user reset-password <email> --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin user reset-2fa <email> --data-dir /var/lib/ployrix-gateway-admin
```

## API belirteçleri

Belirteçleri panelde **Users and access**, **API tokens** altında oluşturun. Bir belirteç, sahibinin izinlerinin kapsamla adlandırılan bir alt kümesini taşır:

| Kapsam | İzin verdiği |
|---|---|
| `read` | Durumu, rotaları, sertifikaları ve yapılandırmayı okumak. |
| `config_write` | Rotaları, upstream'leri ve middleware'leri değiştirmek. |
| `certificates` | Sertifikalar ve ACME ayarları. |
| `users` | Hesaplar, roller, oturumlar, başkalarının belirteçleri. |
| `settings` | SMTP, panel ayarları, güvenlik ayarları. |
| `backups` | Yedek oluşturmak ve geri yüklemek. |
| `audit` | Denetim kaydını okumak. |
| `requests` | İstekleri cevaplandıkça, ziyaretçi adresleriyle birlikte izlemek. |

Bir belirtece yalnızca ihtiyaç duyduğu kapsamları ve bir bitiş tarihi verin. Belirteçler yalnızca özet (hash) olarak saklanır: belirteç bir kez gösterilir. Adım adım: [CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/).

:::caution[Yalnızca sahibin yapabildiği değişiklikler `settings` kapsamı ister]
Sahiplere ayrılmış değişiklikler, belirteç bir sahibe ait değilse **ve** `settings` kapsamını taşımıyorsa reddedilir. `settings` olmadan belirteç bir Operator gibi değerlendirilir. Böyle bir belirteci sıradan pipeline'lardan uzak tutun.
:::

## Panel programının seçenekleri

Bunları nadiren yazarsınız: kurulum programı onları servise yazar. Paneli kendiniz çalıştırdığınızda önem taşırlar.

```bash
ployrix-gateway-admin serve --listen 0.0.0.0:9443 --public-url https://admin.example.com \
  --tls-cert cert.pem --tls-key key.pem --gateway-token-file /etc/ployrix-gateway/admin-token
```

| Seçenek | Varsayılan | Anlamı | Yanlış ayarlanırsa |
|---|---|---|---|
| `--data-dir <dir>` | `/var/lib/ployrix-gateway-admin` | Hesaplar, anahtar ve geçmiş. | Kaybederseniz hesaplar ve geçmiş de kaybolur: yedekleyin ([Yedekleme](/tr/manage/backup/)). |
| `--listen <addr:port>` | `127.0.0.1:9443` | Panelin dinlediği yer. `off`, TCP listener'ı yok demektir (`--root-socket` ile kullanın). | Loopback dışında panel HTTPS ister: `--tls-cert` ve `--tls-key` olmadan başlamayı reddeder. |
| `--public-url <url>` | `http://<listen>` | İnsanların açtığı adres. Sıfırlama bağlantıları bunu kullanır; kurulum ve oturum açma dahil her değişiklikte tarayıcının `Origin` başlığı da buna uymalıdır. | Panele ağdan ulaşılabiliyorsa (gateway üzerinden de olsa) `https://` olmalı; `http://` yalnızca `localhost`, `127.0.0.1` ve `[::1]` için geçerlidir. Başka bir adreste (ad yerine IP, `127.0.0.1` yerine `localhost`, başka bir tünel portu) açılan panel oturum açmayı `this page is not open at the panel's address` ile reddeder; ileti beklediği origin'i söyler. Host adı büyük-küçük harf ayrımı olmadan karşılaştırılır (kurulum programı onu küçük harfle yazar). |
| `--gateway-admin <addr or unix:/path>` | `127.0.0.1:9901` | Gateway'in yönetim API'si (yalnızca loopback ya da soket). | |
| `--gateway-token-file <file>` | yok | Gateway'in yönetim belirteci. | Olmadan panel gateway'i yönetemez. |
| `--tls-cert`, `--tls-key` | yok | HTTPS sunar. | |
| `--allow <ip[/bits]>` | herkes | Yalnızca bu istemciler bağlanabilir. Tekrarlanabilir. | Kendi adresinizi dışarıda bırakmak. |
| `--trusted-proxy <ip>` | yok | Bu vekil sunucudan gelen `X-Forwarded-For` başlığına güvenir. | Denetlemediğiniz bir vekil sunucu istemci adreslerini sahte gösterebilir. |
| `--root-socket <path>` | yok | Root'un belirteç olmadan yönettiği bir Unix soketi (panel ve terminal kipi). | |
| `--no-web` | kapalı | Web paneli olmadan yalnızca yönetim API'sini sunar. | |
| `--breached-passwords <url or off>` | genel aralık (range) servisi | Parola sızıntı denetimi. | `off` parola denetimlerini zayıflatır. |

WAF, statik siteler, seçicilerin listeleyebileceği klasörler ve ülke veritabanı güncellemeleri için başka seçenekler de vardır. `ployrix-gateway-admin --help` çalıştırın.

## Panelin kendi güvenlik denetimleri

**Users and access**, **Posture** panelin denetimlerini listeler; örneğin `PNL-001` (panel HTTPS ile mi sunuluyor?), `ACC-001` (ikinci adımı olmayan hesaplar), `PNL-005` (panelin alan adında uygulamalar da yanıt veriyor), `TOK-001` (30 gündür kullanılmayan yazma belirteçleri), `TOK-002` (süresi dolmak üzere olan belirteçler) ve `SGN-001` (çok sayıda başarısız giriş). Komut satırında `ployrix-gateway security posture` bunları yazdırır ve biri kritikse `7` ile çıkar. Users iznini gerektirir (belirteç için `users` kapsamı); yoksa komut `6` ile çıkar.

## Çalışmazsa

| Belirti | Olası sebep |
|---|---|
| Panel başlamıyor: `--listen ...: off loopback the panel is served over HTTPS only` | `--tls-cert` ve `--tls-key` verin ya da gateway'in veya bir SSH tünelinin arkasında `127.0.0.1` üzerinde dinleyin. |
| Tarayıcı bağlanamıyor | Sunucuda değilsiniz. Yukarıdaki SSH tünelini kullanın. |
| Panel gateway'e ulaşılamadığını söylüyor | `--gateway-admin` adresi ya da belirteç dosyası yanlış. |
| Bir değişiklik çakışmayla reddediliyor | Siz okuduktan sonra biri bir sürüm uyguladı. Sayfayı yenileyip yeniden deneyin. |
| Geçiş anahtarı eklenemiyor | Panel IP adresiyle açılmış. Bir host adı kullanın. |

Başvuru: [MANAGE.md](https://github.com/ployrix/gateway/blob/main/docs/admin/MANAGE.md) ve [THREAT_MODEL.md](https://github.com/ployrix/gateway/blob/main/docs/admin/THREAT_MODEL.md).
