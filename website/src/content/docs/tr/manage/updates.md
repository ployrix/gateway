---
title: Güncelleme ve geri alma
description: Gateway'i kurulum programıyla, panelden ya da elle yükseltin ve bir sorun olursa geri dönün.
---

Bir güncelleme gateway'in programlarını daha yeni bir sürümle değiştirir. Sonunda yeni sürümü çalıştırırsınız ve eskisine nasıl döneceğinizi bilirsiniz. Güncelleme yapılandırmanıza ve sertifikalarınıza dokunmaz. Başlamadan önce, panel modunu kullanıyorsanız panelin verilerinin bir [yedeğini](/tr/manage/backup/) alın.

0.1.0-beta.1'den mi geçiyorsunuz? Önce değişiklik listesindeki [Coming from beta.1](https://github.com/ployrix/gateway/blob/main/docs/CHANGELOG.md#coming-from-beta1) bölümünü okuyun (İngilizce). Güncellemeden önce ne yapacağınızı ve sonrasında nelere bakacağınızı anlatır, örneğin beta.1'in içe aktardığı sitelere.

## Kurulum programıyla

1. Yeni sürüm klasörünü indirip doğrulayın; [Kurulum](/tr/install/#sürümü-doğrulama) sayfasındaki gibi.
2. O klasörde yeni kurulum programını çalıştırın:

Sürüm klasöründeki kurulum programının adı `ployrix-gateway-installer-linux-x86_64` ya da `ployrix-gateway-installer-linux-aarch64`'dür; `$(uname -m)` doğru olanı seçer. Önce çalıştırılabilir yapın (`chmod +x`).

```bash
chmod +x ployrix-gateway-installer-linux-$(uname -m)
sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade
```

Ne olur: `upgrade` önce klasörü doğrular ve kurulu olandan eski bir sürümü reddeder. Panel varsa onu durdurur ve veritabanını kopyalar. Sonra programları kurar, servisleri yeniden başlatır ve sağlıklarını kontrol eder.

- Ayağa kalkarlarsa kopya durur; böylece [geri dönebilirsiniz](#önceki-sürüme-dönme).
- Ayağa kalkmazlarsa önceki programlar ve panelin veritabanı geri konur ve yeniden başlatılır. Kontrol sırasında panelde değiştirilenler o zaman panelden gider, ama gateway kendisine uygulananı korur. Panelin sonraki değişikliği reddedilirse ("a second controller") onu yeniden uygulayın.
- Yükseltme yarıda kesilirse (elektrik kesintisi, öldürülen bir süreç) aynı komutu yeniden çalıştırın ya da [geri dönün](#önceki-sürüme-dönme). O zamana kadar panel durmuş olabilir; `sudo systemctl start ployrix-gateway-admin` onu başlatır. `sudo ployrix-gateway-installer status` geride kalan kopyayı söyler.

Ctrl-C ya da kapanan bir terminal, sunucuyu değiştirmeye başlamış bir yükseltmeyi durdurmaz.

Yeni bir sürümün yeni ayarları olabileceği için servislerin systemd birimleri de yeniden yazılır. Gateway'in sizin değiştirdiğiniz birimi olduğu gibi kalır; çıktı onda eksik olan ayarları adlarıyla bildirir. Kendi ayarlarınızın yeri, yükseltmenin hiç dokunmadığı bir ek dosyadır (drop-in): `sudo systemctl edit ployrix-gateway`.

3. Kontrol edin:

```bash
sudo ployrix-gateway-installer status      # headless kip: sudo ./ployrix-gateway-installer-linux-$(uname -m) status
ployrix-gateway --version
```

Tek satırlık kurulum komutu da aynısını yapar: gateway kurulu bir sunucuda `curl -fsSL https://get.ployrix.com/gateway | sudo sh` komutunu yeniden çalıştırmak onu yükseltir.

## Panelden

Bir sahip (owner), panelin System sayfasından bir güncelleme kurabilir. Panel imzayı, sürümü ve her özeti denetler. Değişikliği küçük bir root servisi yapar. Ele geçirilmiş bir panel yalnızca belirli türde eylemler isteyebilir ve sürüm anahtarının imzalamadığı hiçbir şeyi kuramaz. Panel güncelleme için durur ve kendiliğinden yeniden başlar; güncelleme yarıda kesilse de.

İşi kurulu olan sürüm yapar ve 0.1.0-beta.1 panelin veritabanının kopyasını saklamaz: onun panelinde başlattığınız bir güncellemeden ancak bir yedekle geri dönebilirsiniz. beta.1'den yukarıdaki gibi komut satırında güncelleyin. Güncellemeyi panelde başlattıysanız sonrasında bir kez `sudo ployrix-gateway-installer repair` çalıştırın: servisleri yeni sürümün yazdığı biçimde yazar ve beta.1 panelin sertifika dosyasında bir özel anahtar bıraktıysa onu oradan çıkarır.

```bash
sudo ployrix-gateway-installer update-source        # göster
sudo ployrix-gateway-installer update-source --url <url> --public-key <base64>
sudo ployrix-gateway-installer update-source --off
```

### Güncellemeler nereden gelir

| Kaynak | Nasıl |
|---|---|
| GitHub Releases | Yeni bir kurulumun varsayılanı: `https://github.com/ployrix/gateway/releases/latest/download/`. Zaten bir kaynak (ya da kaynak yok) kaydetmiş bir kurulum onu korur. |
| Bir yansı | `update-source --url https://mirror.example.com/gateway/latest/ --public-key <base64>`. Klasör bir sürümün içerdiklerini içerir: `manifest.json`, `manifest.json.sig`, `SHA256SUMS`, programlar ve `install.sh`. |
| Çevrimdışı | `update-source --off`, bir sürüm klasörünü sunucuya kopyalayın, sonra `sh install.sh --from <folder>`. |

Neyin kurulacağına kaynak karar vermez. Panel, herhangi bir şey hazırlanmadan önce, bir manifesti yalnızca bu kurulumun sürüm anahtarının imzasıyla, bir programı da yalnızca o manifestteki özetle kabul eder. Root servisi kendi kopyasını yeniden denetler. Başka bir şey sunan bir kaynak, yansı ya da yönlendirme güncellemenin başarısız olmasına yol açar. Sürüm düşürmeler reddedilir; kurulu sürüm bilinmiyorken bir güncelleme de reddedilir.

Kaynaktan gelen yönlendirmeler sabit kurallarla izlenir: dosya başına en çok 5, yalnızca `https://` adreslerine, asla bu makineye, özel bir ağa, link-local bir adrese ya da bir bulut metadata adresine değil; kimlik bilgileri de aktarılmaz.

## Elle (yalnızca gateway)

Bunu kurulum programı olmadan kendiniz başlattığınız bir gateway için kullanın.

1. Yeni sürümü doğrulayın.
2. Dosyanızı yeni programla denetleyin: `./ployrix-gateway-linux-x86_64 --check-config /etc/ployrix-gateway/gateway.json`.
3. Eski programı saklayın, yenisini kurun, yeniden başlatın:

```bash
cp /usr/local/bin/ployrix-gateway /usr/local/bin/ployrix-gateway.previous
install -m 0755 ployrix-gateway-linux-x86_64 /usr/local/bin/ployrix-gateway
systemctl restart ployrix-gateway
curl -s 127.0.0.1:9901/readyz
```

Son satır yalnızca gateway'inizin yönetim API'si `127.0.0.1:9901` üzerindeyse çalışır. Kurulum programıyla kurulan bir gateway'in yönetim API'si yalnızca bir sokettedir: bunun yerine `sudo ployrix-gateway-installer status` kullanın (headless kipte sürüm klasöründeki kurulum programını).

Yeniden başlatma, dinleyen soketleri yeni sürecin başlaması için gereken süre boyunca kapatır. Bunun önemli olduğu yerde iki veya daha fazla gateway'i bir yük dengeleyicinin arkasında çalıştırın ve teker teker yükseltin.

## Geri alma

### Önceki sürüme dönme

Eski bir panel daha yeni bir veritabanını açmaz; bu yüzden bir yükseltme, panelin veritabanını önceki sürümün bıraktığı hâliyle saklar. Kopya `admin.db` kadar büyüktür ve onun yanında, `/var/lib/ployrix-gateway-admin` içinde durur. Sonraki yükseltme onun yerine yenisini koyar.

Önceki sürümün numarasını verin:

```bash
curl -fsSL https://get.ployrix.com/gateway | sudo sh -s -- --version X.Y.Z --allow-downgrade
```

O sürümün doğruladığınız bir klasörü zaten varsa kurulu olan kurulum programını çalıştırın: `sudo ployrix-gateway-installer upgrade --bundle <klasör> --allow-downgrade`.

Yükseltmeden beri panelde değiştirilenleri kaybedersiniz: hesaplar, parolalar, ikinci doğrulama adımları, API belirteçleri, ayarlar ve geçmiş. Herkes yeniden oturum açar. O zamandan beri sildiğiniz bir hesap ya da API belirteci yeniden geçerli olur, eski bir parola da: onları bir kez daha silin ya da değiştirin. Siteleriniz olduğu gibi kalır, çünkü gateway yapılandırmasını korur. Eski gateway o yapılandırmayı okuyamazsa her şey geri konur ve yeni sürüm kalır.

Yeni veritabanı da saklanır. Onunla yeniden ileri gitmek için bunu yeni sürümün klasöründe çalıştırın:

```bash
sudo ./ployrix-gateway-installer-linux-$(uname -m) upgrade --allow-downgrade
```

`sudo ployrix-gateway-installer status` saklanan veritabanını söyler. Saklanan yoksa geri dönme, hiçbir şey durdurulmadan reddedilir. Bunun yerine bir yedekle nasıl başlanacağını [Going back without a kept database](https://github.com/ployrix/gateway/blob/main/docs/admin/INSTALLER.md#going-back-without-a-kept-database) anlatır (İngilizce). Kurulum programı o zaman yeni sürümün veritabanını saklamaz: onu kendiniz taşımış olursunuz ve aynı bölüm nasıl geri koyacağınızı anlatır. Headless kipte veritabanı yoktur: eski sürümün kurulum programını kendi klasöründe `--allow-downgrade` ile çalıştırın.

### Başka bir şey ters gittiyse

| Ne ters gitti | Ne yapılır |
|---|---|
| Yeni sürüm çalışmıyor ve onu elle kurdunuz | Önceki programı geri koyup yeniden başlatın: `install -m 0755 /usr/local/bin/ployrix-gateway.previous /usr/local/bin/ployrix-gateway`, sonra `systemctl restart ployrix-gateway`. Eski bir program yalnızca daha yeni bir programın bildiği alanları reddeder: dosyayı önce eski programla denetleyin ve o alanları kaldırın. |
| Bir yapılandırma değişikliği bir siteyi bozdu | Panelde History kullanın. CLI ile: `ployrix-gateway config history`, sonra `ployrix-gateway config rollback <version> --yes`. Terminal arayüzünde: History ekranı, `R` tuşu ya da son değişikliği geri almak için `Z`. |
| Panelin verileri bozuldu | Bir yedeği geri yükleyin. Bkz. [Yedekleme ve geri yükleme](/tr/manage/backup/). |
| Kurulum bozuldu | `sudo ployrix-gateway-installer repair` (headless kipte sürüm klasöründeki kurulum programı) |

Yüklenemeyen bir yapılandırma asla çalışan bir yapılandırmanın yerini almaz: gateway günlüğe `reload skipped; previous configuration stays live` yazar ve sunmaya devam eder.
