---
title: Birden çok gateway (node'lar)
description: "Tek panelden birden çok gateway'i besleyin, onları eşit tutun ve yük devri için önlerine bir yük dengeleyici koyun."
---

Tek bir gateway tek bir arıza noktasıdır. Bir sunucu çöktüğünde sitelerinizin ayakta kalması için farklı sunucularda iki veya daha fazla gateway çalıştırırsınız. Bu sayfa, tek panelin hepsine aynı yapılandırmayı nasıl verdiğini, uzaktaki bir gateway'in (node, yani düğüm) nasıl kaydedildiğini ve aynı durumda olduklarını nasıl denetleyeceğinizi gösterir. Tek sunucu artık yetmediğinde kullanın. Başlamadan önce panele ([Yönetim paneli](/tr/manage/admin-panel/)) ve gateway kurulu ikinci bir sunucuya ihtiyacınız var.

Kısaca nasıl çalışır: yapılandırmanın yazıldığı tek yer paneldir. Panelin uyguladığı her sürüm önce birincil gateway'e, sonra sırayla her node'a gider. Gateway'ler birbiriyle konuşmaz ve bir uzlaşma protokolüne ihtiyaç duymaz, çünkü her biri eksiksiz, doğrulanmış bir belge çalıştırır. Panel trafik yolunda değildir: panel kapalıysa gateway'ler son yapılandırmalarını sunmaya devam eder.

Dağıtım sıralıdır, atomik değildir. Başarısız olan ilk node'da durur. Sonraki node'lar önceki sürümlerini korur ve sapma (drift: panelden farklı bir sürüm çalıştıran node) olarak görünür. Dağıtım 40 saniyeden sonra yeni bir node'a başlamaz, kalanlar bir sonraki turu bekler. Panel, çalışan sürümü sapan node'lara her 30 saniyede bir yeniden gönderir; bu turda başarısız olan bir node diğerlerini durdurmaz.

## Kelimeler

| Kelime | Anlamı |
|---|---|
| Birincil (primary) | Panelin kendi sunucusundaki gateway. |
| Node | Uygulanan her sürümü alan başka bir gateway. |
| Davet (invite) | Uzaktaki bir node'un kaydolmasını sağlayan, 30 dakika geçerli, tek kullanımlık kod. |
| Kayıt (enroll) | Node anahtarını, sertifikasını ve belirtecini alır. |
| Sapma (drift) | Bir node panelinkinden farklı bir sürüm çalıştırır. |

## Yerel node'lar

Panelin kendi sunucusundaki bir node (loopback veya bir Unix soketi):

```bash
ployrix-gateway-admin node add edge-local --address 127.0.0.1:9902 --gateway-token-file /etc/ployrix-gateway/node.token
ployrix-gateway-admin node remove edge-local
```

## Uzak node'lar

Uzak node'lar panelle karşılıklı TLS üzerinden konuşur: her taraf kim olduğunu bir sertifikayla kanıtlar.

1. Panelin sunucusunda tek kullanımlık bir davet oluşturun (30 dakika geçerli). Adres, panelin node'a ulaşacağı yerdir:

   ```bash
   ployrix-gateway-admin node invite edge1 --address 10.0.0.7:9901
   ```

2. Uzak node'da kaydı yapın. Kod standart girdiden veya `--invite-file` ile okunur, asla bir argümandan okunmaz; böylece süreç listelerinde görünmez:

   ```bash
   ployrix-gateway-admin node enroll --panel https://admin.example.com/ --panel-ca ca.pem
   ```

   Bu komut node'un anahtarını, sertifikasını (90 gün geçerli), panelin node CA'sını ve bir belirteci yazar. Klasörü `--dir` seçer.

   Gateway kendi hesabıyla çalışıyorsa (birimindeki `User=`) önce klasörü oluşturup o hesaba verin. Root olarak çalışan `enroll` ve `renew`, yazdıkları dosyaları klasörün sahibine verir:

   ```bash
   install -d -m 0700 -o ployrix-gateway -g ployrix-gateway /etc/ployrix-gateway/node
   ```
3. Node'un gateway'ini `enroll` komutunun yazdığı bayraklarla başlatın: `--admin`, `--admin-tls-cert`, `--admin-tls-key`, `--admin-client-ca` ve `--admin-token-file`. Ona bir `--node-id` ve bir `--state-dir` verin. Bkz. [Yönetim API'si listener'ı](/tr/manage/admin-api/#tls-ve-karşılıklı-tls).
4. Sertifikanın süresi dolmadan, haftada bir yenileyin. Depoda bunun için bir zamanlayıcı var:

   ```bash
   ployrix-gateway-admin node renew
   ```

   `deploy/systemd/ployrix-gateway-node-renew.timer` bunu `--dir /etc/ployrix-gateway/node` için yapar.

Uzak bir node'un sertifikası `node remove <name>` çalıştırdığınızda iptal edilir.

## Denetleme ve onarma

Bu komutlar bir API belirteci ister ([CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/)).

```bash
ployrix-gateway-admin node list     # bir node eşit değilse 5 ile çıkar
ployrix-gateway-admin node sync     # çalışan sürümü yeniden gönderir
```

`node list` her node'un çalışan sürümü çalıştırıp çalıştırmadığını gösterir. `5` çıkış kodu en az birinin çalıştırmadığı anlamına gelir; bir izleme işi bunu kullanabilir.

## Yük devri

Gateway'ler IP adreslerini taşımaz. Önlerine, istemcileri yalnızca sağlıklı gateway'lere gönderen bir şey koyun ve onun sağlık kontrolünü her gateway'in `/readyz` adresine yöneltin:

| Seçenek | Notlar |
|---|---|
| Bulut veya donanım yük dengeleyicisi | En basit ve önerilen yol. Her gateway'i `/readyz` üzerinden kontrol edin. |
| VRRP ile kayan IP (keepalived) | Aynı ağda iki gateway. Kontrol başarısız olunca yedek adresi alır. |
| Sağlık kontrollü DNS | Birden çok A veya AAAA kaydı; kontrol başarısız olunca kaldırılır. Yük devri kayıtların TTL'i kadar sürer. |

Duran bir gateway'deki uzun bağlantıları (WebSocket, akış) istemciler yeniden açmalıdır. Gateway `SIGTERM` ile durduğunda yoldaki istekler, trafik başka yere geçerken `--drain-seconds` (varsayılan 30) boyunca boşaltılır.

## Her node'da aynı olması gerekenler

- Aynı gateway sürümü ya da daha yenisi.
- Aynı sertifikalar (node başına ACME hesapları ya da panelden içe aktarılan sertifikalar).
- Erişilebilen aynı arka uçlar.
- Node'lar arasında ACME için `cluster.challenge_peers` ayarlayın; böylece yanlış node'a ulaşan bir doğrulama isteği iletilir. Bkz. [Modüller, küme ve ülke veritabanı](/tr/configure/modules-cluster/).
- Panelde yüklenen statik siteler, her node `--content-dir` panelin `--sites-dir` değeriyle aynı yola ayarlı çalıştığında node'lara ulaşır.

## Hız sınırları ve kotalar

Hız sınırları ve kotalar bütün gateway'lerde birlikte sayılır. Ayarlanacak bir şey yoktur. Saniyede 100 isteklik bir sınır, hangi gateway yanıt verirse versin bir ziyaretçi için 100'dür.

Sayıları yaklaşık saniyede bir panel birleştirir. İstekler bunu hiç beklemez; bu yüzden sayım son isteğe kadar kesin değildir: isteklerini birkaç gateway'e yayan bir ziyaretçi, diğerleri öğrenene kadar her birinden bir ani yük (burst) alabilir. Sunucuların saatleri aynı olmalıdır; NTP çalıştırın.

Paneldeki Nodes listesinde **Limits** sütunu, tek başına sayan bir gateway için `On its own` ve nedenini gösterir: ulaşılamıyordur ya da sürümü eskidir. Bağlantı sınırlarını, giriş korumasını ve AI bütçelerini her gateway her zaman kendisi için sayar.

## Ne olunca ne olur

| Olay | Davranış |
|---|---|
| Panel kapalı | Gateway'ler son geçerli yapılandırmalarını sunmaya devam eder; hız sınırlarını ve kotaları her biri kendisi sayar. Panel geri gelene kadar hiçbir şey değiştirilemez. |
| Bir node'a ulaşılamıyor | Dağıtım o node'da durur. Sonraki node'lar sürümlerini korur ve sapma olarak görünür. Uygulamanın kendisi birincilde başarılı olur. Panel her 30 saniyede bir, giderek uzayan aralarla yeniden dener. |
| Bir node bir belgeyi reddediyor | Önceki yapılandırmasını korur. Dağıtım durur ve node'un hatasını bildirir. |
| İki kişi aynı anda uyguluyor | İkincisi bir çakışma alır (CLI çıkış kodu `4`) ve yeniden okumalıdır. |
| Bir node'un sertifikasının süresi doluyor | Bağlantı iki yönde de reddedilir. `node renew` çalıştırın. |

Tam rehber: [HA.md](https://github.com/ployrix/gateway/blob/main/docs/admin/HA.md).
