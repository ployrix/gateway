---
title: Uyarılar
description: Çöken bir uygulamayı, süresi dolan bir sertifikayı ya da dolan bir diski e-postayla veya sohbetinizde öğrenin.
---

Panel kurulumunuzu izler ve bir şey ters gittiğinde size haber verir; böylece ekrana bakmanız gerekmez. Panel modu gerekir. Sonunda bir site çalışmayı durdurduğunda doğru kişiler mesaj alır.

## Açma

Zaten açıktır. Tek ihtiyacı size ulaşacak bir yoldur:

1. **Settings → Email** bölümünü açıp posta sunucunuzu girin. O andan sonra uyarılar her sahibe (owner) gider.
2. **Settings → Alerts** bölümünü açıp **Send test alert** düğmesine basın.

Başka kişilere haber vermek için adreslerini **Email to** alanına yazın. Bir sohbete haber vermek için bir webhook seçin: Slack ya da Mattermost, Discord, Telegram veya kendi programınız için JSON. E-posta ile webhook birlikte çalışır.

## Neleri izler

| Konu | Ne zaman haber alırsınız | Önem |
|---|---|---|
| Gateway | panele yanıt vermediğinde | kritik |
| Uygulamalar | bir upstream'in bazı sunucuları hata verdiğinde | uyarı |
| | bir upstream'in hiçbir sunucusu yanıt vermediğinde | kritik |
| Sertifikalar | birinin 14 günü kaldığında (kısa ömürlüyse ömrünün dörtte biri) | uyarı |
| | birinin 3 günü kaldığında, süresi dolduğunda, okunamadığında ya da alınamadığında | kritik |
| Diğer düğümler | biri başka bir yapılandırma çalıştırdığında | uyarı |
| | biri yanıt vermediğinde ya da istek almadığında | kritik |
| Yedekler | otomatik yedekler iki aralık boyunca başarılı olmadığında | uyarı |
| Disk | panelin verilerinin durduğu yerde %10'dan ve 20 GiB'tan az boş yer kaldığında | uyarı |
| | %3'ten ve 5 GiB'tan ya da 512 MiB'tan az kaldığında | kritik |

Panel 30 saniyede bir bakar. Haber almanız için sorunun üç bakış boyunca (yaklaşık bir buçuk dakika) sürmesi gerekir; bu yüzden bir yeniden başlatma sizi uyandırmaz. Sorun başlayınca, kötüleşince ve çözülünce birer mesaj, sürdükçe de günde bir hatırlatma alırsınız. Beş dakika içinde olanlar tek mesajda gelir.

Bir uygulama, sağlık kontrolü başarısız olduğunda ya da ona giden istekler art arda hata aldığında bozuk sayılır. Sağlık kontrolü yoksa kimsenin ziyaret etmediği çökmüş bir uygulama fark edilmez: bir tane tanımlayın ([Upstream'ler](/tr/configure/upstreams/)).

## Bilmeniz gerekenler

- Kimlere haber verileceğini yalnızca bir sahip değiştirir. Webhook adresi bir sırdır: şifreli saklanır ve bir daha gösterilmez.
- Webhook için `https://` ya da aynı makinedeki bir servise `http://` gerekir.
- Panel kendi çöküşünü ya da kapalı bir sunucuyu haber veremez. Sitelerinizden birini dışarıdan da izleyin.
- `ployrix-gateway alert list` uyarıları terminalde gösterir ve kritik bir uyarı açıkken 7 çıkış koduyla biter.

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| "Nobody is told yet" | Ne e-posta ne de webhook kurulu. |
| Deneme `answered 404` diyor | Webhook sohbette silinmiş ya da adresi eksik. |
| Deneme Telegram'da `answered 400` diyor | Sohbet yanlış ya da bot o sohbetin üyesi değil. |
