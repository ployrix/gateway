---
title: SSS
description: Yeni kullanıcıların en sık sorduğu soruların kısa cevapları.
---

## Temel

### Alan adına ihtiyacım var mı?

Denemek için hayır. [Hızlı başlangıç](/tr/start/quick-start/) `localhost` üzerinde çalışır. Let's Encrypt'ten HTTPS için DNS'i sunucunuzu gösteren gerçek bir alan adı gerekir.

### Gateway, uygulamamın yapmadığı neyi yapar?

Uygulamalarınızın önünde durur. Bağlantıları kabul eder, HTTPS'i yönetir, host adı ve path'e göre doğru uygulamayı seçer ve istekleri uygulamanız görmeden önce sınırlayabilir, önbelleğe alabilir ya da reddedebilir. Bkz. [Ployrix Gateway nedir](/tr/start/what-is-it/) ve [Bir istek nasıl ilerler](/tr/start/request-flow/).

### Ücretsiz mi?

Evet. Apache License 2.0 altında açık kaynaktır.

### Hangi sistemlerde çalışır?

Kurulum programı x86_64 ve aarch64 Linux'u, systemd ile destekler. Bir kapsayıcı imajı da var ve kaynaktan derleyebilirsiniz. Bkz. [Kurulum](/tr/install/).

## Yapılandırma

### Yapılandırma dosyası nerede?

Kurulum programıyla headless modda: `/etc/ployrix-gateway/gateway.json`. Panel ve terminal modunda yapılandırma, geçmişiyle birlikte panelin veritabanındadır; paneli, terminal arayüzünü ya da CLI'yi kullanarak değiştirirsiniz. Çalışan yapılandırmayı her zaman dışa aktarabilirsiniz: `ployrix-gateway config export`.

### Bir dosyayı uygulamadan nasıl denetlerim?

`ployrix-gateway --check-config gateway.json`. `ok` ya da ilk sorunların yolunu yazar.

### Yeniden yükleme bağlantıları keser mi?

`systemctl reload ployrix-gateway` ile yeniden yükleme (`SIGHUP` gönderir) dosyayı yeniden okur. Dosya geçersizse gateway `reload skipped; previous configuration stays live` yazar ve eski yapılandırmayı korur. Yeniden başlatma farklıdır: yeni sürecin başlaması için gereken kısa süre dinleme soketlerini kapatır.

### Tenant nedir? Birden fazlasına ihtiyacım var mı?

Tenant, rotaları ve upstream'leri gruplayan bir addır. Tek kullanıcıysanız her yerde aynı adı (örneğin `me`) kullanın. Bkz. [Kavramlar](/tr/start/concepts/).

### Neden varsayılan ya da her şeyi yakalayan bir rota yok?

Host ve path'i hiçbir rotaya uymayan istek `404` alır. Bu bilerek böyledir: yazmadığınız hiçbir şey sunulmaz.

## HTTPS

### Yalnızca HTTPS istiyorum, 80. port neden açık olmalı?

Let's Encrypt sunucunuzu 80. portta bir HTTP isteğiyle denetler (HTTP-01 sınaması). 80. port açılamıyorsa sertifikaya `"challenge": "tls-alpn-01"` yazın: denetim o zaman 443. portta yapılır. Joker sertifikalar bunun yerine DNS-01 sınamasını kullanır. Bkz. [TLS ve ACME](/tr/configure/tls-acme/).

### Sertifikalar ne sıklıkla yenilenir?

Gateway, bitmesine yaklaşık 30 gün kala sertifikayı yeniler (`renew_before_days`); ömrü bunun iki katından kısa olanı ömrünün yarısında. Başarısız bir sipariş kendiliğinden yeniden denenir.

### Kendi sertifikamı kullanabilir miyim?

Evet. Dosyaları diske koyun ve `certificates` altında listeleyin. Bkz. [TLS ve ACME](/tr/configure/tls-acme/).

## Çalıştırma

### Günlükler nerede?

Kurulum programıyla: gateway'in kendi söyledikleri sistem günlüğünde (`sudo journalctl -u ployrix-gateway -f`), istekler `/var/log/ployrix-gateway/access.log` dosyasındadır. Kapsayıcıda ikisi de `docker logs` çıktısındadır. Bkz. [Günlükler, metrikler ve izleme](/tr/operate/observability/).

### Hangi sürümün çalıştığını nasıl anlarım?

`ployrix-gateway --version`.

### Kötü bir değişiklikten sonra nasıl geri dönerim?

Panelde Geçmiş. CLI'de `ployrix-gateway config rollback <sürüm> --yes`. Terminal arayüzünde bir değişiklikten hemen sonra `Z` ya da Geçmiş ekranında `R`. Bkz. [Güncelleme ve geri alma](/tr/manage/updates/).

### Bir yük dengeleyici ya da CDN arkasında çalıştırabilir miyim?

Evet. Gateway'in vekilin ilettiği istemci adresini kullanması için vekilin adreslerini listener'ın `trusted_proxies` alanına yazın. Bkz. [Güvenlik ayarları](/tr/configure/security/#güvenilen-proxyler).

### Panele internetten ulaşılır mı?

Varsayılan olarak yalnızca `127.0.0.1:9443` üzerinde dinler. `ssh -L 9443:127.0.0.1:9443 sunucu` ile ulaşın ya da kurulum sırasında bir host adı ve sertifika verin.

### Unuttuğum parolayı ya da iki aşamalı doğrulama cihazını nasıl sıfırlarım?

Sunucuda: `sudo ployrix-gateway-admin user reset-password <e-posta> --data-dir /var/lib/ployrix-gateway-admin` ve `user reset-2fa <e-posta>`.

## Güvenlik

### Kurulum programının gerçek olduğunu nasıl bilirim?

Sürüm imzalıdır. Kurulum programı ve tek satırlık betik, hiçbir şey çalışmadan önce sürüm manifestosunun Ed25519 imzasını ve her programın SHA-256 özetini doğrular. Bkz. [Kurulum](/tr/install/).

### Kurulum programı güvenlik duvarımı değiştirir mi?

Asla. Kendiniz çalıştırabileceğiniz komutları gösterir.

### Bir güvenlik sorununu nereye bildiririm?

Bkz. [Güvenlik politikası](/tr/develop/security-policy/).

Daha fazla cevap: [Sorun giderme](/tr/operate/troubleshooting/) ve [Sözlük](/tr/reference/glossary/).
