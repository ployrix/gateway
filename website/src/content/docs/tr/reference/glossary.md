---
title: Sözlük
description: Bu rehberde kullanılan kelimeler; sade bir dille, alfabetik sırayla.
---

**ACME.** Let's Encrypt ve benzeri otoritelerin sertifikaları otomatik vermek için kullandığı protokol. Gateway bu protokolü konuşur. Bkz. [TLS ve ACME](/tr/configure/tls-acme/).

**Admin API (yönetim API'si).** Gateway'in yönetim arayüzü: durumu okur, yapılandırma uygular, sertifikaları yeniler. Kurulu bir gateway'de bir Unix soketinde dinler, asla bir ağ portunda değil.

**Admin panel (yönetim paneli).** Gateway'i yönetmek için hesapları ve iki adımlı girişi olan web arayüzü. Panel kipi onu kurar.

**API belirteci (token).** Bir betiğin ya da CLI'nin yönetim API'sini kullanmasını sağlayan sır. Kapsamları vardır. Bkz. [CLI'yi API belirteciyle kullanma](/tr/guides/cli-token/).

**Backend (arka uç).** Gateway'in arkasındaki uygulama. Yapılandırmada bir upstream'dir (isteklerin iletildiği arka uç sunucu).

**Burst (ani artış payı).** Bir hız sınırında, ortalama hız devreye girmeden önce bir istemcinin aynı anda gönderebileceği istek sayısı.

**Cache (önbellek).** Gateway'in sakladığı yanıt kopyaları; böylece tekrarlanan istekler uygulamanıza iş çıkarmaz. Bkz. [Önbellek](/tr/configure/caching/).

**Sertifika.** Bir sunucunun söylediği sunucu olduğunu kanıtlayan dosya; tarayıcılar böylece HTTPS'e güvenir. Yanında bir özel anahtar bulunur.

**Yapılandırma belgesi.** Listener'ları (dinleyici), route'ları (rota), upstream'leri ve geri kalan her şeyi tanımlayan JSON dosyası (`gateway.json`). `"version": 1` değerini taşır.

**Drain (boşaltma).** Nazikçe durma: gateway yeni bağlantı kabul etmeyi bırakır ve açık olanların bitmesini bekler.

**Sağlık kontrolü.** Gateway'in bir target'a (hedef) çalışıp çalışmadığını görmek için düzenli gönderdiği istek. Başarısız olan hedef, yeniden çalışana kadar dışarıda bırakılır.

**Host.** Bir istekteki alan adı, örneğin `example.com`. Bir rota hizmet verdiği host'ları listeler.

**HSTS.** Tarayıcılara siteniz için belirli bir süre yalnızca HTTPS kullanmalarını söyleyen başlık.

**HTTP-01, TLS-ALPN-01 ve DNS-01.** Bir adı denetlediğinizi Let's Encrypt'e kanıtlamanın üç yolu. HTTP-01, 80. porttaki bir isteği cevaplar. TLS-ALPN-01, 443. porttaki bir TLS el sıkışmasını cevaplar. DNS-01 bir DNS kaydı koyar ve joker adlar için gereklidir.

**Son geçerli yapılandırma (last known good).** Yüklenebilen en yeni yapılandırma. Gateway onu saklar ve yeni dosya geçersizse onu kullanır.

**Listener (dinleyici).** Gateway'in bağlantı kabul ettiği bir adres ve port, bir de orada konuştuğu protokol (`http` veya `https`).

**Yük dengeleme.** İstekleri bir upstream'in birden çok target'ı arasında paylaştırma.

**Middleware (ara katman).** İstek arka uca gitmeden önce bir rotada çalışan adım: hız sınırı, izin listesi, yönlendirme, önbellek, kimlik doğrulama. Bkz. [Bir istek nasıl ilerler](/tr/start/request-flow/).

**Pasif sağlık.** Bir hedefi, sağlık kontrolü yerine başarısız olan gerçek isteklere bakarak değerlendirme.

**Path.** Adreste host'tan sonraki kısım, örneğin `/api/users`.

**PROXY protocol.** Bir yük dengeleyicinin gerçek istemci adresini sonraki sunucuya aktarma yolu.

**Hız sınırı (rate limit).** Bir istemcinin belirli bir sürede gönderebileceği istek sayısına konan üst sınır. Sınır aşılırsa cevap `429` olur.

**Yönlendirme (redirect).** Tarayıcıyı başka bir adrese gönderen cevap (`301`, `302`, `307`, `308`).

**Reload (yeniden yükleme).** Değişen bir yapılandırmayı programı yeniden başlatmadan uygulama.

**Route (rota).** Bir kural: bu listener'lardaki bu host ve path'lere gelen isteklere bu eylem uygulanır. Bkz. [Kavramlar](/tr/start/concepts/).

**Scope (kapsam).** Bir API belirtecinin izni, örneğin `read` veya `config_write`.

**SNI.** Bir tarayıcının HTTPS bağlantısının başında gönderdiği host adı; gateway isteği okumadan önce doğru sertifikayı seçebilir.

**Statik site.** Arkasında hiçbir program olmayan, düz dosyalardan oluşan site.

**Target (hedef).** Bir upstream'in tek bir adresi (`10.0.0.5:8080`).

**Tenant (kiracı).** Rotaları, upstream'leri ve sertifikaları gruplayan bir ad.

**TLS.** HTTPS'in kullandığı şifreleme.

**Upstream.** Rotaların istekleri ilettiği, adı olan bir target grubu. Bkz. [Upstream'ler](/tr/configure/upstreams/).

**WAF.** Web uygulaması güvenlik duvarı: istekleri inceler ve saldırıya benzeyenleri reddeder. Bkz. [WAF'ı açma](/tr/guides/waf/).

**Weight (ağırlık).** Bir hedefin, diğerlerine kıyasla isteklerden aldığı pay.
