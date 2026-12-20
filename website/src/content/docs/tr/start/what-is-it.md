---
title: Ployrix Gateway nedir
description: Ters vekil sunucu nedir, ne zaman gerekir, Ployrix Gateway neyi yapar ve neyi yapmaz.
---

Ployrix Gateway bir ters vekil sunucudur (reverse proxy). Web uygulamalarınızın önünde durur. Ziyaretçiler gateway'e bağlanır, gateway de her isteği doğru uygulamaya iletir. HTTPS işini de sizin yerinize yapar; sertifikaları almak ve yenilemek dahil.

Bir sunucuda birden çok site istediğinizde, uygulamanızı değiştirmeden HTTPS istediğinizde ya da yükü bir uygulamanın birkaç kopyası arasında paylaştırmak istediğinizde bir ters vekil sunucuya ihtiyacınız olur. Bu bölümün sonunda gateway'in ne yaptığını ve neyi başka araçlara bıraktığını bilirsiniz.

Rust ile yazılmış, tek parça statik bir programdır. Apache-2.0 lisansıyla dağıtılır.

## Tek resimde ters vekil sunucu

```text
  Visitor  --https-->  GATEWAY  --http-->  your app on a private port
  (internet)           (ports 80, 443)     (for example 127.0.0.1:3000)
```

Vekil sunucu olmadan her uygulamanın kendi açık portu, kendi sertifikası ve kendi güvenlik ayarları olması gerekir. Bir vekil sunucuyla uygulamalar özel kalır. İnternetin konuştuğu tek program gateway'dir. "Ters" denmesinin nedeni de budur: normal bir vekil sunucu ziyaretçi için çalışır, ters vekil sunucu ise sunucu için.

## Ne yapar

- HTTP/1.1 ve HTTP/2 isteklerini iletir. HTTP/3 bir derleme seçeneğidir.
- Yükü bir uygulamanın birkaç kopyası (target, hedef) arasında dengeler ve çalışıp çalışmadıklarını denetler.
- TLS'i sonlandırır ve Let's Encrypt gibi bir ACME sertifika otoritesinden sertifika alır. Bkz. [TLS ve ACME](/tr/configure/tls-acme/).
- Statik dosyaları ve PHP'yi (FastCGI üzerinden) sunar.
- Yanıtları önbelleğe alır, istek ve bağlantı hızlarını sınırlar, güvenlik başlıkları ekler.
- Rotaları Docker etiketlerinden, Swarm'dan, Consul'dan, Nomad'dan ve Kubernetes Gateway API'den okuyabilir.
- Prometheus metrikleri ve JSON erişim günlükleri sunar.

## Ne yapmaz

- Uygulamanızı çalıştırmaz. İstekleri ona iletir.
- İstekleri saldırılara karşı kendi başına incelemez. Bunu, seçtiğiniz rotalar için ayrı bir WAF programı yapar: bkz. [WAF'ı açma](/tr/guides/waf/).
- Güvenlik duvarınızı değiştirmez. Kurulum programı yalnızca kural önerir.

## Üç program

| Program | Amacı |
|---|---|
| `ployrix-gateway` | Vekil sunucunun kendisi. |
| `ployrix-gateway-admin` | Yönetim paneli, yönetim API'si ve yönetim komut satırı. |
| `ployrix-gateway-installer` | Gateway'i bir Linux sunucuya kurar, yükseltir ve kaldırır. Terminal arayüzünü de çalıştırır. |

Yalnızca vekil sunucuyu çalıştırıp bir dosyayı düzenleyebilirsiniz ya da geçmiş ve geri alma ile yönetmek için panel veya terminal arayüzünü ekleyebilirsiniz. Kurulum programı hangisini istediğinizi sorar: bkz. [Sunucuya kurulum](/tr/guides/install-server/).

## Yapılandırma nasıl işler

Gateway'i tek bir JSON belgesinde tarif edersiniz. Gateway belgenin tamamını denetler. Geçerliyse çalışan yapılandırmayı tek adımda değiştirir. Geçerli değilse hiçbir şey değişmez ve trafik akmaya devam eder. Yarım uygulanmış bir durum yoktur.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "app", "tenant": "me", "targets": [{"address": "127.0.0.1:3000"}]}],
  "routes": [{"id": "site", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
              "action": {"type": "forward", "upstream": "app"}}]
}
```

Bu ne yapar: 80. porttaki `example.com` istekleri `127.0.0.1:3000` adresindeki uygulamaya gider. İçindeki kelimeler [Kavramlar](/tr/start/concepts/) sayfasında açıklanır.

## Sonra nereye

1. Beş dakikada deneyin: [Hızlı başlangıç](/tr/start/quick-start/).
2. Kelimeleri öğrenin: [Kavramlar](/tr/start/concepts/) ve [Bir istek nasıl ilerler](/tr/start/request-flow/).
3. Gerçek bir siteyi yayına alın: [HTTPS kurma](/tr/guides/https-lets-encrypt/).
4. Bir alana bakın: GitHub'daki [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md).
