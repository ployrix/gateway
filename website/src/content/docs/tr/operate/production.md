---
title: Üretim kontrol listesi
description: "Gateway'i genel internete açmadan önce neleri denetlemeniz gerektiğini, her maddeyi kanıtlayan komutla birlikte veren bir kontrol listesi."
---

Bir gateway'i genel internete açmak, tanımadığınız kişilerin ona istek göndereceği anlamına gelir; bunların bir kısmı kötü niyetlidir. Bu sayfa önce neyi kurmanız gerektiğini veren bir kontrol listesidir; böylece gateway varsayılan olarak güvenli olur ve olmadığında bunu görebilirsiniz. Her madde neden önemli olduğunu ve nasıl denetleneceğini söyler.

Listeyi canlıya çıkmadan önce ve büyük bir değişiklikten sonra yeniden kullanın. Sonunda başlangıç için güvenli, eksiksiz bir yapılandırmanız ve önemli maddeleri kanıtlayan bir komut listeniz olur. (kurulum programı) işaretli maddeleri kurulum programı hazırlar. Elle yapılmış ya da kapsayıcılı bir kurulumda bunları kendiniz denetleyin.

## İyi bir başlangıç yapılandırması

Bu eksiksiz belge bir siteyi HTTPS arkasına alır, HTTP'den yönlendirme yapar, aşırı yüke karşı korur, güvenlik başlıkları ekler, sağlık kontrolü, sıkıştırma ve otomatik sertifika sağlar. Host adını, iletişim adresini ve target'ları (hedef) değiştirin.

```json
{
  "version": 1,
  "listeners": [
    {"name": "web", "address": "0.0.0.0:80", "protocol": "http"},
    {"name": "websecure", "address": "0.0.0.0:443", "protocol": "https"}
  ],
  "limits": {"protection": "standard", "max_connections": 20000},
  "security_headers": {"profile": "standard"},
  "upstreams": [{
    "id": "app", "tenant": "me",
    "targets": [{"address": "10.0.0.5:8080"}, {"address": "10.0.0.6:8080"}],
    "health_check": {"path": "/health"},
    "passive_health": {"max_failures": 5, "ejection_seconds": 30}
  }],
  "routes": [
    {"id": "to-https", "tenant": "me", "listeners": ["web"], "hosts": ["example.com"],
     "action": {"type": "redirect_https"}},
    {"id": "site", "tenant": "me", "listeners": ["websecure"], "hosts": ["example.com"],
     "middlewares": {"compress": true},
     "action": {"type": "forward", "upstream": "app"}}
  ],
  "acme": {
    "directory_url": "https://acme-v02.api.letsencrypt.org/directory",
    "agree_to_terms": true,
    "contact": ["mailto:ops@example.com"],
    "storage_dir": "/var/lib/ployrix-gateway/acme",
    "certificates": [{"name": "site", "hosts": ["example.com"]}]
  }
}
```

Bu ne yapar: `limits.protection: standard` aşırı yük için makul sınırlar koyar (bkz. [Sınırlar](/tr/configure/limits/)). `max_connections` açık bağlantıların toplam sayısını sınırlar. Vekil sunucudan geçen bir bağlantı iki dosya tanımlayıcısı tutar (istemcinin ve upstream'in); bu yüzden sürecin açık dosya sınırı en az `2 × max_connections + 256` olmalıdır (burada 40.256); bkz. [Ayarlama](/tr/operate/tuning/). `security_headers` tarayıcı korumaları ekler. Sağlık kontrolleri bozuk bir arka ucu dağıtımdan çıkarır. Denetleyin:

```bash
ployrix-gateway --check-config gateway.json
ployrix-gateway-admin doctor --config gateway.json --no-host
```

Beklenen: `gateway.json: ok (2 listeners, 2 routes, 1 upstreams, 0 certificates)` ve kritik bulgusu olmayan bir Doctor raporu. ACME sertifikaları bu aşamada sayılmaz.

## Sürüm ve hesaplar

- [ ] **Sürümü kurmadan önce doğrulayın.** Bkz. [Kurulum](/tr/install/). Bir üretim sunucusunda asla `--allow-unsigned` kullanmayın.
- [ ] **Yetkisiz hesaplarla çalıştırın** (kurulum programı). Gateway yalnızca `CAP_NET_BIND_SERVICE` yetkisini tutar. Onu asla root olarak çalıştırmayın. Bir kapsayıcıda root olmayan bir kullanıcı kullanın ve bu yetki dışındaki tüm yetkileri bırakın. Denetim: `ps -o user= -C ployrix-gateway` çıktısı `root` değil `ployrix-gateway` olmalı.
- [ ] **systemd korumalı alanını (sandbox) koruyun** (kurulum programı). `systemd-analyze security ployrix-gateway ployrix-gateway-admin` ile denetleyin. Bir birimi gevşeten bir drop-in dosyası orada görünür.

## Ağ

- [ ] **Dünyaya yalnızca 80 ve 443'ü açın**; HTTP/3 kullanıyorsanız `443/udp` portunu da. Başka bir makineden denetleyin: `nmap -p 1-65535 your.server` yalnızca bu portları göstermeli. Yönetim API'si ve panel görünmemeli.
- [ ] **Yönetim API'sini özel tutun.** Loopback ya da bir Unix soketi kullanın (kurulum programı: bir soket). Başka bir makineden erişilmesi gerekiyorsa karşılıklı TLS (mutual TLS) kullanın. `/healthz`, `/readyz` ve `/metrics`, listener'ın bağlı olduğu her adreste belirteç olmadan cevap verir.
- [ ] **Paneli loopback üzerinde tutun** ya da `--public-url https://...` ile gateway'in TLS'i arkasına alın. Sahipler için iki adımlı giriş veya geçiş anahtarları (passkey) kullanın.
- [ ] **`trusted_proxies` yalnızca kendi vekil sunucularınızı adlandırsın**, her listener için ayrı. İstemciler doğrudan bağlanıyorsa boş bırakın. `trust_all_peers` ayarlanmadıkça `0.0.0.0/0` reddedilir; bu ayar yalnızca listener'a vekil sunucudan başka hiçbir şey ulaşamıyorsa doğrudur.

## Sırlar

- [ ] **Yönetim belirteci bir dosyada** olsun, en az 32 karakter uzunluğunda ve yalnızca ona ihtiyaç duyan hesapların okuyabileceği şekilde. Komut satırında değil, bir ortam değişkeninde değil. Kurulum programı: `/etc/ployrix-gateway/admin-token`.
- [ ] **Kimlik bilgisi dosyaları** (yönetim belirteci, DNS sağlayıcısı belirteçleri, DNS hook parolası, OTLP başlıkları) en fazla 64 KiB boyutunda, `0600` kipinde düz dosyalar olmalı. Aksi halde gateway uyarır.
- [ ] **Anahtar dosyaları** yalnızca gateway'in hesabı tarafından okunabilmeli. Durum klasörünün kipi `0700`.

## Kapsayıcılar ve Kubernetes

- [ ] **Docker etiketleri:** digest ile sabitlenmiş, salt okunur bir soket vekili kullanın ve `--docker-allow-host` verin. Güvenilmeyen kullanıcıların kapsayıcı başlatabildiği bir makinede soketi asla bir gateway'e vermeyin.
- [ ] **Kubernetes:** denetleyicinin servis hesabı kümedeki her TLS Secret'ını listeleyebilir. Ona kendi namespace'ini verin. Bkz. [Kubernetes](/tr/install/kubernetes/).
- [ ] **Dışarıdan sağlık kontrolü:** imajda varsayılan yönetim adresi için yerleşik bir denetim vardır. Yük dengeleyicinizden `/readyz` adresini denetleyin.

## İşletim

- [ ] **Uygulamadan önce doğrulayın:** `ployrix-gateway --check-config` ve Doctor. Bkz. [Doctor](/tr/operate/doctor/).
- [ ] **Yedek alın**: panel verisini yedekleyin ve `admin.key` dosyasını yedeklerden ayrı tutun. Bkz. [Yedekleme](/tr/manage/backup/).
- [ ] **Güncellemeler:** bir güncelleme kaynağı ayarlayın ya da yeni kurulum programının `upgrade` komutunu düzenli çalıştırın. Deponun güvenlik duyurularını takip edin.
- [ ] **İzleyin:** `/metrics`, erişim günlüğü, `journalctl -u ployrix-gateway -u ployrix-gateway-admin` ve sertifika bitiş tarihleri.
- [ ] **Aşırı yük koruması:** `"limits": {"protection": "standard"}` ayarını düşünün. Bkz. [Sınırlar](/tr/configure/limits/).

## Denetimler nasıl okunur

| İşaret | Anlamı |
|---|---|
| (kurulum programı) | Kurulum programı bunu zaten yaptı. Doğrulayın, yeniden yapmayın. |
| Denetim: | Çıktısı maddeyi kanıtlayan bir komut. |

Bir madde sizin için geçerli değilse (kapsayıcı yok, Kubernetes yok), atlayın. Ağ ve sır maddelerini atlamayın.

## Bilinen sınırlar

- Hacimsel DDoS koruması kapsam dışıdır. Ağ sağlayıcınızınkini kullanın.
- Sızdırılmış parola denetimleri varsayılan olarak çevrimiçi bir aralık (range) servisi kullanır. Dışarıya erişimi olmayan bir sunucuda `--breached-passwords off` ya da yerel bir yansı ayarlayın.

Kaynak: [PRODUCTION.md](https://github.com/ployrix/gateway/blob/main/docs/PRODUCTION.md).
