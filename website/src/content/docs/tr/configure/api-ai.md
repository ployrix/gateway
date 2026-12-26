---
title: API gateway ve AI gateway
description: "Bir API'yi API anahtarları, JWT ya da OpenID Connect ile koruyun, her çağırana sınır ve kota verin ve birkaç AI sağlayıcısının önünde OpenAI uyumlu tek bir uç nokta sunun."
---

Bir API gateway, istek uygulamanıza ulaşmadan önce API'yi kimin çağırdığını denetler. Çağıranları (consumer, tüketici), anahtarlarını, her birinin ne yapabileceğini ve kaç istek gönderebileceğini bilir. AI gateway aynı fikrin dil modelleri için olanıdır: çağıranlarınız tek bir uç noktayı tek bir anahtarla kullanır, gateway ise sağlayıcıyı seçer, token'ları sayar ve bütçeleri uygular.

Bu sayfayı başka ekiplere ya da müşterilere bir API sunduğunuzda veya birkaç uygulamanın AI modellerine ihtiyacı olup anahtarlar, sınırlar ve maliyet için tek bir yer istediğinizde kullanın. Sonunda geçerli bir anahtarı olmayan çağrıları reddeden bir rotanız ve isterseniz OpenAI uyumlu bir uç noktanız olur. Burada kullanılan kelimeler: [middleware](/tr/start/concepts/#middleware-ara-katman), [tenant](/tr/start/concepts/#tenant-kiracı).

API gateway her sürüm derlemesinde vardır ve varsayılan olarak açıktır. `"modules": {"api_gateway": {"enabled": false}}` ile kapatın.

AI gateway bir önizlemedir. Beta programlarında ve imajlarında yoktur: bkz. [bu sayfanın son bölümü](#önizleme-ai-gateway-beta-derlemelerinde-yok).

## API gateway

### Parçalar

| Kelime | Anlamı |
|---|---|
| Consumer (tüketici) | API'nizi çağıran biri: bir ekip, bir müşteri, bir servis. Bir `id`, bir `name`, anahtarları ve isteğe bağlı sınırları vardır. |
| API anahtarı | Tüketicinin her çağrıyla gönderdiği sır. Bir anahtar `pgk_<id>_<secret>` biçimindedir: 16 karakterlik onaltılık bir kimlik ve 64 karakterlik onaltılık bir sır. |
| Scope (kapsam) | Bir anahtara yazılmış izin (`orders:read`). Bir rota kapsam isteyebilir. |
| Kota | Dakika, saat, gün ya da ay başına istek üst sınırı. |

Yapılandırma asla bir anahtar tutmaz. `sha256:` ve ardından anahtarın tamamının SHA-256 özetini tutar; böylece sızan bir yapılandırma anahtarları sızdırmaz.

### Anahtar oluşturma

```bash
ID=$(openssl rand -hex 8); SECRET=$(openssl rand -hex 32)
KEY="pgk_${ID}_${SECRET}"
printf '%s' "$KEY" | sha256sum        # özet belgeye, "sha256:" sonrasına yazılır
echo "$ID"                            # kimlik belgeye yazılır
echo "$KEY"                           # bunu çağırana verin; bir daha gösterilemez
```

Panel de anahtar verebilir (API gateway, Consumers) ve anahtarı bir kez gösterir.

### Eksiksiz bir örnek

Aşağıdaki kimlik ve özet **yer tutucudur**: biçimleri doğrudur ama gerçek bir anahtara ait değildir. İkisini de kendi anahtarınızın değerleriyle değiştirin; yoksa bu sayfayı okuyan herkes API'nizi çağırabilir.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "upstreams": [{"id": "api", "tenant": "me", "targets": [{"address": "127.0.0.1:9000"}]}],
  "api_gateway": {
    "consumers": [{
      "id": "team-a", "name": "Team A",
      "api_keys": [{"id": "0123456789abcdef", "hash": "sha256:6075ccb9a603ace1e8c502ecc98b8d3a254a3e3acf197a7bedcfe9e4afae229a", "scopes": ["orders:read"]}],
      "rate_limit": {"average": 10, "burst": 20}
    }]
  },
  "routes": [{
    "id": "api", "tenant": "me", "listeners": ["web"], "hosts": ["api.example.com"],
    "middlewares": {"api_key": {"scopes": ["orders:read"], "consumer_header": "X-Consumer-Id"}},
    "action": {"type": "forward", "upstream": "api"}
  }]
}
```

Bu ne yapar: uygulamanıza yalnızca `orders:read` kapsamını taşıyan geçerli bir anahtarı olan çağıranlar ulaşır. Gateway, uygulamanız kimin çağırdığını bilsin diye `X-Consumer-Id: team-a` başlığını ekler ve çağıranın gönderdiği bu başlığın her kopyasını kaldırır. Team A saniyede 10 istek gönderebilir, ani artışlarda 20'ye kadar.

Denetleyin, sonra deneyin. Bu örneğin yer tutucu anahtarı `pgk_0123456789abcdef_` ve ardından 64 sıfırdır:

```bash
ployrix-gateway --check-config gateway.json
curl -si -H 'Host: api.example.com' http://localhost/
curl -si -H 'Host: api.example.com' -H 'X-API-Key: pgk_0123456789abcdef_0000000000000000000000000000000000000000000000000000000000000000' http://localhost/
```

Beklenen çıktının ilk satırları (ikinci çağrı anahtar denetimini geçer; burada 9000. porttaki arka uç çalışmadığı için cevap `503` olur):

```text
gateway.json: ok (1 listeners, 1 routes, 1 upstreams, 0 certificates)
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer realm="api"
HTTP/1.1 503 Service Unavailable
```

Çağıranlar `Authorization: Bearer <key>` ya da `X-API-Key: <key>` gönderir (ikisini birden değil).

### Consumer alanları

| Alan | Varsayılan | Anlamı ve sınırları | Kötü ayarlanırsa |
|---|---|---|---|
| `id` | zorunlu | `a-z 0-9 . _ -` karakterlerinden 1 ile 128 arası. Upstream'e gönderilir. | Büyük harf reddedilir. |
| `name` | zorunlu | 1 ile 128 arası karakter. | |
| `tenant` | yok | Tenant'ı olan bir tüketici yalnızca o tenant'ın rotalarında kabul edilir. | Olmazsa tüketici `api_key` ya da `jwt` kullanan her rotada kabul edilir. |
| `enabled` | `true` | `false`, tüketicinin her anahtarını ve token'ını reddeder. | Bir çağıranı hemen kesmek için kullanın. |
| `api_keys` | `[]` | Tüketici başına en fazla 16. Anahtar kimlikleri tüm tüketiciler arasında benzersizdir. | |
| `quota` | yok | `per_minute`, `per_hour`, `per_day`, `per_month` (1 ile 10^12 arası). | Kota aşılınca çağıran `429` alır. |
| `rate_limit` | yok | `average`, `burst`, `period_seconds`; [Bir rotaya hız sınırı koyun](/tr/guides/rate-limit/) sayfasındaki gibi. | |

Anahtar alanları: `id` (16 onaltılık), `hash` (`sha256:` ve 64 onaltılık), `scopes` (en fazla 32), `label`, `expires_at` (Unix saniyesi; anahtar o andan itibaren reddedilir), `revoked` (`true` anahtarı reddeder) ve `quota`. Bir anahtarı değiştirmek için yenisini ekleyin, çağıranı ona geçirin, sonra eskisinde `revoked` ayarlayın.

### Rotanın `api_key` middleware'i

| Alan | Varsayılan | Anlamı | Kötü ayarlanırsa |
|---|---|---|---|
| `header` | yok | Anahtarı yalnızca bu başlıktan okur. | Standart başlıkları kullanan çağıranlar `401` alır. |
| `query_parameter` | kapalı | Anahtarı bir sorgu parametresi olarak da kabul eder. | Anahtarlar tarayıcı geçmişine ve başka günlüklere düşer. Kapalı bırakın. |
| `scopes` | `[]` | Hepsi anahtarda bulunmalıdır. | Kapsamı olmayan bir anahtar `403` alır. |
| `consumer_header` | yok | Tüketici kimliğini upstream'e bu başlıkta gönderir. | |

### Kim olduğunuzu kanıtlamanın diğer yolları

- **JWT** (`jwt_providers` ile `jwt` middleware'i): çağıran, kimlik sağlayıcınızdan alınmış imzalı bir token gönderir. Gateway imzayı sağlayıcının açık anahtarlarıyla (JWKS), ayrıca yayıncıyı, hedef kitleyi ve son kullanma zamanını denetler. Yalnızca asimetrik algoritmalar kabul edilir (varsayılan `RS256`; HMAC yok, `none` yok).
- **Token introspection** (`introspection`): gateway bir kimlik sağlayıcısına bir token'ın etkin olup olmadığını sorar.
- **OpenID Connect** (`oidc`): gateway tarayıcı kullanıcılarının girişini kimlik sağlayıcınız üzerinden yapar.
- **LDAP** (`ldap`): ziyaretçiler kendi dizininizdeki ad ve parolayla girer.
- **Rota başına kotalar** (`quota`): o rotada her çağıran için sayılır.

Bir rota `api_key`, `jwt`, `introspection`, `oidc` ve `ldap` arasından yalnızca birini kullanabilir; `basic_auth` ya da `cache` ile birlikte de kullanamaz. Eylem `forward` ya da `php` olmalıdır. Alanlar ve örnekler: [CONFIGURATION.md](https://github.com/ployrix/gateway/blob/main/docs/CONFIGURATION.md#11b-api_gateway).

### Ziyaretçilerin girişini kimlik sağlayıcınızla yapma

`oidc` ile oturumu olmayan bir ziyaretçi sağlayıcınıza (Keycloak, Microsoft Entra ID, Google, Okta, Auth0, Authentik ya da OpenID Connect konuşan bir başkası) gönderilir ve giriş yapmış olarak geri döner. Uygulamanızda bunun için kod gerekmez. Panelde: **API Gateway → Identity providers → OIDC clients**, sonra rotada istemciyi seçin.

```yaml
api_gateway:
  oidc_clients:
    - id: staff
      issuer: https://login.example.com/realms/main
      client_id: gateway
      client_secret_file: /srv/ployrix-gateway/secrets/oidc-secret
      scopes: [openid, email]
      groups_claim: groups
      post_logout_path: /bye
routes:
  - id: intranet
    hosts: [intranet.example.com]
    listeners: [websecure]
    middlewares:
      oidc:
        client: staff
        groups: [staff, admins]
        email_header: X-User-Email
        groups_header: X-User-Groups
    action: {type: forward, upstream: intranet}
```

Sağlayıcıda yönlendirme adresi olarak `https://intranet.example.com/_oidc/callback` adresini kaydedin. `post_logout_path` kullanıyorsanız çıkış sonrası adresi olarak `https://intranet.example.com/bye` adresini de kaydedin.

- **Gruplar:** listedeki grupların hiçbirinde olmayan kullanıcı `403` alır. Adlar birebir aynı olmalıdır; Keycloak grup yollarını başında `/` ile yazar. Keycloak rolleri `realm_access.roles` altındadır: `groups_claim` alanına bunu yazın. Sağlayıcı, grupları ID token'a koymalıdır.
- **Ayrılan kullanıcılar:** sağlayıcı bir yenileme token'ı (refresh token) veriyorsa gateway, oturum sürerken en az saatte bir sağlayıcıya yeniden sorar. Entra ID, Okta, Auth0 ve Authentik bunu `scopes` içinde `offline_access` varsa verir. Yenileme token'ı yoksa, devre dışı bırakılan bir kullanıcının oturumu `session_seconds` (8 saat) dolana kadar sürer.
- **Çıkış:** `<form method="post" action="/_oidc/logout"><button>Çıkış</button></form>` oturumu hem burada hem sağlayıcıda bitirir.
- **Birden çok gateway ya da yeniden başlatma:** oturumlar tek bir gateway'in belleğindedir. Başka bir düğümde tarayıcı sağlayıcıya gider; orada girişi açık olduğu için hemen geri döner. Oturumu bilmeyen bir düğüme gönderilen form `401` alır; bu yüzden yük dengeleyici bir ziyaretçiyi aynı düğümde tutmalıdır.

### Ziyaretçileri dizininizdeki parolayla içeri alma

`ldap` ile tarayıcı bir ad ve parola sorar, gateway bunları dizininizde (OpenLDAP, Active Directory ve diğerleri; şimdiye kadar OpenLDAP ile denendi) denetler. Panelde: **API Gateway → Identity providers → LDAP directories**, sonra rotada dizini seçin.

```yaml
api_gateway:
  ldap_directories:
    - id: corp
      urls: ["ldaps://dc1.example.com", "ldaps://dc2.example.com"]
      bind_dn: cn=gateway,ou=services,dc=example,dc=com
      bind_password_file: /srv/ployrix-gateway/secrets/ldap-password
      base_dn: ou=people,dc=example,dc=com
routes:
  - id: wiki
    hosts: [wiki.example.com]
    listeners: [websecure]
    middlewares:
      ldap:
        directory: corp
        groups: [ops]
        user_header: X-User
        email_header: X-User-Email
    action: {type: forward, upstream: wiki}
```

Active Directory için dizine iki satır ekleyin ya da panelde **Fill in for Active Directory** düğmesine basın:

```yaml
      user_filter: (sAMAccountName={user})
      user_attribute: sAMAccountName
```

- **Hesap kullanmadan:** `bind_dn` ve parolası yerine `user_dn: "{user}@corp.example.com"` yazarsanız ziyaretçinin kendi adı ve parolası doğrudan denenir.
- **Şifreleme:** `ldaps://` ya da gateway'in önce StartTLS ile şifrelediği `ldap://` kullanın. Kendi sertifika kurumunuz (CA) varsa onu `ca_bundle` alanında belirtin. Sunucunun sertifikası bu CA tarafından verilmiş olmalıdır; CA'nın kendi sertifikası çalışmaz.
- **Gruplar:** `ops`, bu addaki her grup demektir. Dizininizin farklı bölümlerinde aynı adlı gruplar varsa girdinin tamamını yazın: `cn=ops,ou=groups,dc=example,dc=com`. Grupları kullanıcıyla birlikte tutmayan bir dizin (`memberof` eklentisi olmayan OpenLDAP) için `group_base_dn` gerekir.
- **Yanlış parolalar:** beş dakikada on yanlıştan sonra adres, dizini kullanan her rotada on beş dakika reddedilir. Sayıları `login_guard` ile değiştirin.
- **Ayrılan kullanıcılar:** doğru bir parola `cache_seconds` (60) boyunca hatırlanır. Devre dışı bırakılan bir kullanıcı o süre daha girebilir.

### Cevaplar

| Cevap | Anlamı |
|---|---|
| `WWW-Authenticate: Bearer realm="api"` ile `401` | Anahtar yok ya da yanlış, süresi dolmuş veya iptal edilmiş. |
| `WWW-Authenticate: Basic realm="restricted"` ile `401` | Ad ve parola yok ya da yanlış (`ldap`). |
| `403` | Anahtar geçerli ama gereken bir kapsam eksik, kullanıcı rotanın gruplarından hiçbirinde değil ya da tüketici devre dışı. |
| `429` | Bir hız sınırı ya da kota doldu. |
| `Retry-After: 30` ile `503` | JWT anahtarları, introspection uç noktası ya da LDAP dizini kullanılamıyor. |

Reddedilen bir istek asla uygulamanıza ulaşmaz.

## Önizleme: AI gateway (beta derlemelerinde yok)

:::caution[Önizleme: beta derlemelerinde yok]
Sürüm programları ve imajları AI gateway'i içermez. `ai_gateway` içeren bir yapılandırmayı, `ai` eylemli bir rotayı ya da `"modules": {"ai_gateway": {"enabled": true}}` ayarını reddeder ve şunu söyler: ``the AI gateway is not included in this build (preview; build with the `ai-gateway` feature)``. Yönetim panelinde AI Gateway sayfaları görünmez.

Bu ret yeni yazımlar içindir. AI gateway'i olan daha eski bir derlemenin önceden sakladığı bir yapılandırma, yükseltmeden sonra yine başlar: gateway diğer her rotayı sunar; `ai_gateway` bölümünü, her `ai` rotasının eylemini ve modülün anahtarını dışarıda bırakır. Bir `ai` rotası host'ları, eşleyicileri ve erişim kurallarıyla (`ip_allowlist`, `countries`, `basic_auth`, `login_guard`, ...) yerinde kalır ve bu kuralların geçirdiği istemcilere `503` ("this route needs a module that is not in this build") cevabı verir; böylece istekleri aynı host'un daha geniş bir rotasına ya da başka bir tenant'ın her şeyi yakalayan rotasına asla ulaşmaz ve kuralların önceden reddettiği bir istemci aynı şekilde reddedilir. API anahtarları ve diğer API kimlik doğrulaması bu rotada kalamaz. Gateway bunu açıkça bildirir: her parça için günlükte bir hata satırı, `GET /status` ve `GET /modules` içinde bir `left_out` listesi (modülün sağlığı orada `degraded` olur), panelin Overview ve Configuration sayfalarında bir uyarı kutusu ve her düğümde bir not (bu sırada düğümlere hiçbir şey gönderilmez). Saklanan belge değiştirilmez; bu özelliği olan bir derleme belgenin tamamını yeniden sunar.

Kurulum programının `upgrade` komutu, `--accept-left-out` vermezseniz böyle bir yükseltmeyi geri alır. Bu parçalar çalışan yapılandırmada durduğu sürece her düzenleme reddedilir; `ployrix-gateway config remove-unavailable --dry-run` onları listeler, `--yes` ise bölümü ve anahtarı yeni bir sürüm olarak kaldırır (panelde "Remove unavailable parts…"). Anahtarı yalnızca bir sahip (owner) ya da yönetici (administrator), `config_write` ve `settings` izinleri olan bir belirteçle kaldırabilir. Her `ai` rotası kalır ve aynı erişim kurallarının arkasında gövdesiz `503` cevabı verir: isteklerinin başka bir rotaya gitmesini istiyorsanız onu kendiniz silin. Eski sürüm geçmişte kalır; AI gateway'i olan bir derlemede o sürüme `config rollback` yapmak bu parçaları geri getirir.

Bu bölümdeki her şey, örnek dahil, bu özellikle kaynaktan yapılmış bir derleme gerektirir:

```bash
cargo build --release --features ployrix-gateway/ai-gateway,ployrix-gateway-admin/ai-gateway
```
:::

AI gateway çağıranlara OpenAI, Anthropic, Gemini, Ollama ve OpenAI uyumlu her sunucunun önünde OpenAI uyumlu tek bir API sunar. Model takma adları, ağırlıklı yönlendirme, yedekler, token muhasebesi, bütçeler ve maliyet tahminleri vardır. API gateway'in üzerine kuruludur: çağıranlar tüketicidir ve rotada API kimlik doğrulaması olmalıdır. Açık bir AI uç noktası herkes için sizin paranızı harcar; bu yüzden kimlik doğrulaması olmayan belge reddedilir.

### Parçalar

| Kelime | Anlamı |
|---|---|
| Provider (sağlayıcı) | Modelleri çalıştıran bir servis: bir `id`, bir `kind` (`openai`, `anthropic`, `gemini`, `ollama`, `openai_compatible`) ve bir anahtar dosyası. |
| Model | Çağıranlarınızın kullandığı ad (`chat`). Ağırlıklar ve yedeklerle bir ya da daha fazla sağlayıcı modeline (target) eşlenir. |
| Bütçe | Tüketici, anahtar ya da tenant başına harcama veya token üst sınırı. |

### Eksiksiz bir örnek

Bu örnek yerel bir Ollama sunucusu kullanır, bu yüzden anahtar dosyası gerekmez. Anahtar kimliği ve özeti yukarıdakiyle aynı yer tutuculardır: değiştirin.

```json
{
  "version": 1,
  "listeners": [{"name": "web", "address": "0.0.0.0:80", "protocol": "http"}],
  "api_gateway": {
    "consumers": [{
      "id": "team-a", "name": "Team A",
      "api_keys": [{"id": "0123456789abcdef", "hash": "sha256:6075ccb9a603ace1e8c502ecc98b8d3a254a3e3acf197a7bedcfe9e4afae229a"}]
    }]
  },
  "ai_gateway": {
    "providers": [{"id": "local", "kind": "ollama", "allow_private_addresses": true}],
    "models": [{
      "name": "chat", "capabilities": ["chat", "streaming"],
      "targets": [{"provider": "local", "model": "llama3.1:8b"}]
    }],
    "budgets": [{"id": "team-a-day", "scope": "consumer", "subject": "team-a", "daily_tokens": 2000000}]
  },
  "routes": [{
    "id": "llm", "tenant": "me", "listeners": ["web"], "hosts": ["llm.example.com"],
    "middlewares": {"api_key": {}},
    "action": {"type": "ai"}
  }]
}
```

Bu ne yapar: çağıranlar `http://llm.example.com/v1` adresini bir OpenAI uç noktası gibi kullanır. `chat` model adını Ollama'nın `llama3.1:8b` modeli karşılar. Team A günde 2.000.000 token kullanabilir. Model listesini deneyin:

```bash
curl -s -H 'Host: llm.example.com' -H 'Authorization: Bearer pgk_0123456789abcdef_0000000000000000000000000000000000000000000000000000000000000000' http://localhost/v1/models
```

```text
{"data":[{"created":0,"id":"chat","object":"model","owned_by":"ployrix-gateway"}],"object":"list"}
```

Anahtarsız cevap `401` olur. Var olmayan bir model adı `model_not_found` ile `404` verir. Sağlayıcıya ulaşılamadığında bir sohbet çağrısı `provider_unreachable` ile `502` verir.

Gateway rotanın öneki altında, `/v1` ile ya da olmadan, `POST /chat/completions`, `POST /embeddings`, `GET /models` ve `GET /models/{name}` sunar. `base_url` değeri `https://llm.example.com/v1` yapılınca her OpenAI SDK'sı çalışır.

### Provider alanları

| Alan | Varsayılan | Anlamı | Kötü ayarlanırsa |
|---|---|---|---|
| `id` | zorunlu | Harfler, rakamlar, `-`, `_`, `.`. | |
| `kind` | zorunlu | `openai`, `anthropic`, `gemini`, `ollama` ya da `openai_compatible`. | |
| `base_url` | türe göre | `openai_compatible` için zorunlu. `https://`, ya da yalnızca `allow_private_addresses` ile `http://`. | |
| `api_key_file` | yok | `openai`, `anthropic`, `gemini` için zorunlu. Modu `0600` ya da `0400` olan, en fazla 4 KiB'lık normal bir dosyanın mutlak yolu. Her 60 saniyede yeniden okunur, bu yüzden anahtar değiştirmek yeniden yükleme gerektirmez. | Anahtarlar asla belgeye konmaz. Grubun okuyabildiği bir dosya reddedilir. |
| `allow_private_addresses` | `false` | Loopback ve yerel ağ adresleri için gerekir (Ollama, vLLM). | Olmazsa `127.0.0.1` üzerindeki bir sağlayıcı reddedilir. |
| `connect_timeout_ms` | `5000` | 100 ile 60.000 arası. | |
| `first_byte_timeout_ms` | `120000` | Cevabın başlıkları gelene kadar. | |
| `max_concurrency` | `64` | Aynı anda süren çağrılar. Dolu bir sağlayıcı atlanır (yedek) ya da `503` cevabı verir. | |

### Modeller, yedekler, bütçeler

- Bir modelin en fazla 8 `targets` değeri olur; her birinin ağırlıklı sıralı dağıtım için bir `weight` değeri (1 ile 1000 arası) vardır. Ayrıca en fazla 4 `fallbacks` (başka model adları) olur; bunlar, ücretlendirilecek bir şey olmadan önce her target başarısız olduğunda sırayla denenir.
- `capabilities` (`chat`, `embeddings`, `tools`, `vision`, `streaming`, `json`): modelin sahip olmadığı bir yeteneği kullanan istek `400` ile reddedilir.
- `pricing`, gateway'in maliyet tahmin edebilmesi için milyon token başına fiyatları verir. Maliyetler tahmindir, asla fatura değildir. `currency` (varsayılan `USD`) birimi adlandırır.
- Bir bütçenin bir `scope` (`consumer`, `key`, `tenant`), bir `subject` değeri ve `daily_tokens`, `monthly_spend` gibi üst sınırları vardır. Harcama durum klasörüne kaydedilir, bu yüzden yeniden başlatma onu sıfırlamaz.
- Gateway'in bir sağlayıcıya taşıyamadığı bir istek alanı `400` ile reddedilir ve listelenir. Asla sessizce atılmaz. Bkz. [AI_COMPATIBILITY.md](https://github.com/ployrix/gateway/blob/main/docs/AI_COMPATIBILITY.md).

:::caution
İstemler ve cevaplar asla saklanmaz ve günlüğe yazılmaz. Her çağrı yalnızca kimlikleri ve token sayılarını içeren tek bir günlük satırı yazar. Sağlayıcı anahtarları dosyalarda kalır, asla belgede değil, ve yalnızca sahiplere gösterilir.
:::

## Çalışmıyorsa

| Belirti | Olası neden |
|---|---|
| Belge reddediliyor: `ai` eylemi API kimlik doğrulaması gerektiriyor | Rotanın middleware'lerine `"api_key": {}` (ya da `jwt`, `introspection`, `oidc`, `ldap`) ekleyin. |
| `ai_gateway.providers[0].ca_bundle: system roots: ... No CA certificates were loaded` | Makinede CA sertifikası yok (çıplak bir kapsayıcı). Kurun ya da sağlayıcı için `ca_bundle` ayarlayın. |
| Doğru görünen bir anahtarla `401` | Özet, anahtarın tamamından (`pgk_<id>_<secret>`) başka bir şeyden üretilmiş ya da kimlik eşleşmiyor. |
| `502` `provider_unreachable` | Sağlayıcının adresi, anahtarı ya da ağı. Yerel olanlar için `allow_private_addresses` ayarına bakın. |
| AI gateway yok | Sürüm derlemeleri onu içermez (ön izleme): `ai-gateway` özelliğiyle kaynaktan derleme gerekir. API gateway de yoksa derleme `--no-default-features` ile ve `api-gateway` olmadan yapılmıştır; her sürüm derlemesinde o vardır. |

## Sonraki adım

- [Bir rotaya hız sınırı koyun](/tr/guides/rate-limit/)
- [Güvenlik ayarları](/tr/configure/security/)
