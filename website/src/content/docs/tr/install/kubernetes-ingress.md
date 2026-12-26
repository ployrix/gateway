---
title: Kubernetes Ingress
description: "Kümenizdeki Ingress nesnelerini Ployrix Gateway ile sunun: sınıf, HTTPS, devralınan ingress-nginx ek açıklamaları ve farklar."
---

Ingress, Kubernetes'te "bu host adı şu Service'e gider" demenin daha eski ve hâlâ en yaygın yoludur. Ployrix Gateway, Ingress nesnelerini oldukları gibi sunar ve ingress-nginx'in ek açıklamalarını (annotation) anlar; böylece onları yeniden yazmadan geçebilirsiniz. Bunun için Gateway API'ye gerek yoktur.

Uygulamalarınızın zaten Ingress'leri varsa bu sayfayı kullanın. Yenileri için `Gateway` ve `HTTPRoute` daha fazlasını yapabilir: bkz. [Kubernetes](/tr/install/kubernetes/). İkisi yan yana çalışır.

## Kurulum

```bash
kubectl apply -f deploy/kubernetes/ployrix-gateway.yaml
```

Gateway API olmayan bir kümede komut `no matches for kind "GatewayClass"` ile biter. Geri kalan her şey uygulanmıştır ve Ingress'ler çalışır.

Manifest `ployrix` adlı bir `IngressClass` oluşturur. Bir Ingress onu `ingressClassName: ployrix` ile seçer. Eski `kubernetes.io/ingress.class: ployrix` ek açıklaması da çalışır. Sınıfı olmayan Ingress'lerin de sunulmasını istiyorsanız, onları oluşturmadan önce bunu varsayılan sınıf yapın:

```bash
kubectl annotate ingressclass ployrix ingressclass.kubernetes.io/is-default-class=true
```

## HTTPS'li bir Ingress

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  namespace: apps
spec:
  ingressClassName: ployrix
  tls:
    - hosts: [shop.example.com]
      secretName: shop-tls
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {service: {name: shop, port: {number: 80}}}
```

Sertifika, cert-manager'ın yazdığı biçimiyle Secret'tan gelir. `tls` içinde adı geçen host'lar için HTTP istekleri HTTPS'e yönlendirilir (`308`). `/.well-known/acme-challenge` altındaki path'ler HTTP'de kalır; böylece sertifika alınabilir ve yenilenebilir.

Secret yokken host HTTPS üzerinden cevap vermez, HTTP yine oraya yönlendirir. Sayfa hiçbir zaman bunun yerine şifresiz gösterilmez.

## Çalıştığını kontrol etme

```bash
kubectl -n apps get ingress shop
kubectl -n apps describe ingress shop
```

Ingress sunulduğunda `ADDRESS` dolar. Sunulmuyorsa ya da eksik sunuluyorsa `describe` nedenini bir `Warning` olarak gösterir, örneğin `annotations that are not supported, and the Ingress is not served without what they ask for: auth-url`. Adresler, gateway'in LoadBalancer Service'inin adresleridir. Sizinkine başka adreslerden ulaşılıyorsa bunları Deployment'ta `--kubernetes-address` ile yazın (birden çok kez kullanılabilir).

## Ek açıklamalar

Bunların hepsi `nginx.ingress.kubernetes.io/` ya da `ployrix.dev/` önekiyle çalışır. İkisi de varsa `ployrix.dev/` geçerlidir.

| Ek açıklama | Ne yapar |
|---|---|
| `ssl-redirect` | HTTP, HTTPS'e yönlendirir. `tls` host'u adlandırıyorsa varsayılan olarak açıktır. |
| `force-ssl-redirect` | Aynısı, Ingress'in `tls` içinde adı geçmeyen host'ları için de. Sertifikaları olana kadar orada cevap veren bir şey yoktur. |
| `rewrite-target`, `use-regex` | Path bir düzenli ifadedir; `$1` ile `$9` onun parçalarıdır. |
| `app-root` | `/` bu path'e yönlendirir. |
| `backend-protocol` | `HTTP`, `HTTPS`, `GRPC` ya da `GRPCS`. TLS için, sertifikanın nasıl denetleneceğini söyleyen bir BackendTLSPolicy gerekir. |
| `proxy-body-size` | En büyük istek gövdesi, örneğin `8m`; `0` sınırsızdır. |
| `proxy-connect-timeout`, `proxy-read-timeout` | Saniye. |
| `allowlist-source-range`, `whitelist-source-range`, `denylist-source-range` | İstek yapabilen ya da yapamayan ağlar. |
| `limit-rps`, `limit-rpm`, `limit-burst-multiplier` | Her ziyaretçi için saniyede ya da dakikada istek. |
| `enable-cors` ve `cors-*` olanlar | Başka web siteleri tarayıcıdan istek yapabilir. |
| `affinity: cookie`, `session-cookie-name`, `session-cookie-max-age` | Bir ziyaretçi aynı pod'da kalır. |
| `upstream-hash-by` | Aynı `$remote_addr`, `$uri`, `$request_uri`, `$http_…`, `$cookie_…` ya da `$arg_…` değerine sahip istekler aynı pod'a gider. |
| `upstream-vhost`, `x-forwarded-prefix` | Uygulamanın aldığı `Host` ve `X-Forwarded-Prefix`. |

`proxy-buffering` ya da `proxy-next-upstream` gibi, NGINX'in işini nasıl yaptığına dair ayarların burada etkisi de zararı da yoktur. Güvenlikle ilgili birkaçı için, örneğin `ssl-ciphers`, bir Event buna gateway'in kendisinin karar verdiğini söyler.

**Bunların dışındaki her şey Ingress'i reddettirir.** `auth-url`, `auth-type`, `configuration-snippet`, `canary` ve başka denetleyicilerin ek açıklamaları da buna dahildir. Gateway'in atlayacağı bir giriş denetimi isteyen Ingress herkese açık kalırdı. Reddedilen bir Ingress'in host ve path'leri `503` cevabı verir; aynı host'un başka bir Ingress'inde daha geniş bir path olsa bile: birinin `/` path'i, diğerinin `/admin` ile korumak istediğini hiçbir zaman göstermez. Gateway'in okuyamadığı bir path host'un daha azını değil, daha fazlasını kapatır. Ek açıklamayı kaldırın ya da gateway'in bunun için sunduğunu kullanın, örneğin bir HTTPRoute.

## ingress-nginx'ten farkları

- **Önce en yakın path.** Düzenli ifade olan path'ler uzunluklarına göre değil, başladıkları sabit metne göre sıralanır. Yalnızca kendi Ingress'lerini etkilerler; ingress-nginx'te tek bir `use-regex` host'un bütün path'lerini değiştirir.
- **Bir host tek bir namespace'e aittir.** Ona ilk sahip olan Ingress ya da rota onu korur; başka bir namespace'teki daha eski biri sonradan onu isteyecek biçimde değiştirilse de, başkaları herkese yer kalmayacak kadar büyüse de. Aynı namespace'teki bir Ingress path ekleyebilir.
- **Bir host için tek sertifika.** Bir namespace'teki Ingress'lerden birinde host için `tls` varsa hepsi onu HTTPS üzerinden sunar.
- **Uydurma sertifika yok.** ingress-nginx, sertifika ayarlanmamış yerde HTTPS'e kendi sertifikasıyla cevap verir. Burada böyle bir host yalnızca HTTP üzerinden cevap verir.
- **Önce Gateway'in listener'ı.** Gateway API'yi de kullanıyorsanız ve bir listener bir host'u adlandırıyorsa, o host'u onun portunda yalnızca `allowedRoutes` ile izin verdiği namespace'ler sunabilir; listener'ın sertifikası henüz yokken de. Host'u orada daha önce sunan bir namespace onu, sunduğu portlarda korur. Host'u listener'ın izniyle alan bir namespace ise listener'ın namespace'indeki Gateway'ler onu artık içeri almadığında kaybeder; joker bir host'u, altındaki bir ad ona kapatıldığında da kaybeder. Başka bir namespace'in sonradan eklediği listener host'u elinden alamaz. Başka bir namespace'in o adı kapsayan bir joker host'u (`login.example.com` için `*.example.com`) reddedilir. Başka bir namespace'in sahip olduğu bir host'u kapsayan joker için de aynısı geçerlidir. Reddedilen Ingress bir şeyi koruyacaktıysa ve kendi namespace'i her host için de bir site sunuyorsa, joker altındaki diğer adlara o site cevap verir; bunu bir Event söyler.
- **`secretName` olmayan `tls`**, bir Gateway'in o host için sahip olduğu sertifikayı kullanır; yeter ki o Gateway bu namespace'e izin versin.
- **Sınırlar her kopyada ayrı sayılır.** `limit-rps`, ingress-nginx'te olduğu gibi her gateway pod'unda kendi başına sayar.
- **Ne kadar sığacağını bellek belirler.** Manifestteki 512 MiB, az sayıda Ingress'teki yaklaşık 120.000 host adına, 26.000 path'e ya da birer host'u olan 14.000 Ingress'e yeter; hem HTTP hem HTTPS sunuyorsanız bunların yaklaşık yarısına. Çok pod'lu Service'ler ve uzun adres listeleri de sayılır. Bir namespace en çok yarısını alabilir; herkese yetmediğinde namespace'ler eşit pay alır. Yer bulamayan bir Ingress bir Event ile reddedilir, host'ları da başka kimseye geçmez. Daha fazlası için pod'un bellek sınırını yükseltin.
- Var olmayan bir Service `503` cevabı verir.

## Kim ne yapabilir

- Bu sınıfla Ingress oluşturabilen herkes, henüz kimsenin olmayan herhangi bir host adını alabilir. Namespace'leriniz birbirine güvenmiyorsa bunu bir admission politikasıyla sınırlayın; her birinin kaç nesne oluşturabileceğini de bir ResourceQuota ile (`count/ingresses.networking.k8s.io`; Service, EndpointSlice ve Secret'lar için de aynısı), çünkü bunlar reddedilseler bile gateway'de bellek kaplar.
- Gateway, hangi Ingress'in hangi host'a sahip olduğunu kendi namespace'indeki `ployrix-gateway-ingress` ConfigMap'ine yazar. Onu başka kimsenin değiştirmesine izin vermeyin. Silerseniz, bir sonraki başlangıçta her host'u onu isteyen en eski Ingress alır. Her namespace'in birbirine benzeyen on binlerce host'una yer vardır. Daha fazlası olursa önce başkalarının da istediği host'lar yazılır, kaç Ingress'in yer bulamadığını da günlük söyler.
- Ingress'lerin durumunu ve onlarla ilgili Event'leri yazar. Namespace'lerinizde başka hiçbir şeyi değiştirmez.

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| `ADDRESS` de `Warning` de yok | Sınıf `ployrix` değil ya da LoadBalancer Service'in henüz adresi yok. |
| `404` | Hiçbir path uymuyor ya da host başka bir namespace'in (`describe` çalıştırın). |
| `503` | Ingress reddedilmiş (`describe` çalıştırın) ya da Service yok veya hazır pod'u yok. |
| HTTPS olmuyor, HTTP yönlendiriyor | Secret yok ya da sertifikası bu host için değil. Hangisi olduğunu `describe` söyler. |
| Güncellemeden sonra hiçbir Ingress sunulmuyor | ClusterRole gateway'den eski. Güncel manifesti uygulayın. |
