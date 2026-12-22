---
title: Kubernetes
description: "Gateway'i bir Kubernetes Gateway API denetleyicisi olarak çalıştırın, Gateway ve HTTPRoute nesneleriyle yönlendirin ve neyi okumaya yetkili olduğunu öğrenin."
---

Kubernetes kapsayıcılarınızı bir sunucu kümesinde çalıştırır. Gateway API, onun "bu host adı şu servise gider" demenin standart yoludur: `Gateway` ve `HTTPRoute` nesneleri yazarsınız, bir denetleyici (controller) de bunları gerçek yönlendirmeye çevirir. `kubernetes` derleme özelliğiyle Ployrix Gateway böyle bir denetleyicidir. Kümeyi izler, nesnelerden tek bir gateway belgesi oluşturur ve durumu geri yazar; böylece `kubectl` bir rotanın kabul edilip edilmediğini gösterir.

Uygulamalarınız Kubernetes'te çalışıyorsa ve giriş noktası olarak bu gateway'i istiyorsanız bu sayfayı kullanın. Sonunda denetleyici kurulmuş ve bir site yönlendirilmiş olur. Bir kümeye `kubectl` erişimine ve bu özelliği içeren derlenmiş bir imaja ihtiyacınız var. Burada geçen kelimeler: [route (rota)](/tr/start/concepts/#host-path-ve-route-rota), [upstream](/tr/start/concepts/#upstream-ve-target-hedef).

## İmajı derleme

```bash
GATEWAY_FEATURES=kubernetes scripts/build-image.sh <tag>
```

## Kurulum

Gateway API CRD'leri (standard kanalı) kurulu olmalıdır. Denetleyici v1.2.1 sürümüyle denendi:

```bash
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml
```

Experimental kanalındaki `TLSRoute` ve `TCPRoute` (aynı sürümün `experimental-install.yaml` dosyası) varsa kullanılır; yoksa denetleyici bunların sunulmadığını günlüğe yazar ve devam eder.

Küme imajınızı çekebilmelidir: imajı bir kayıt defterine (registry) gönderin ya da kümeye yükleyin (bir kind kümesi için `kind load docker-image <tag>`). Manifestteki imajı düzenleyin, sonra uygulayın:

```bash
kubectl apply -f deploy/kubernetes/ployrix-gateway.yaml
```

Manifest bir namespace, bir service account, RBAC, `ployrix` adlı bir `GatewayClass`, bir Deployment (2 kopya), bir PodDisruptionBudget ve bir LoadBalancer Service oluşturur. GatewayClass, `ployrix.dev/gateway` denetleyici adını kullanır. Pod'lar şunu çalıştırır:

```text
--kubernetes-controller ployrix.dev/gateway --state-dir /var/lib/ployrix-gateway --admin 127.0.0.1:9901 --log-format json
```

## Bir Gateway ve bir rota

Bunun için 80. portta `shop` adlı bir Service içeren `apps` namespace'i gerekir.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: web
  namespace: apps
spec:
  gatewayClassName: ployrix
  listeners:
    - name: http
      port: 80
      protocol: HTTP
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: shop
  namespace: apps
spec:
  parentRefs: [{name: web}]
  hostnames: [shop.example.com]
  rules:
    - backendRefs: [{name: shop, port: 80}]
```

Her Gateway listener'ının portu pod'da açılır. Manifestteki Service, Gateway'lerinizin kullandığı portları listelemelidir (varsayılan olarak 80 ve 443).

## Denetleyicinin yapmasına izin verilenler

ClusterRole şunları verir:

- Gateway API nesneleri, Service'ler, Namespace'ler ve EndpointSlice'lar üzerinde `get`, `list` ve `watch`.
- Gateway API nesnelerinin durumu (status) üzerinde `patch`. Başka hiçbir şey yazılmaz.
- **Tüm kümenin Secret'ları** üzerinde `list` ve `watch`.

Son madde önemlidir. Herhangi bir namespace'teki bir Gateway bir TLS Secret'ı adlandırabilir ve RBAC, küme çapında bir izleme için "yalnızca TLS Secret'ları" izni veremez. Denetleyici API sunucusundan yalnızca `kubernetes.io/tls` Secret'larını ister ve yalnızca kendi Gateway'lerinin adlandırdıklarını tutar. Ama service account'un belirteci her Secret'ı listeleyebilir. Onu, Secret'lar için bir cluster-admin kimlik bilgisi gibi düşünün:

- Gateway'i başka hiçbir iş yükü olmayan kendi namespace'inde tutun.
- Orada küme operatörleri dışında kimsenin pod oluşturmasına ya da `pods/exec` kullanmasına izin vermeyin.
- Gateway'ler üzerinde `create` iznini yalnızca güvendiğiniz namespace'lere verin.

## Neler destekleniyor

| Nesne | Desteklenen | Durumda bir nedenle reddedilen |
|---|---|---|
| GatewayClass | `controllerName` eşleşmesi. | |
| Gateway | HTTP, HTTPS (Terminate, Secret sertifikalarıyla, ReferenceGrant ile namespace'ler arası), TLS Passthrough ve TCP listener'ları. `allowedRoutes`. | `spec.addresses`, UDP (listener `UDP listeners are not supported; use HTTP, HTTPS (TLS mode Terminate), TLS (TLS mode Passthrough) or TCP` ile reddedilir), `TLS` listener'larında TLS Terminate, port veya host çakışmaları. |
| HTTPRoute | `PathPrefix` ve `Exact` path, tam başlık, sorgu parametresi ve metot eşleşmeleri, istek ve yanıt başlığı değiştiricileri, yönlendirmeler, path yeniden yazma, ağırlıklı Service arka uçları. | Düzenli ifadeler, `RequestMirror`, `ExtensionRef`, CORS, host yeniden yazma, arka uç filtreleri, kural zaman aşımları. |
| GRPCRoute | Tam servis ve metot eşleşmeleri, başlık eşleşmeleri, h2c üzerinden arka uçlar. | Düzenli ifade metotları, diğer filtreler. |
| TLSRoute, TCPRoute | Tek kural, ağırlıklı arka uçlar. | Birden fazla kural. |

Arka uçlar yalnızca Service'lerdir (`ExternalName` değil) ve hazır uç noktalarıyla (endpoint) adreslenir. `appProtocol: kubernetes.io/h2c` h2c seçer. Arka uçları çözümlenemeyen bir kural `500` cevabı verir. Arka uçlarının hiç hazır uç noktası olmayan bir kural `503` cevabı verir.

## Çalıştığını kontrol etme

```bash
kubectl get gatewayclass ployrix
kubectl -n apps get gateway web
kubectl -n apps describe httproute shop
```

`kubectl get gatewayclass` çıktısında `ACCEPTED True`, `kubectl get gateway` çıktısında `PROGRAMMED True` görünür; Gateway'in ve rotanın `Accepted` koşulu `describe` çıktısındadır (ya da `.status` içinde). Bir rota reddedilirse `describe` nedenini yazar, örneğin `path match type RegularExpression is not supported`. Var olmayan bir Service'e giden rota `ResolvedRefs=False` (`BackendNotFound`) ile kabul edilir. Sonra bir istek gönderin:

```bash
curl -H 'Host: shop.example.com' http://<service external address>/
```

## Kaldırma

Gateway'lerinizin ve rotalarınızın da gitmesini istiyorsanız önce onları, sonra denetleyiciyi silin:

```bash
kubectl delete -f deploy/kubernetes/ployrix-gateway.yaml
```

Bu, namespace'i, Deployment'ı, Service'i, RBAC'ı ve GatewayClass'ı kaldırır. Oluşturduğunuz Gateway'ler ve rotalar, denetleyicinin yazdığı son durumla kümede kalır (durum temizlenmez). Gateway API CRD'leri de kalır; onları silmek (`kubectl delete -f <the standard-install.yaml you applied>`) her Gateway'i ve rotayı da birlikte siler.

## Bilinmesi gereken davranışlar

- Bir host adı, onu ilk talep eden rotanın namespace'ine aittir. Diğer namespace'lerin o host için rotaları kabul edilmez.
- Desteklenmeyen rota eşleşmeleri ya da filtreleri rotanın tamamını reddettirir. Hiçbir zaman yok sayılmazlar.
- İstemciler adreslerini korusun diye `externalTrafficPolicy: Local` ayarlanır.
- Bu kipte `SIGHUP`, `--config` dosyasını yeniden okumaz. Dosya yalnızca sınırlar, çözümleyici (resolver), önbellek ve ACME için bir şablondur.
- Tüm Gateway'ler için toplamda en fazla 32 port; yönetim API'sinin portu asla. Bunun ötesindeki listener'lar reddedilir (`PortUnavailable`).
- `*.example.com` tam olarak bir etikete (label) uyar.
- `RequestHeaderModifier.add` var olan bir değere eklemek yerine onu değiştirir.
- İzlenen her tür bir kez listelenene kadar hiçbir şey uygulanmaz. O zamana kadar son geçerli belge sunulur. Bu 2 dakikadan uzun sürerse nedeni günlüğe yazılır ve başlangıç yeniden denenir; son geçerli belge yoksa pod o zamana kadar hazır sayılmaz.
- Yüklenemeyen bir TLS Secret, o listener'ı `ResolvedRefs=False` ile kapalı bırakır. 256 KiB'tan büyük TLS Secret'lar dışarıda bırakılır.
- Birkaç kopya aynı durumu hesaplar; başka bir denetleyicinin yaptığı değişiklik yeniden okunur, hiçbir zaman üzerine yazılmaz.
- Başka bir namespace'teki rota, yalnızca Gateway listener'ının `allowedRoutes` ayarı o namespace'e izin veriyorsa kabul edilir (varsayılan, Gateway'in kendi namespace'idir).

Desteklenen nesneler ve alanlar [COMPATIBILITY.md](https://github.com/ployrix/gateway/blob/main/docs/COMPATIBILITY.md) dosyasında listelenir. Güvenlik notları: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/docs/SECURITY.md).

## Çalışmazsa

| Belirti | Olası neden |
|---|---|
| Gateway `Pending` durumunda kalıyor | `gatewayClassName` değeri `ployrix` değil ya da CRD'ler eksik. |
| Bir rota kabul edilmiyor | Yukarıda reddedilenlerden birini kullanıyor ya da host'un sahibi zaten başka bir namespace. |
| Bir host için `404` | Rotanın `parentRefs` ya da `allowedRoutes` ayarları eşleşmiyor. |
| Bir portta hiçbir şey dinlemiyor | Service o portu listelemiyor. |
| `503` | Service'in hazır uç noktası yok. |
| Pod'lar hazır olmuyor | Küme okunamıyor. Günlük nedenini yazar (`Kubernetes controller could not start`): API sunucusu cevap vermiyor, manifestteki RBAC uygulanmamış ya da CRD'ler eksik. |
