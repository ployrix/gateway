---
title: Kubernetes
description: "Gateway'i bir Kubernetes Gateway API denetleyicisi olarak çalıştırın, Gateway ve HTTPRoute nesneleriyle yönlendirin ve neyi okumaya yetkili olduğunu öğrenin."
---

Kubernetes kapsayıcılarınızı bir sunucu kümesinde çalıştırır. Gateway API, onun "bu host adı şu servise gider" demenin standart yoludur: `Gateway` ve `HTTPRoute` nesneleri yazarsınız, bir denetleyici (controller) de bunları gerçek yönlendirmeye çevirir. Ployrix Gateway böyle bir denetleyicidir; imajı `ghcr.io/ployrix/gateway:<sürüm>-kubernetes`. Kümeyi izler, nesnelerden tek bir gateway belgesi oluşturur ve durumu geri yazar; böylece `kubectl` bir rotanın kabul edilip edilmediğini gösterir.

Uygulamalarınızın `Ingress` nesneleri varsa gateway onları da sunar: bkz. [Kubernetes Ingress](/tr/install/kubernetes-ingress/).

Uygulamalarınız Kubernetes'te çalışıyorsa ve giriş noktası olarak bu gateway'i istiyorsanız bu sayfayı kullanın. Sonunda denetleyici kurulmuş ve bir site yönlendirilmiş olur. Bir kümeye `kubectl` erişimine ihtiyacınız var. Burada geçen kelimeler: [route (rota)](/tr/start/concepts/#host-path-ve-route-rota), [upstream](/tr/start/concepts/#upstream-ve-target-hedef).

## Kurulum

Gateway API CRD'leri (standard kanalı) kurulu olmalıdır. Denetleyici v1.2.1 sürümüyle denendi:

```bash
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.2.1/standard-install.yaml
```

Experimental kanalındaki `TLSRoute` ve `TCPRoute` (aynı sürümün `experimental-install.yaml` dosyası) varsa kullanılır; yoksa denetleyici bunların sunulmadığını günlüğe yazar ve devam eder.

Manifest yayınlanan imajı kullanır: `ghcr.io/ployrix/gateway:<sürüm>-kubernetes`. Uygulayın:

```bash
kubectl apply -f deploy/kubernetes/ployrix-gateway.yaml
```

Manifest bir namespace, bir service account, RBAC, `ployrix` adlı bir `GatewayClass` ve bir `IngressClass`, [Ingress'ler](/tr/install/kubernetes-ingress/#kim-ne-yapabilir) için bir ConfigMap, bir Deployment (2 kopya), bir PodDisruptionBudget ve bir LoadBalancer Service oluşturur. GatewayClass, `ployrix.dev/gateway` denetleyici adını kullanır. Pod'lar şunu çalıştırır:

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

- Gateway API nesneleri, Ingress'ler, IngressClass'lar, Service'ler, Namespace'ler ve EndpointSlice'lar üzerinde `get`, `list` ve `watch`.
- ConfigMap'ler üzerinde `get`, `list` ve `watch`. Yalnızca adlarını izler ve bir BackendTLSPolicy'nin yetkili olarak gösterdiklerini okur.
- Gateway API nesnelerinin ve Ingress'lerin durumu (status) üzerinde `patch`; bir Ingress'te neyin yanlış olduğunu söyleyen Event'ler üzerinde `create` ve `patch`. Kendi namespace'inde ayrıca `ployrix-gateway-ingress` ConfigMap'i üzerinde `patch`. Başka hiçbir şey yazılmaz.
- **Tüm kümenin Secret'ları** üzerinde `list` ve `watch`.

Son madde önemlidir. Herhangi bir namespace'teki bir Gateway ya da Ingress bir TLS Secret'ı adlandırabilir ve RBAC, küme çapında bir izleme için "yalnızca TLS Secret'ları" izni veremez. Denetleyici API sunucusundan yalnızca `kubernetes.io/tls` Secret'larını ister ve yalnızca kendi Gateway'lerinin ve Ingress'lerinin adlandırdıklarını tutar. Ama service account'un belirteci her Secret'ı listeleyebilir. Onu, Secret'lar için bir cluster-admin kimlik bilgisi gibi düşünün:

- Gateway'i başka hiçbir iş yükü olmayan kendi namespace'inde tutun.
- Orada küme operatörleri dışında kimsenin pod oluşturmasına ya da `pods/exec` kullanmasına izin vermeyin.
- Gateway'ler üzerinde `create` iznini yalnızca güvendiğiniz namespace'lere verin.

## Neler destekleniyor

| Nesne | Desteklenen | Durumda bir nedenle reddedilen |
|---|---|---|
| GatewayClass | `controllerName` eşleşmesi. | |
| Gateway | HTTP, HTTPS (Terminate, Secret sertifikalarıyla, ReferenceGrant ile namespace'ler arası), TLS Passthrough ve TCP listener'ları. `allowedRoutes`. | `spec.addresses`, `spec.tls` ve `tls.frontendValidation` (istemci sertifikaları), UDP (listener `UDP listeners are not supported; use HTTP, HTTPS (TLS mode Terminate), TLS (TLS mode Passthrough) or TCP` ile reddedilir), `TLS` listener'larında TLS Terminate, port veya host çakışmaları. |
| HTTPRoute | `PathPrefix`, `Exact` ve `RegularExpression` path (ifade path'in tamamına uymalıdır), başlık eşleşmeleri (tam ya da değerin tamamına uyan bir düzenli ifade), tam sorgu parametresi ve metot eşleşmeleri, istek ve yanıt başlığı değiştiricileri, yönlendirmeler, path yeniden yazma, `CORS`, `RequestMirror`, `timeouts`, `retry`, ağırlıklı Service arka uçları. | Sorgu parametresi için düzenli ifadeler, `ExtensionRef`, arka uç filtreleri, kimlik bilgileriyle birlikte `*` için CORS. |
| GRPCRoute | Tam ya da düzenli ifadeli servis ve metot eşleşmeleri, başlık eşleşmeleri, h2c üzerinden arka uçlar. | Diğer filtreler. |
| TLSRoute, TCPRoute | Tek kural, ağırlıklı arka uçlar. | Birden fazla kural. |
| BackendTLSPolicy | Bir Service'e HTTPS; sertifikası her zaman denetlenir (aşağıya bakın). | Secret'lardan yetkililer, host adının kendisini içermeyen `subjectAltNames`. |

Arka uçlar yalnızca Service'lerdir (`ExternalName` değil) ve hazır uç noktalarıyla (endpoint) adreslenir. `appProtocol: kubernetes.io/h2c` h2c seçer. Arka uçları çözümlenemeyen bir kural `500` cevabı verir. Arka uçlarının hiç hazır uç noktası olmayan bir kural `503` cevabı verir.

## Uygulamalarınıza HTTPS

Varsayılan olarak istekler gateway'den pod'lara şifresiz gider. BackendTLSPolicy bir Service için HTTPS'i açar ve sertifikasının nasıl denetleneceğini söyler. Gateway API 1.4 (`v1`) ya da 1.2 veya 1.3'ün deneysel CRD'leri (`v1alpha3`) gerekir.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: BackendTLSPolicy
metadata: {name: shop-tls, namespace: apps}
spec:
  targetRefs: [{group: "", kind: Service, name: shop}]
  validation:
    hostname: shop.apps.svc
    caCertificateRefs: [{group: "", kind: ConfigMap, name: shop-authority}]
```

`hostname`, sertifikanın ait olması gereken addır. ConfigMap, yetkilinin sertifikasını aynı ad alanında `ca.crt` altında tutar. Herkesin tanıdığı bir yetkilinin sertifikası için `caCertificateRefs` yerine `wellKnownCACertificates: System` yazın.

Politika uygulanamıyorsa, örneğin ConfigMap yoksa, istekler `500` alır. Hiçbir zaman TLS'siz gönderilmezler. Nedenini `kubectl -n apps describe backendtlspolicy shop-tls` söyler.

## Çalıştığını kontrol etme

```bash
kubectl get gatewayclass ployrix
kubectl -n apps get gateway web
kubectl -n apps describe httproute shop
```

`kubectl get gatewayclass` çıktısında `ACCEPTED True`, `kubectl get gateway` çıktısında `PROGRAMMED True` görünür; Gateway'in ve rotanın `Accepted` koşulu `describe` çıktısındadır (ya da `.status` içinde). Bir rota reddedilirse `describe` nedenini yazar, örneğin `rules[0]: filter ExtensionRef is not supported`. Var olmayan bir Service'e giden rota `ResolvedRefs=False` (`BackendNotFound`) ile kabul edilir. Sonra bir istek gönderin:

```bash
curl -H 'Host: shop.example.com' http://<service external address>/
```

## Kaldırma

Gateway'lerinizin ve rotalarınızın da gitmesini istiyorsanız önce onları, sonra denetleyiciyi silin:

```bash
kubectl delete -f deploy/kubernetes/ployrix-gateway.yaml
```

Bu, namespace'i, Deployment'ı, Service'i, RBAC'ı, GatewayClass'ı ve IngressClass'ı kaldırır. Oluşturduğunuz Gateway'ler, rotalar ve Ingress'ler, denetleyicinin yazdığı son durumla kümede kalır (durum temizlenmez). Gateway API CRD'leri de kalır; onları silmek (`kubectl delete -f <the standard-install.yaml you applied>`) her Gateway'i ve rotayı da birlikte siler.

## Bilinmesi gereken davranışlar

- Bir host adı, rotası ona zaten sahip olan namespace'e aittir; yeni rotalar arasında en eskisi alır. Diğer namespace'lerin o host için rotaları kabul edilmez.
- Yayında olan yerinde kalır: sonradan değiştirilen daha eski bir Gateway ya da rota, yayında olandan port, host adı veya sertifika alamaz; o geçici olarak bozukken de (örneğin Secret'ı yokken) alamaz. Denetleyici bunu kendi yazdığı durumlardan okur; bu yüzden kiracılara `gateways/status` veya rotaların `status` alanını yazma izni vermeyin.
- Desteklenmeyen rota eşleşmeleri ya da filtreleri rotanın tamamını reddettirir. Hiçbir zaman yok sayılmazlar.
- İstemciler adreslerini korusun diye `externalTrafficPolicy: Local` ayarlanır.
- Bu kipte `SIGHUP`, `--config` dosyasını yeniden okumaz. Dosya yalnızca sınırlar, çözümleyici (resolver), önbellek ve ACME için bir şablondur.
- Tüm Gateway'ler için toplamda en fazla 32 port; yönetim API'sinin portu asla. Bunun ötesindeki listener'lar reddedilir (`PortUnavailable`); önce yayında olanlar, sonra en eski Gateway'ler gelir.
- `*.example.com` tam olarak bir etikete (label) uyar.
- `timeouts` yanıt başlayana kadar sayar; bu yüzden uzun bir indirme yarıda kesilmez. `0s` bir sınırı kapatır.
- `RequestMirror` kopyaları hiçbir zaman çerez, `Authorization` ya da API anahtarı taşımaz. 64 KiB'a kadar gövdeler kopyalanır; daha büyük gövdeli bir istek kopyalanmaz.
- `retry` yalnızca GET, HEAD ve OPTIONS isteklerini yineler.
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
| `500` | Bir arka uç yok ya da BackendTLSPolicy'si uygulanamıyor. Rota ve politika için `describe` çalıştırın. |
| `503` | Service'in hazır uç noktası yok. BackendTLSPolicy varsa: pod'un sertifikası `hostname` için değil ya da o yetkiliden değil. |
| Pod'lar hazır olmuyor | Küme okunamıyor. Günlük nedenini yazar (`Kubernetes controller could not start`): API sunucusu cevap vermiyor, manifestteki RBAC uygulanmamış ya da CRD'ler eksik. |
