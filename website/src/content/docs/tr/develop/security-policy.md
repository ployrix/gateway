---
title: Güvenlik politikası
description: Bir güvenlik açığı nasıl bildirilir ve hangi sürümler düzeltme alır.
---

Bir gateway'deki güvenlik sorunları birçok siteyi aynı anda açığa çıkarabilir; bu yüzden proje sizden onları önce gizlice bildirmenizi ister. Bu sayfa nasıl bildireceğinizi, neleri ekleyeceğinizi ve sonra ne olacağını söyler. Bir güvenlik açığı bulduysanız ya da hangi sürümlerin düzeltme aldığını bilmek istiyorsanız okuyun.

## Gizlice bildirin

Herkese açık bir issue açmayın. GitHub'ın özel güvenlik açığı bildirimini kullanın: deponun **Security** sekmesini, sonra **Report a vulnerability** seçeneğini açın.

Şunları ekleyin:

- sürüm (`ployrix-gateway --version`),
- ilgili yapılandırma, sırları çıkarılmış olarak,
- sorunu yeniden üreten adımlar ya da bir istek.

5 iş günü içinde bir alındı yanıtı alırsınız. Desteklenen sürümlerdeki doğrulanmış sorunlar hızla düzeltilir ve düzeltmeyle birlikte bir güvenlik duyurusu yayımlanır. Lütfen açıklamadan önce düzeltme için makul bir süre tanıyın.

## Desteklenen sürümler

Yalnızca en son `0.x` sürümü düzeltme alır. Proje 1.0 öncesindedir.

## Kapsam

Kapsamda: gateway, yönetim paneli, Doctor, kurulum programı, sürüm dosyaları, betikler, iş akışları, kapsayıcı imajı ve dağıtım örnekleri.

Kapsam dışında: zaten yetkili bir yöneticinin tasarlandığı gibi davranmasını gerektiren zayıflıklar, hiçbir tek sunucunun karşılayamayacağı trafik hacimleri ve sıkılaştırma önerilerini yok sayan kurulumlar.

## Daha fazlası

- Kodun izlediği kurallar: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/docs/SECURITY.md).
- Tehdit modeli: [THREAT_MODEL.md](https://github.com/ployrix/gateway/blob/main/docs/THREAT_MODEL.md).
- Politikanın kendisi: [SECURITY.md](https://github.com/ployrix/gateway/blob/main/SECURITY.md).

## Bildirdikten sonra ne olur

1. 5 iş günü içinde bir alındı yanıtı alırsınız.
2. Bakımcılar sorunu yeniden üretir ve kabul edilip edilmediğini size söyler.
3. Bir düzeltme gizlice hazırlanır ve yayımlanır.
4. Düzeltmeyle birlikte bir güvenlik duyurusu yayımlanır. İsterseniz adınız anılır.

Bir şeyin güvenlik sorunu olup olmadığından emin değilseniz yine de gizlice bildirin.
