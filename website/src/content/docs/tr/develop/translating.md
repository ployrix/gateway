---
title: Belgeleri çevirme
description: Bu siteye nasıl dil eklenir, yedek dil nasıl çalışır ve çevirmenler için kurallar.
---

Bu sayfa, gateway'in belgelerini başka bir dilde okuyor ve çevirisine yardım etmek istiyorsanız sizin için. Rust bilmeniz gerekmez. Sonunda bir dil ekleyebilir, sayfaları teker teker çevirebilir ve sonucu denetleyebilirsiniz. Bu site [Starlight](https://starlight.astro.build/) ile derlenir. İngilizce varsayılan dildir ve sitenin kökünde bulunur. Türkçe (`tr`) ilk çeviridir. Diğer diller aynı yolu izler.

Her şeyi çevirmek zorunda değilsiniz. Çevirmediğiniz sayfalar İngilizceye düşer.

## Website klasöründe çalışın

Tüm dosyalar `website/` içindedir. Node.js ve pnpm gerekir.

```bash
cd website
pnpm install --frozen-lockfile
pnpm dev        # http://localhost:4321 adresinde canlı önizleme
pnpm build      # tam derleme, iç bağlantıları denetler
```

Astro telemetrisinin kapalı olduğundan emin olmak için kabuğunuzda `ASTRO_TELEMETRY_DISABLED=1` ayarlayın. Betikler bunu zaten ayarlar.

## Dil ekleme

Dilin kodunu kullanın, örneğin `de`.

1. **Yerel ayarı (locale) ekleyin**: `astro.config.mjs` içinde, `locales` altına:

   ```js
   locales: {
     root: { label: 'English', lang: 'en' },
     tr: { label: 'Türkçe', lang: 'tr' },
     de: { label: 'Deutsch', lang: 'de' },
   },
   ```

2. **Klasörü oluşturun**: `src/content/docs/de/`.
3. **İngilizceden bir sayfayı** aynı dosya adı ve yolla içine **kopyalayın**. `src/content/docs/start/quick-start.md` için kopya `src/content/docs/de/start/quick-start.md` olur.
4. Ön bilgideki (front matter) `title` ve `description` değerlerini ve sayfanın metnini **çevirin**.
5. `astro.config.mjs` içindeki **kenar çubuğu etiketlerini çevirin**. Her gruba bir `translations` girdisi ekleyin:

   ```js
   { label: 'Start', translations: { tr: 'Başlangıç', de: 'Start' }, items: [ ... ] }
   ```

6. **Arayüz metinlerini çevirin** (arama kutusu, "On this page" ve benzerleri). `src/content/i18n/tr.json` dosyasını `src/content/i18n/de.json` olarak kopyalayın ve değerleri çevirin. Anahtarları koruyun.
7. `pnpm dev` **çalıştırın** ve `/de/` adresine bakın. Sonra `pnpm build` çalıştırın. Derleme hatasız ve bozuk bağlantı olmadan bitmelidir.

Bir pull request gönderin. Hangi sayfaları çevirdiğinizi yazın.

## Yedek dil nasıl çalışır

Starlight sayfayı önce dil klasöründe arar. Orada yoksa İngilizce sayfayı çevrilmiş adreste gösterir (örneğin `/tr/start/concepts/` İngilizce metni gösterir) ve içeriğin henüz o dilde olmadığını belirten bir uyarı ekler. Uyarı metni `src/content/i18n/<code>.json` içindeki `i18n.untranslatedContent` anahtarıdır.

Bu yüzden sayfaları teker teker çevirebilirsiniz. Starlight'ın onları eşleştirebilmesi için İngilizce sayfayla aynı dosya adını koruyun.

## Bugün çevrilmiş sayfalar

Sitenin her sayfasının `src/content/docs/tr/` içinde, İngilizce sayfayla aynı yolda bir Türkçe kopyası vardır. Bir İngilizce sayfayı değiştirdiğinizde Türkçe kopyasını da aynı pull request'te değiştirin. Yedek dil davranışı yeni bir dil için ve çevirisi henüz olmayan yeni bir sayfa için geçerli kalır.

## Çevirmenler için kurallar

İngilizce gibi kısa ve sade tutun. Paragraf başına tek fikir.

**Çevirmeyin:**

- komutları ve çıktılarını (`ployrix-gateway --check-config`),
- bayrakları (`--state-dir`),
- yapılandırma anahtarlarını ve değerlerini (`trusted_proxies`, `"protocol": "https"`),
- dosya yollarını ve URL'leri,
- kod bloklarını; kendi eklediğiniz yorumlar hariç,
- ortam değişkenlerini ve başlık adlarını,
- ürün adını, **Ployrix Gateway**.

**Çevirin:** sayfa başlıklarını, açıklamaları, ara başlıkları ve kodun çevresindeki metni.

**Ayrıca:**

- Bağlantıları çalışır tutun. Varsa kendi dilinizdeki sayfaya bağlantı verin (`/tr/install/`). İngilizce yola bağlantı vermek de olur: sayfayı ya da yedeğini gösterir. Türkçe sayfalar bunun istisnasıdır: her sayfanın Türkçe bir kopyası olduğu için Türkçe bir sayfa yalnızca `/tr/...` sayfalarına, Türkçe başlıkların çapalarıyla bağlantı verir. `pnpm build` önce `scripts/check-tr-links.mjs` betiğini çalıştırır ve Türkçe bir sayfadan İngilizce bir sayfaya giden bağlantıda başarısız olur.
- Dosya adlarını, yolları, alan adlarını ve JSON'u olduğu gibi bırakın. Yalnızca çevrelerindeki kelimeleri çevirin.
- İngilizcede yaygın bir karşılığı olmayan bir teknik terim (listener, upstream, route) varsa İngilizce kelimeyi koruyun ve ilk geçtiği yerde kendi dilinizde kısa bir açıklama ekleyin.
- Programın yazdığı hata mesajlarını çevirmeyin. Olduğu gibi gösterin ve kendi dilinizde açıklayın.
- İki nokta içeren bir ön bilgi `description` değerini tırnak içine alın.
- Markdown yapısını koruyun: aynı başlık sırası, listeler ve uyarı kutuları (`:::tip`). `:::tip` sonrasındaki köşeli parantez içindeki metin başlıktır, onu çevirin.
- İngilizce sayfada olmayan bilgiler eklemeyin. İngilizce sayfa yanlışsa önce İngilizceyi düzeltin.
- Tüm çeviri boyunca aynı şey için aynı kelimeyi kullanın. İşe yarıyorsa pull request açıklamanızda kısa bir kelime listesi tutun.
- Analitik yok, harici yazı tipi yok, başka sitelerden betik yok.
- Pull request'i göndermeden önce `pnpm build` çalıştırın.

## İngilizceyi düzeltme

Her sayfada dosyayı GitHub'da (`https://github.com/ployrix/gateway`) açan bir "Edit page" bağlantısı vardır. Komutlar, bayraklar, yapılandırma anahtarları, varsayılanlar ve portlar gibi bilgiler kodla ya da `docs/` içindeki başvuru belgeleriyle eşleşmelidir.
