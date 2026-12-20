---
title: Yönetim paneli geliştirme
description: apps/gateway-admin içindeki Svelte yönetim paneli üzerinde çalışma.
---

Panel, gateway'in web arayüzüdür ([Yönetim paneli](/tr/manage/admin-panel/)). Bu sayfa onu değiştirenler içindir. Vite ile derlenen bir Svelte 5 ve TypeScript uygulamasıdır. `apps/gateway-admin` içinde bulunur. Sonunda onu düzenlerken çalıştırabilir, denetimlerini çalıştırabilir ve programa gömebilirsiniz. Node.js 24 ve pnpm 10 gerekir.

## Çalıştırma

Panelin arka ucunu (yönetim programı) varsayılan adresi `127.0.0.1:9443` üzerinde başlatın, sonra başka bir terminalde:

```bash
cd apps/gateway-admin
pnpm install --frozen-lockfile
pnpm dev
```

Vite uygulamayı sunar ve `/api` isteklerini `http://127.0.0.1:9443` adresine aktarır.

## Denetimler

```bash
pnpm lint
pnpm typecheck
pnpm test
pnpm build
```

Dördü de geçmelidir. `pnpm build`, `apps/gateway-admin/dist` klasörünü yazar.

## Programa gömme

Yönetim crate'i, varsa `apps/gateway-admin/dist` klasörünü gömer. Önce paneli, sonra crate'i derleyin:

```bash
pnpm build
cd ../.. && cargo build -p ployrix-gateway-admin
```

Derlenmiş bir panel olmadan yönetim API'si çalışır ve `/` bunu söyler.

Panel, yönetim API'sinin bir istemcisidir: kullandığı her yol CLI ile aynı yetkilendirme, doğrulama ve denetimden geçer.

## Ne nerede

| Klasör | İçerik |
|---|---|
| `src/pages/` | Panelin her sayfası için bir dosya ya da klasör (Overview, Config, Security, Settings ve modül sayfaları). |
| `src/components/` | Sekmeler, tablolar ve simgeler gibi ortak parçalar. |
| `src/lib/` | API istemcisi, gezinme listesi (`nav.ts`), izin türleri ve yardımcılar; testleri yanlarında. |

Bir izin gerektiren sayfa bunu `src/lib/nav.ts` içinde belirtir. Sunucu izni yeniden denetler: bir bağlantıyı gizlemek güvenlik değildir.
