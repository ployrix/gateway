---
title: Yedekleme ve geri yükleme
description: Yönetim panelinin verisini yedekleyin, anahtarı güvende tutun ve aynı ya da yeni bir sunucuda geri yükleyin.
---

Panelin veritabanı hesapları, oturumları, API belirteçlerini, yapılandırma geçmişini ve denetim kaydını tutar. Gateway'in kendisi yalnızca son uygulanan yapılandırmayı saklar; bu yüzden yedeklediğiniz şey panelin geçmişidir. Bu sayfa bir yedeğin nasıl alınacağını, denetleneceğini ve geri yükleneceğini gösterir. Panel kipi için geçerlidir. Headless kipte yedeğiniz `gateway.json` dosyanızdır.

## Yedek nedir

Yedek, veritabanının tutarlı bir kopyasıdır ve veri klasöründeki `admin.key` anahtar dosyasıyla mühürlenir (AES-256-GCM). Yedekler `/var/lib/ployrix-gateway-admin/backups/` klasöründe `admin-<time>-<random>.pgwb` adlı, `0600` kipinde dosyalardır.

**Anahtar yedeğin içinde değildir.** `admin.key` olmadan hiçbir yedek açılamaz. Onu bir kez sunucudan uzakta güvenli bir yere, örneğin bir parola yöneticisine kopyalayın:

```bash
sudo cat /var/lib/ployrix-gateway-admin/admin.key
```

## Otomatik yedekler

Panel her 24 saatte bir yedek alır ve en yeni 14 tanesini saklar. Bunu panelde Settings, Backups altında değiştirin. Dosyaları sunucunun dışına kopyalayın: aynı diskteki bir yedek, disk bozulduğunda işe yaramaz. Mühürlü oldukları için her yerde saklanabilirler.

## Elle yedek alma ve denetleme

```bash
sudo ployrix-gateway-admin backup create --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin backup list   --data-dir /var/lib/ployrix-gateway-admin
sudo ployrix-gateway-admin backup verify <file> --data-dir /var/lib/ployrix-gateway-admin
```

`verify` dosyayı özel bir klasöre çözer, SQLite'ın bütünlük denetimini çalıştırır ve yedeğin neler içerdiğini yazdırır. Bir yedeğe güvenmeden önce onu çalıştırın. Panelde yedek oluşturmak ve indirmek için sahip (owner) rolü gerekir.

## Aynı sunucuda geri yükleme

Yalnızca sunucunun kendisinde, asla HTTP üzerinden değil. Önce paneli durdurun:

1. Paneli durdurun: `sudo systemctl stop ployrix-gateway-admin`
2. Geri yükleyin: `sudo ployrix-gateway-admin backup restore <file> --data-dir /var/lib/ployrix-gateway-admin`
3. Paneli başlatın: `sudo systemctl start ployrix-gateway-admin`

Ne olur:

- Dosya önce doğrulanır. Hasarlı bir dosya hiçbir şeyi değiştirmez.
- Mevcut veritabanı `admin.db.before-restore-<time>` olarak saklanır; böylece geri yüklemeyi geri alabilirsiniz. Aynı adın sonunda `-wal` olan bir dosya da varsa ona aittir: ikisini birlikte geri koyun.
- Geri yüklenen veritabanındaki her oturum sonlandırılır. Herkes yeniden giriş yapar.
- Gateway son yapılandırmasını sunmaya devam eder. Daha önceki bir yapılandırmaya dönmek için giriş yapın ve geri alın (bkz. [Güncelleme ve geri alma](/tr/manage/updates/)).

## Yeni bir sunucuda geri yükleme

1. Yeni sunucuya panel kipinde kurun ([Sunucuya kurulum](/tr/guides/install-server/)).
2. Paneli durdurun. Sakladığınız `admin.key` dosyasını `/var/lib/ployrix-gateway-admin/` klasörüne koyun (sahibi `ployrix-gw-admin`, kipi `0600`). Yedek dosyasını oradaki `backups` klasörüne kopyalayın. Yukarıdaki gibi geri yükleyin.
3. Paneli başlatın, eski hesabınız ve ikinci adımınızla giriş yapın ve istediğiniz sürüme geri dönün.

ACME sertifikaları yeni gateway tarafından yeniden alınır (önce alan adının DNS kaydı ona işaret etmelidir). Kendi sertifika dosyalarınızı ayrıca kopyalayın: onlar panelin yedeğine dahil değildir.

## Çalışmazsa

| Mesaj veya belirti | Ne yapmalı |
|---|---|
| `verify` başarısız | Dosya hasarlı ya da anahtar onu mühürleyen anahtar değil. Daha eski bir yedeği deneyin ve doğru `admin.key` dosyasına sahip olduğunuzu denetleyin. |
| Geri yüklemeden sonra kimse giriş yapamıyor | Geri yüklenen veritabanında yedeğin alındığı andaki hesaplar vardır. Sunucuda `ployrix-gateway-admin user reset-password <email>` kullanın. |

Tam rehber: [BACKUP.md](https://github.com/ployrix/gateway/blob/main/docs/admin/BACKUP.md).
