---
title: CLI'yi API belirteciyle kullanma
description: Bir API belirteci oluşturun, güvenle saklayın ve yalnızca sahibin yapabildiği değişiklikler dahil ployrix-gateway komutlarıyla kullanın.
---

Komut satırının yönetim API'siyle konuşması için bir anahtara, yani bir API belirtecine ihtiyacı vardır. Bu rehberde panelde bir belirteç oluşturacak, onu yalnızca sizin okuyabildiğiniz bir dosyaya kaydedecek ve ilk komutlarınızı çalıştıracaksınız. Sonunda kendi bilgisayarınızdan ya da bir betikten `ployrix-gateway status` çalıştırabilir ve bir yapılandırma uygulayabilirsiniz.

Panel kipinde kurulmuş bir gateway'e ve bir sahip ya da yönetici hesabına ihtiyacınız var. Sunucunun kendisinde belirteç gerekmez: `sudo ployrix-gateway ...` panel ve terminal kipinde root'un soketini kullanır. Burada geçen kelimeler: [API belirteci ve kapsam](/tr/start/concepts/).

## 1. Belirteci oluşturun

1. Panele giriş yapın.
2. **Users and access**, sonra **API tokens** bölümünü açın.
3. Bir belirteç oluşturun. Ne için olduğunu söyleyen bir ad verin (`ci-deploy`), gereken kapsamları seçin ve bir bitiş tarihi koyun.
4. Belirteci kopyalayın. Yalnızca bir kez gösterilir.

Belirtecin neler yapabileceğini kapsamlar belirler:

| Kapsam | İzin verdiği |
|---|---|
| `read` | Rotalara (route), upstream'lere (isteklerin iletildiği arka uç sunucu), duruma ve geçmişe bakmak. |
| `config_write` | Yapılandırmayı değiştirmek, uygulamak ve geri almak. |
| `certificates` | Sertifika içe aktarmak, yenilemek ve temizlemek. |
| `users` | Panel hesaplarını yönetmek. |
| `settings` | Panel ayarlarını ve modülleri değiştirmek. |
| `backups` | Yedek oluşturmak, indirmek ve geri yüklemek. |
| `audit` | Denetim kaydını okumak. |
| `requests` | İstekleri cevaplandıkça, ziyaretçi adresleriyle birlikte izlemek. |

Bir belirtece işi görecek en küçük kapsam kümesini verin. Yalnızca dosya uygulayan bir dağıtım betiği için `read` ve `config_write` yeter.

Bazı değişiklikleri yalnızca sahip yapabilir; örneğin bir modülü açıp kapatmak. Bunlar için bir sahibe ait olan ve `settings` kapsamını taşıyan bir belirteç gerekir. Bunlar olmadan komut reddedilir (çıkış kodu `6`).

Belirteçler yalnızca giriş yaptıktan sonra panelde oluşturulabilir. Terminalin root soketinde oluşturulamaz ve CLI de oluşturamaz.

## 2. Bir dosyaya kaydedin

Belirteci yalnızca sizin okuyabildiğiniz bir dosyada tutun, komut satırına asla yazmayın; çünkü argümanlar süreç listelerinde ve kabuk geçmişinde görünür:

```bash
mkdir -p ~/.config/ployrix
(umask 077; cat > ~/.config/ployrix/gateway.token)    # paste the token, press Enter, then Ctrl+D
export PLOYRIX_GATEWAY_TOKEN_FILE=~/.config/ployrix/gateway.token
export PLOYRIX_GATEWAY_URL=https://admin.example.com
```

`PLOYRIX_GATEWAY_URL` panelin adresidir. Verilmezse CLI `http://127.0.0.1:9443` kullanır; bu, sunucunun kendisinde doğrudur. Başka her adres için düz `http://` reddedilir. Panel özel bir sertifika otoritesi kullanıyorsa `--ca-file ca.pem` ekleyin.

## 3. Kullanın

```bash
ployrix-gateway status
ployrix-gateway route list
ployrix-gateway config export --output gateway.json
# gateway.json dosyasını düzenleyin
ployrix-gateway config apply gateway.json --dry-run
ployrix-gateway config apply gateway.json
echo $?
```

`config apply`, siteleriniz dahil tüm yapılandırmanın yerine dosyayı koyar; bu yüzden dışa aktardığınız dosyadan başlayın. `ployrix-gateway config history` önceki sürümleri listeler, `ployrix-gateway config rollback <sürüm> --yes` birini geri getirir.

`--dry-run` farkı yazdırır ve hiçbir şeyi değiştirmez. Çıkış kodu bir betiğe ne olduğunu söyler. `0` başarı, `3` geçersiz yapılandırma, `4` çakışma (yapılandırmayı başkası önce değiştirdi), `6` eksik kapsamdır. Tüm kodlar [Komut satırı (CLI)](/tr/manage/cli/#çıkış-durumu) sayfasındadır.

Bu arada yapılan bir değişikliğin üzerine yazmamak için başladığınız sürümü verin: `config apply gateway.json --base 12`. Sürüm değişmişse komut `4` çıkış koduyla durur ve hiçbir şeyi değiştirmez.

## 4. İptal edin

Bir belirteç kaybolduysa ya da sızdıysa panelde iptal edin (**Users and access**, **API tokens**). `ployrix-gateway security tokens` belirteçleri sahibi, kapsamları, bitiş tarihi ve son kullanımıyla listeler. `security posture` gibi bu komut da Users iznini gerektirir (belirteç için `users` kapsamı); yoksa komut `6` ile çıkar.

## Çalışmazsa

| Belirti | Olası sebep |
|---|---|
| `6` permission denied | Belirtecin süresi dolmuş, iptal edilmiş ya da kapsamı yok. `ployrix-gateway security tokens` çıktısına bakın (komutun kendisi `users` kapsamı ister; bu kapsama sahip bir hesapla ya da panelden bakın). |
| Connection refused | `--url` yanlış ya da panel yalnızca `127.0.0.1` üzerinde dinliyor. Bir SSH tüneli kullanın: `ssh -L 9443:127.0.0.1:9443 server`. |
| CLI `http://` adresini reddediyor | Uzak bir panel için `https://` kullanın. |

## Sonraki adım

- [Komut satırı (CLI)](/tr/manage/cli/)
- [GitOps](/tr/manage/gitops/)
