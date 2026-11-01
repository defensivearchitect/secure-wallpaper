# secure-wallpaper

1080p (ve diğer) videoları **masaüstü arka planı** olarak oynatan; güvenlik ve
performans için tasarlanmış, **tek dosya C++**, **sıfır 3. parti bağımlılık**,
**sıfır ağ kodu** bir Windows duvar kağıdı motoru.

Ticari "Wallpaper Engine"den farkı: gömülü tarayıcı yok, Workshop/indirilen içerik yok,
script/eklenti yok, ağ yok. Sadece senin videonu, Windows'un kendi donanım çözücüsüyle
oynatır. Ayrıntılı güvenlik analizi: [THREAT_MODEL.md](THREAT_MODEL.md).

## İki sürüm

| | **v1** `secure-wallpaper.exe` | **v2** `secure-wallpaper-v2.exe` — önerilen |
|---|---|---|
| Mimari | Tek sertleştirilmiş süreç | Broker + **AppContainer'lı decoder** |
| Decoder izolasyonu | — | **AppContainer** (yetenek yok → ağsız), job'lu, yalnızca 2 dosyaya salt-okunur; Low-IL'e otomatik geri düşer |
| Kötü amaçlı videoda RCE | Ana süreçle sınırlı | **AppContainer'da hapsolur, ağa çıkamaz** |

v2, videoyu çözen (tek gerçek saldırı yüzeyi olan) kodu ayrı bir **AppContainer** sürecinde
izole eder: hiçbir yetenek verilmediği için ağ OS düzeyinde reddedilir (admin/firewall
gerekmez). "Üst düzey nihai form" budur. v1 basit bir yedek olarak kalır.

---

## Hızlı başlangıç (çift tıkla)

- **BASLAT.bat** (veya `secure-wallpaper-ui.exe`) → **kontrol panelini açar.**
  Panel açılınca duvar kağıdı başlar; paneli (X) kapatınca **her şey durur** (kalıcı değil).
- **TEMIZLE.bat** → bir videoyu inceler + temiz (video-only) kopyasını üretir (üzerine sürükle-bırak)
- **DURDUR.bat** → panel olmadan hızlı durdurma

### Kontrol paneli (secure-wallpaper-ui.exe)

Derin mavi, premium bir kontrol paneli — İngilizce, aynı güvenlik felsefesi (native Win32 + GDI+,
sıfır 3. parti bağımlılık, sertleştirilmiş). Merkezinde bir **duvar kağıdı kütüphanesi** var:
- **+ Add wallpaper** — bir video ekle; sandbox'ta temizlenip yerel `library/` klasörüne kopyalanır.
- **Önizleme ızgarası** — her duvar kağıdı bir karo olarak görünür; **üstüne gelince kısa bir hareketli
  önizleme oynar**, tıklayınca o duvar kağıdı uygulanır. Önizlemeler **kayıpsız PNG karelerdir**: kareler
  bir kez çıkarılırken video, **oynatmayla aynı ağsız AppContainer içinde** çözülür; ızgara ise yalnızca
  PNG çizer (gösterimde decoder yok). Yani hiçbir video sandbox dışında çözülmez ve klasöre atılan aynı
  isimli sahte bir dosya önizlemeyi değiştiremez. Yalnız üstüne gelinen karo oynar; pencere küçültülünce
  veya tepsiye düşünce önizlemeler tamamen durur (boşta ~%0 tüketim).
- **Monitor** (All / Primary / belirli ekran), **Cover / Contain**, **Loop**, **Save power** (kaplanınca duraklat)
- **On close (X):** **Minimize to tray** (tepsiye küçült, duvar kağıdı sürer) ya da **Quit on close** (her şeyi kapat)
- **START / STOP** ve canlı durum (RUNNING / STOPPED)
- Paneli açmak duvar kağıdını başlatır, kapatmak durdurur. Otomatik başlatma (boot) yoktur.

Derlemek (gerekirse):
```powershell
powershell -ExecutionPolicy Bypass -File .\build_v2.ps1   # motor
powershell -ExecutionPolicy Bypass -File .\build_ui.ps1   # kontrol paneli
```

## Videoları temizleme (güven duymadığın / AI videolar için)

İnternetten / AI ile ürettiğin videolara güvenmiyorsan, oynatmadan önce temizle. Temizleyici
artık **native C++'a gömülü** — Python gerekmez, hiçbir bağımlılık yok:

- **Panelde:** "+ Add wallpaper" düğmesi → videoyu seç, otomatik temizlenip kütüphaneye eklenir.
- **TEMIZLE.bat:** bir videoyu üzerine sürükle-bırak.
- **Komut satırı:** `secure-wallpaper-ui.exe --sanitize "girdi.mov" "cikti.mp4"`

Ne yapar: **sadece video akışını** taze, minimal bir kaba yeniden paketler — ses, edit list,
iods, metadata, trailing veri atılır. **Yeniden kodlama yok → kalite birebir aynı.** (C++ çıktısı,
daha önceki Python aracının çıktısıyla bayt-bayt aynıdır; SHA256 ile doğrulandı.)

> İsteğe bağlı derin adli inceleme: `tools\sanitize_video.py` (atom ağacı + gömülü imza taraması +
> gerçek-PE doğrulaması) Python ile çalışır; uygulamanın çalışması için gerekli değildir.
>
> Not: Sıkıştırılmış video verisinin içinde "MZ" gibi kısa baytlar tesadüfen belirir — gerçek
> .exe değildir (piksel verisi, çalıştırılamaz) ve ancak yeniden kodlamayla gider.

İstersen tek seferlik kurulum (opsiyonel, şeffaf, geri alınabilir):

```powershell
# Firewall BLOCK kuralı (admin gerekir) + her oturumda otomatik başlat
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Autostart

# Her şeyi geri al
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

---

## Dosyalar

| Dosya | Ne |
|---|---|
| `wallpaper_engine.cpp` | v1 motoru — tek, denetlenebilir kaynak dosyası |
| `wallpaper_engine_v2.cpp` | v2 motoru — broker + sandbox'lı decoder (tek dosya, iki rol) |
| `app.manifest` | asInvoker (admin yok), PerMonitorV2 DPI, heap sertleştirme |
| `build.ps1` / `build_v2.ps1` | MSVC + tam exploit-azaltma bayraklarıyla derler ve doğrular |
| `config.ini` | Video yolu, hedef ekran, performans seçenekleri (ikisi de okur) |
| `install.ps1` / `uninstall.ps1` | Opsiyonel firewall + görünür otomatik başlatma (v2'yi tercih eder) |
| `THREAT_MODEL.md` | Güvenlik analizi, STRIDE, v2 sandbox doğrulaması |
| `secure-wallpaper.log` | Çalışma kaydı (yalnızca yerel, düz metin) |

---

## config.ini seçenekleri

| Anahtar | Değer | Açıklama |
|---|---|---|
| `video` | yol | Oynatılacak video (mutlak yol önerilir) |
| `monitor` | `-1` / `0,1,...` | `-1` = birincil ekran |
| `pauseWhenCovered` | `1` / `0` | Ekran kaplandığında çözmeyi tamamen durdur (önerilir) |
| `fpsCap` | `0` / sayı | `0` = videonun kendi hızı (kalite kaybı yok) |
| `fit` | `cover` / `contain` | `cover` = ekranı doldur+kırp, `contain` = sığdır+siyah bant |
| `loop` | `1` / `0` | Sonsuz döngü |

---

## Performans

Tek bir makinede (tümleşik grafik, 1080p30 video) ölçülen:

| Durum | CPU | GPU (video-decode) |
|---|---|---|
| Duvar kağıdı görünür | ~%22 (bir çekirdeğin) | ~%25 |
| Ekran bir pencereyle kaplı | **~%0.4** | **%0** |

- Donanım (DXVA) H.264 çözme; kareler GPU'da kalır, CPU'ya kopyalanmaz.
- Çözme **tümleşik GPU'da** yapılır → (varsa) ayrık GPU'n asıl işine tamamen boş kalır.
- Görsel kalite: video **yeniden kodlanmaz**, kendi çözünürlüğünde, doğru
  BT.709 renk dönüşümüyle gösterilir. Bozulma yok.

---

## Media Guard — indirilen her medyayı denetle + temizle (ayrı uygulama)

`media-guard.exe` — herhangi bir kaynaktan indirdiğin **video veya görseli** adli olarak
inceleyen ve temizleyen ayrı bir araç. Native Win32 + GDI+ + **WIC** (Windows'un kendi görsel
bileşeni), sıfır 3. parti bağımlılık, ağ yok, motorla aynı sertleştirme.

**Neyi kontrol eder:**
- Gerçek tür ↔ uzantı uyuşmazlığı (ör. `.png` ama içerik `.exe` → **kılık değiştirmiş dosya**)
- Gömülü çalıştırılabilir (gerçek PE doğrulamasıyla), arşiv, script imzaları
- MP4 `dref` **dış referansları** (dosya başka bir dosya/URL'den veri çekiyor mu)
- Metadata (EXIF/GPS/XMP/IPTC/ICC/yorum), PNG text chunk'ları, gömülü URL
- Trailing (ek) veri, gizli/ek track, yapı anomalileri → **CLEAN / REVIEW / SUSPICIOUS** verdict

**Nasıl temizler:**
- **Görsel:** WIC ile piksel-only yeniden kodlar → temiz **PNG** (metadata/trailing/gizli chunk hepsi gider)
- **Video:** video-only remux (yeniden kodlama yok, kalite aynı)

**Sandbox (uzman düzey):** Güvenilmeyen dosyanın *tüm ayrıştırması* — hem analiz hem temizleme,
WIC görsel çözme dahil — **yeteneksiz (ağsız) bir AppContainer worker** sürecinde yapılır; GUI/CLI
süreci (broker) dosyaya **hiç dokunmaz**, sonucu paylaşımlı bellekten alır. Worker job'lu,
from-birth mitigationlı, çocuk-süreç açamaz. Bir parser/codec sıfır-günü tetiklense bile sandbox'ta
hapsolur. Worker kendi token'ını doğrular (raporun ilk satırı: "IsAppContainer=1"); çalışma sonrası
dosya ACE'leri ve AppContainer profili silinir (iz kalmaz).

**Kullanım:**
- GUI: `media-guard.exe` → bir dosyayı **sürükle-bırak** (veya exe üstüne bırak), raporu gör, **Clean & save**
- CLI: `media-guard.exe --check "dosya"` (exit: 0=CLEAN, 1=REVIEW, 2=SUSPICIOUS)
- CLI: `media-guard.exe --clean "girdi" "cikti"`

Derlemek: `powershell -ExecutionPolicy Bypass -File .\build_media.ps1`

## Kapanış: hiçbir şey geride kalmaz

`--stop` (DURDUR.bat) ile kapattığında, bununla ilgili **her şey** kapanır — ölçülerek doğrulandı:

| | Çalışırken | Durdurduktan sonra |
|---|---|---|
| Süreçler (broker + decoder) | 2 | **0** |
| AppContainer sandbox profili | var | **silinir** |
| Video dosyasındaki geçici izin (ACE) | var | **geri alınır** |

Otomatik başlatma yok, servis yok, kayıt defteri kalıntısı yok. Sadece elle başlatınca (BASLAT.bat)
çalışır; yeniden başlatmada **kendiliğinden açılmaz**. Geriye yalnızca düz-metin `secure-wallpaper.log` kalır.

## Kilit ekranı — neden yapmıyoruz (bilerek)

Windows kilit ekranı ayrı, korumalı bir masaüstünde (Winlogon secure desktop) çalışır; normal
kullanıcı uygulamaları oraya çizemez. Oraya **video** koymak ancak SYSTEM yetkisiyle çalışan
**kalıcı bir servis/sürücü** ile mümkün olur — ki bu, senin "kalıcı süreç istemiyorum, üst düzey
güvenli" ilkenle **doğrudan çelişir** ve oturum-kilidi güvenlik sınırına büyük bir saldırı yüzeyi
ekler. Bu yüzden **yapmıyoruz** (güvenli seçim budur). Windows yalnızca **statik** kilit ekranı
resmini destekler; istersen videodan bir kare çıkarıp onu kilit ekranı resmi yapabilirsin (Ayarlar
→ Kişiselleştirme → Kilit ekranı).

## Komut satırı

```
secure-wallpaper.exe                 config.ini ile çalışır
secure-wallpaper.exe --video <yol>   video yolunu geçersiz kıl
secure-wallpaper.exe --monitor <n>   hedef ekranı geçersiz kıl
secure-wallpaper.exe --stop          çalışan örneği durdur
```
