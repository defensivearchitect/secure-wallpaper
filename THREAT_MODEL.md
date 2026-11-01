# secure-wallpaper — Tehdit Modeli ve Güvenlik Analizi

> Amaç: Sen (siber güvenlik çalışması yapan, çoğu zaman internete açık / güvenilmeyen
> materyalle uğraşan biri) bu duvar kağıdı motorunu **sürekli açık** tutarken
> "acaba bu bana risk ekliyor mu?" sorusuna **kanıta dayalı, net** bir cevap vermek.
>
> Kısa cevap: Bu motor, OS'nin kendi bileşenlerini kullanan, **sıfır ağ kodu olan**,
> **admin istemeyen**, **kendiliğinden kalıcılığı olmayan**, tek kullanıcı haklarıyla
> çalışan yerel bir oynatıcıdır. Ticari "Wallpaper Engine"in riskli yanlarının
> (gömülü tarayıcı, Workshop'tan indirilen script/HTML içerik, ağ özellikleri,
> eklenti sistemi) **hiçbiri burada yok**. Eklediğimiz risk pratikte ihmal edilebilir.

## 0. İki sürüm

| | **v1** (`secure-wallpaper.exe`) | **v2** (`secure-wallpaper-v2.exe`) — önerilen |
|---|---|---|
| Mimari | Tek sertleştirilmiş süreç | **Broker + sandbox'lı decoder** (iki süreç) |
| Videoyu çözen kod | Ana süreçte | **Ayrı AppContainer süreçte** (yetenek yok → yapısal olarak **ağsız**), Low-IL'e otomatik geri düşer |
| Kötü amaçlı videoda RCE | Ana süreçle sınırlı (admin yok, ağ yok) | **AppContainer'da hapsolur — renderer'a/sisteme geçemez, ağa çıkamaz** |
| Saldırı yüzeyi | Dar | **En dar (üst düzey)** |

Her ikisi de aynı savunmaları paylaşır (Bölüm 4). **v2, senin "üst düzey" istediğin biçimdir**
ve bu oturumda ölçülerek doğrulandı (Bölüm 7). v1 çalışan, basit bir yedek olarak kalır.

---

## 1. Sistem tanımı (ne yapıyor, ne yapmıyor)

**Yapıyor:**
- `config.ini`'de belirttiğin **yerel bir video dosyasını** okur.
- Windows **Media Foundation** ile donanımda (DXVA) H.264 çözer.
- **Direct3D 11** ile NV12→RGB dönüştürüp masaüstü katmanına (WorkerW) basar.
- Ekran kaplandığında / oturum kilitlendiğinde / monitör kapandığında **durur**.

**Yapmıyor (tasarım gereği):**
- Ağa **hiç** çıkmaz. Soket açmaz, port dinlemez, DNS sormaz, güncelleme aramaz.
- Yönetici (admin) **istemez**; senin standart kullanıcı token'ınla çalışır.
- Kernel sürücüsü / servis **kurmaz**.
- Başka süreçlere kod **enjekte etmez** (WorkerW, Explorer'a sadece belgeli bir
  pencere mesajı — `0x052C` — gönderir; Explorer kendi penceresini oluşturur).
- Script/HTML/eklenti **çalıştırmaz**. Gömülü tarayıcı **yoktur**.
- Kendiliğinden **kalıcılık kurmaz** (otomatik başlatma ayrı, görünür, opsiyonel).

---

## 2. Güven sınırları ve saldırı yüzeyi

| Girdi | Nereden | Güven | Risk |
|---|---|---|---|
| `config.ini` | senin yazdığın yerel dosya | güvenilir | yok denecek kadar |
| Video dosyası | senin seçtiğin yerel dosya | **asıl değişken** | OS çözücüsünün bellek-güvenliği |
| Komut satırı | senin başlattığın | güvenilir | yok |
| Masaüstü pencere mesajları | Windows kabuğu | OS | yok |

**Önemli tek saldırı yüzeyi: video dosyasını çözen kod.** Video çözücüler (H.264)
klasik bellek-bozma (memory corruption) hedefidir: bozuk/kötü hazırlanmış bir akış,
hatalı bir çözücüde kod çalıştırmaya (RCE) yol açabilir. Burada iki koruyucu faktör var:
1. Çözücü **bizim kodumuz değil** — Microsoft'un Media Foundation H.264 çözücüsü,
   Windows Update ile yamalanan, dünyada milyarlarca kez çalışan bir bileşen.
2. Çözdüğün dosyalar **senin kendi** (Adobe Stock) dosyaların — indirilen rastgele
   içerik değil.

Yine de "üst düzey" hedefi için bu yüzeyi **v2'de ayrı bir kum havuzuna (sandbox)**
almayı planlıyoruz (bkz. Bölüm 7).

---

## 3. Senin sorularının tek tek cevabı

### 3.1 "Biri sızar mı? / uzaktan erişir mi?"
**Hayır, uzaktan erişim vektörü yok.** Sızma (remote intrusion) bir **ağ yüzeyi**
gerektirir: dinleyen bir port, bağlanan bir istemci, bir URL. Bu motorda bunların
**hiçbiri yok** — tek bir satır ağ kodu içermez. Dışarıdan erişilebilecek bir uç
nokta olmadığı için "biri ağ üzerinden sızar" senaryosunun teknik zemini yoktur.
`install.ps1` ile eklenen firewall **BLOCK** kuralı bunu ayrıca kanıtlanabilir /
kalıcı hâle getirir (ikili dosya değiştirilse bile ağ erişimi engellenir).

### 3.2 "Biri kalıcılık (persistence) sağlar mı?"
**Motor kendiliğinden hiçbir kalıcılık kurmaz.** Çalıştırdığında yalnızca RAM'de bir
süreç olur; kapattığında iz bırakmaz (sadece yanında bir `.log` metin dosyası).
- Otomatik başlatma **varsayılan olarak KAPALI**. İstersen `install.ps1 -Autostart`
  **Başlangıç klasörüne görünür bir kısayol** koyar — Windows'taki en şeffaf, en
  kolay denetlenen/silinen kalıcılık biçimi (`shell:startup` → görürsün → silersin).
- Gizli `Run` anahtarı, zamanlanmış görev (scheduled task) veya servis **kullanmayız**;
  çünkü senin endişen tam da bunların saldırganlarca sevilen gizli kalıcılık noktaları
  olması. Biz bilerek en görünür olanı seçtik.
- Bir saldırganın bu kısayolu/firewall'u değiştirmesi için **zaten senin kullanıcı
  haklarına sahip olması** gerekir — o noktada sorun bu motor değil, tüm hesabındır.

### 3.3 "Sürekli açıkken her şeye erişir mi?"
**Hayır. Motor, çalıştıran kullanıcının haklarıyla sınırlıdır — ne eksik ne fazla.**
- Admin **değil** (`asInvoker`), yani sistem dosyalarını/başka kullanıcıları/güvenlik
  ayarlarını değiştiremez.
- Teknik olarak senin erişebildiğin dosyalara *bir uygulama olarak* erişebilir (bu her
  program için böyledir), ama motor **yalnızca** config'teki video dosyasını açar ve
  yanına `.log` yazar; başka dosyaya dokunmaz. Kodu tek dosya olduğu için bunu
  satır satır doğrulayabilirsin.
- Ağ yok → eriştiği hiçbir şeyi dışarı **sızdıramaz**.

### 3.4 "PC'yi çökertir mi?"
**Tüm sistemi çökertmesi mimari olarak mümkün değil.**
- %100 **kullanıcı modu** (user-mode). Kernel sürücüsü/servisi yok. Windows'ta mavi
  ekran (BSOD) ancak kernel bileşenleri yapar; bu motorun öyle bir bileşeni yok.
- En kötü senaryo: **sürecin kendisi kapanır** (crash). O durumda duvar kağıdı durur,
  sistemin etkilenmez. Hata yakalandığında log'a yazıp temiz çıkar.
- Kaynak kullanımı sınırlı ve öngörülebilir: tek 1080p30 video, kaplandığında ~%0.
- GPU sürücüsü takılırsa Windows'un **TDR** mekanizması sürücüyü sıfırlar; yine
  sistem çökmez.

### 3.5 "Daha ciddi senaryolar?" (kötü amaçlı video → RCE)
En ciddi gerçekçi senaryo şu: *ileride* güvenmediğin bir yerden bir video alıp onu
duvar kağıdı yaparsan ve o video **OS H.264 çözücüsünde bir sıfır-gün** tetiklerse,
kod **motor sürecinin içinde** çalışabilir. Bunun etkisini şöyle sınırlıyoruz:
- Çalışan kod **senin kullanıcı seviyenle** sınırlı olur (admin yok).
- **Ağ yok + firewall BLOCK** → dışarı veri çıkaramaz / C2'ye bağlanamaz.
- **Çocuk süreç yasak** (`NoChildProcessCreation`) → motor bir başlatıcıya dönüşemez.
- **CFG/XFG, DEP, yüksek-entropili ASLR, GS** → exploit yazmayı pratikte çok zorlaştırır.
- **Kalıcı çözüm UYGULANDI — v2 decoder sandbox** (Bölüm 7): çözücü artık ayrı bir
  **AppContainer** sürecinde — **yeteneksiz (yapısal ağsız), job'lu, yalnızca iki dosyaya
  salt-okunur erişen, program başlatamayan**. Orada bir RCE olsa bile renderer'a/sisteme
  geçemez, ağa çıkamaz. `secure-wallpaper-v2.exe` bunun için; önerilen sürüm odur.

> Not: Kendi güvendiğin dosyalarını oynattığın sürece bu senaryonun olasılığı zaten
> çok düşük. Risk, "güvenmediğin videoyu duvar kağıdı yaparsan" artar — o yüzden
> kuralı basit tut: **duvar kağıdı olarak sadece kendi/güvendiğin videoları kullan.**

---

## 4. Uygulanan savunmalar (defense-in-depth)

Derlenmiş ikili üzerinde `dumpbin` ile doğrulandı (bkz. `build.ps1` çıktısı):

| Savunma | Ne işe yarar | Durum |
|---|---|---|
| asInvoker (admin yok) | ayrıcalık yükseltmeyi engeller | ✅ manifest |
| DEP / NX | veri sayfasında kod çalıştırmayı engeller | ✅ |
| Yüksek-entropili ASLR | bellek düzenini tahmin edilemez yapar | ✅ |
| CFG + XFG | dolaylı çağrı hedeflerini doğrular (ROP/JOP zorlaşır) | ✅ |
| /GS stack cookie | yığın taşmasını yakalar | ✅ |
| CETCOMPAT (shadow stack) | dönüş-adresi değiştirmeyi (ROP) engeller | ✅ |
| DLL arama → yalnız System32 | DLL-planting saldırılarını keser | ✅ `SetDefaultDllDirectories` |
| Image-load policy | uzak/UNC ve düşük-bütünlüklü DLL yüklemeyi yasaklar | ✅ |
| Extension-point disable | AppInit/global-hook enjeksiyonunu kapatır | ✅ |
| NoChildProcessCreation | motoru "başlatıcı" olarak kullanmayı engeller | ✅ |
| Ağ kodu yok + firewall BLOCK | veri sızdırma / uzak erişim yüzeyini sıfırlar | ✅ |
| Tek dosya, 3. parti yok | tedarik zinciri riskini sıfırlar, denetlenebilir | ✅ |

### 4.1 Bilerek AÇMADIKLARIMIZ (ve nedeni)
- **`MicrosoftSignedOnly` imza politikası:** GPU'nun kullanıcı-modu sürücüsü
  (`nvwgf2umx.dll` / `amdxc64.dll`) **üretici imzalı**, Microsoft imzalı değil. Açarsak
  D3D sürücüsü yüklenemez, motor hiç çalışmaz. O yüzden kapalı.
- **`ProhibitDynamicCode` (dinamik kod yasağı):** GPU sürücüleri ve shader derleyici
  çalışırken **JIT** (çalıştırılabilir bellek) kullanır. Açarsak render kırılır. Kapalı.
- **`/Qspectre`:** Bu makinede Spectre-yamalı çalışma-zamanı kütüphaneleri kurulu değil;
  eklenirse **link hatası** verir. Bir duvar kağıdı için Spectre (yan-kanal) tehdidi
  ilgisiz olduğundan atlandı. İstenirse VS Build Tools'tan "Spectre-mitigated libs"
  bileşeni kurulup eklenebilir.
- **Win32k lockdown:** D3D/GPU'yu kırdığı için renderer'da kullanılamaz (v2 sandbox'ta
  sadece-CPU çözücü için düşünülebilir).

---

## 5. STRIDE özet tablosu

| Kategori | Tehdit | Değerlendirme |
|---|---|---|
| **S**poofing | Kimlik taklidi | İlgisiz; ağ/kimlik doğrulama yok |
| **T**ampering | Config/ikili değiştirme | Senin kullanıcı hakkın gerekir; firewall ikiliyi yine kısıtlar |
| **R**epudiation | İz bırakmama | Yerel `.log` tutulur |
| **I**nfo disclosure | Veri sızması | Ağ yok → sızma kanalı yok |
| **D**enial of Service | Çökertme | User-mode; en kötü ihtimalle süreç kapanır |
| **E**levation | Yetki yükseltme | admin yok, çocuk süreç yok, enjeksiyon yok |

---

## 6. Kendin nasıl doğrularsın (güven ama doğrula)

1. **Kaynak:** `wallpaper_engine.cpp` tek dosya — "ağ" (`socket`, `WinHttp`, `WinInet`,
   `connect`) araması yap; **hiç** bulamayacaksın.
2. **Ağ:** `Get-NetFirewallRule -DisplayName 'secure-wallpaper*'` kuralı gör; ya da
   çalışırken TCPView/`Get-NetTCPConnection` ile sürecin **hiç** bağlantısı olmadığını gör.
3. **Haklar:** Process Explorer → süreç → Properties → admin yok,
   **Mitigations** sekmesinde CFG/DEP/ASLR/ChildProcess=Disabled göreceksin.
   **v2'de** iki süreç görürsün: broker **Integrity: Medium**; decoder ise **AppContainer**
   (Process Explorer'da decoder satırı AppContainer olarak işaretli, "Job" içinde, yetenek
   listesi boş). İstersen token'ı sorgulayıp `IsAppContainer=1` ve `capability count=0`
   değerlerini kendin görebilirsin (bu oturumda böyle ölçüldü).
4. **AppContainer ağsızlığı:** decoder çalışırken ağ bağlantısı göremezsin; yetenek sayısı 0
   olduğu için OS zaten soket açmasına izin vermez. Firewall kuralı (install.ps1) ayrıca
   ikili düzeyinde ikinci bir bariyerdir.
5. **Geçici ACE temizliği:** `icacls <video>` ile çalışırken container SID'li bir `(RX)` ACE
   görürsün; `--stop`'tan sonra kaybolur (artık ACE kalmaz — doğrulandı).
6. **İkili bayraklar:** `build_v2.ps1` çıktısındaki `dumpbin` satırları (High Entropy,
   Dynamic base, NX, Guard CF).
7. **Kalıcılık:** `shell:startup` klasörünü aç — `-Autostart` kullanmadıysan **boş**.
8. **Kaynak tüketimi:** Görev Yöneticisi → tam ekran bir pencere aç → CPU/GPU'nun
   **~%0'a** düştüğünü gör.

---

## 7. Kalan riskler ve yol haritası

**v1 (teslim edildi):** Tek, sertleştirilmiş süreç. Yukarıdaki tüm savunmalar.
Günlük kullanım için fazlasıyla güvenli; ticari alternatiflerden belirgin şekilde dar
bir saldırı yüzeyi.

**v2 (teslim edildi + bu oturumda ölçülerek doğrulandı): Decoder sandbox — "üst düzey nihai form".**

Mimari: **broker (renderer)** + **ayrı, sandbox'lı decoder süreci**, aynı denetlenebilir ikiliden
iki rol. Veri kanalı dar: keyed-mutex'li **paylaşımlı GPU dokusu** (BGRA) + birkaç olay
(frame-ready / stop / pause). Broker videoyu **hiç parse etmez**; tüm dosya-ayrıştırma ve
H.264 çözme işi sandbox'lı decoder'da olur.

Decoder sürecine uygulanan ve **ölçülerek doğrulanan** izolasyon:
- **AppContainer (LowBox)** — ölçüldü: decoder `IsAppContainer = 1`, kendi AppContainer
  SID'i (`S-1-15-2-…`) ile çalışır. AppContainer deny-by-default'tur: açıkça izin verilmeyen
  hiçbir securable nesneye erişemez.
- **Sıfır yetenek (capability)** — ölçüldü: decoder'ın yetenek sayısı = **0**. `internetClient`
  dahil hiçbir ağ yeteneği verilmedi; bu yüzden OS ağ yığını soket açmayı **admin veya
  firewall gerekmeden** reddeder. "İnternete kapalı" burada yapısal olarak garanti edilir.
- **Dosya erişimi sıkı kapsamlı:** AppContainer hiçbir dosyana erişemez; broker, decoder'ın
  AppContainer SID'ine **yalnızca iki dosya** için **salt Oku+Çalıştır** ACE ekler — kendi exe
  imajı ve config'teki video — ve bu ACE'ler **çıkışta geri alınır** (doğrulandı: durdurduktan
  sonra iki dosyada da artık ACE kalmaz). Başka hiçbir dosyana/registry'ne erişimi yoktur.
- **Job nesnesi** — ölçüldü: decoder job içinde. Job: tek-süreç limiti, UI kısıtlamaları
  (pano/masaüstü/sistem-parametreleri kapalı) ve **kill-on-close** (broker ölürse decoder de ölür).
- **Doğuştan (from-birth) mitigationlar** (`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`):
  DEP, zorunlu+yüksek-entropili ASLR, CFG, strict handle checks, uzak/düşük-etiketli DLL
  yükleme yasağı, extension-point yasağı. Ayrıca **çocuk süreç yasağı**
  (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`) — decoder başka program başlatamaz.
- **Dar handle devri:** çocuğa sadece 6 IPC handle'ı miras bırakılır (`HANDLE_LIST`), fazlası değil.
- **Dar IPC kanalı:** broker ile tek teması, container SID'ine izinli bir keyed-mutex'li
  **salt-okunur paylaşımlı GPU dokusu** + birkaç olaydır. Ayrıştırılan (parse edilen) veri geçmez.

Eğer makinede AppContainer kurulamazsa (eski sürüm vb.) decoder otomatik olarak bir önceki
güçlü moda — **Low-IL + ayrıcalık-soyulmuş + job'lu token** — geri düşer; log satırı hangi
modun kullanıldığını yazar (`mode=appcontainer` / `lowbox-token` / `hardened`).

Sonuç: Kötü amaçlı bir video OS H.264 çözücüsünde bir sıfır-gün tetiklese bile çalışan kod
**yeteneksiz (ağsız) bir AppContainer'ın** içinde kalır; ağ açamaz, iki dosya dışında hiçbir
şeye dokunamaz, program başlatamaz, renderer'a veya sisteme geçemez.

**GPU iş bölümü (ölçüldü):** video-decode + NV12→RGB **decoder** AppContainer'ında
(videodecode ~%22, 3d ~%5), broker yalnızca paylaşımlı dokuyu örnekleyip ekrana basar.
Görsel kalite v1 ile birebir aynı (ekran görüntüsüyle doğrulandı).

**Girdi temizleme (ikinci savunma hattı):** Güvenilmeyen/AI videolar `tools\sanitize_video.py`
(veya TEMIZLE.bat) ile önce incelenir (metadata, ek track, trailing payload, gömülü exe/script
imzaları — gerçek PE sayısı doğrulanır) sonra **yalnızca video akışı** temiz bir kaba yeniden
paketlenir (ses/metadata/edit-list atılır, yeniden kodlama yok). Bu oturumda 3 video incelendi:
hiçbirinde gerçek gömülü exe/script yok (MZ baytları sıkıştırılmış veride tesadüfi), üçü de temizlendi.

**Kapanışta hiçbir şey kalmaz (ölçüldü):** `--stop` sonrası broker+decoder süreçleri (0), AppContainer
profili (silinir) ve videoya eklenen geçici ACE (geri alınır) — kalıcı iz yok. Otomatik başlatma/servis yok.

**Kilit ekranı — bilerek YOK:** Winlogon secure desktop'a yalnızca SYSTEM yetkili kalıcı bir servis
çizebilir; bu, "kalıcı süreç yok / üst düzey güvenli" ilkesiyle çelişir ve oturum-kilidi güvenlik
sınırına büyük saldırı yüzeyi ekler. Güvenli seçim: yapmamak. Windows yalnızca statik kilit resmi destekler.

### Daha da ileri (gerekmez)
- Decoder için **ayrı masaüstü (desktop)** ve **WER/crash raporu kapatma**: +yarım gün.
- İmzalama + `signtool`'la ikilinin bütünlüğünü sabitleme: +yarım gün.

**"Ne kadar sürer" özeti:** v1 + v2 (**AppContainer'lı sandbox nihai form**) **bu oturumda
tamamlandı, çalışır ve ölçülerek doğrulandı**. Resmî STRIDE/DFD atölyesi istenirse +yarım–bir gün.

---

## 8. Güvenli kullanım kuralları (özet)
1. Duvar kağıdı olarak **sadece kendi/güvendiğin** videoları kullan.
2. İnternet güvencesi istiyorsan `install.ps1`'i admin olarak bir kez çalıştır (firewall BLOCK).
3. Otomatik başlatmayı istemiyorsan açma; istiyorsan görünür kısayolla aç, istediğinde sil.
4. Şüphe anında: `secure-wallpaper.exe --stop` → süreç biter, iz kalmaz.
