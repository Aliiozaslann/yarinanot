# Proje: YarınaNot — Bugünden yarının kendine mühürlü bir emanet

## 1. Proje Özeti ve Amaç

**YarınaNot**, kullanıcıların metin mektupları, fotoğraflar ve ses kayıtlarını gelecekteki belirli bir tarihe kadar **tarayıcı içinde (client-side) kriptografik olarak mühürleyebildiği** ve zamanı geldiğinde özel kurtarma anahtarı ile açabildiği; sıfır bilgi (zero-knowledge) ilkesine dayalı, sinematik ve animasyonlu bir dijital zaman kapsülü web uygulamasıdır.

## 2. Marka Kimliği

* **Ad:** `YarınaNot` (logoda "Yarına" düz, "*Not*" italik altın). Dosya adlarında ASCII biçim: `YarinaNot`.
* **Slogan:** "Bugünden yarının kendine mühürlü bir emanet" — logonun altında, footer'da ve anahtar kartında yer alır.
* **Logo:** Bordo balmumu mühür + altın halka + `YN` monogramı ve üzerinde çapraz duran altın tüy kalem (satır içi SVG, `.brand-mark`).
* **Monogram:** Mühürleme/açılış animasyonundaki balmumu mühürde ve anahtar kartında `YN` — Cormorant Garamond italik 700, Y hafif yukarıda, N hafif aşağıda ve üst üste binmiş, üst/alt ✦ süsleri.
* Marka metni geçen yerler: `<title>`, üst logo, footer, zarf üzerindeki adres, mektup kâğıdı imzası, `.txt` anahtar dosyası, PNG anahtar kartı, e-posta şablonu.
* **Dosya adları:**
  * Kapsül: `YarinaNot-Kapsul-YYYY-AA-GG.capsule`
  * Anahtar metni: `YarinaNot-Anahtar-YYYY-AA-GG.txt`
  * Anahtar kartı: `YarinaNot-Anahtar-Karti-YYYY-AA-GG.png`

## 3. Teknoloji Yığını

* **Mimari (saf web, sıfır kurulum):**
  * `index.html` — semantik HTML5, Google Fonts: `Cormorant Garamond`, `Lora`, `Plus Jakarta Sans`
  * `style.css` — CSS değişkenleri, gece atmosferi, parşömen dokusu, zarf & balmumu mühür animasyonları, duyarlı tasarım; harici CSS kütüphanesi yok
  * `app.js` — Vanilla ES6+; en üstte yapılandırılabilir `EMAIL_CONFIG` nesnesi, ardından IIFE içinde tüm iş mantığı
* **Tarayıcı API'leri:** Web Crypto (`AES-GCM` 256 + `PBKDF2` + `crypto.getRandomValues()`), MediaRecorder + Web Audio, FileReader, LocalStorage, Fetch (yalnızca isteğe bağlı otomatik e-posta gönderimi için).

## 4. Görsel Tasarım (korunacak)

1. **Palet:** gece yarısı laciverti `#0b0f19` üzerinde süzülen yıldız/ışık tozu (Canvas); altın `#d4af37`, bordo mühür kırmızısı `#8b1e24`, glassmorphism paneller.
2. **Gerçekçi mektup kâğıdı:** parşömen `#f7f3e8`, yatay satır çizgileri, sol marj çizgisi, sağ üstte Türkçe tarih, serif el yazısı estetiği, katman gölgeleri. Sıradan textarea görünümü yasak.
3. **Ataçlı ek alanı:** polaroid fotoğraflar (en fazla 6) ve canlı görselleştiricili ses kaydı (en fazla 5 dk) → ses bandı oynatıcı.
4. **Zaman kilidi paneli:** "1 Ay / 1 Yıl / 5 Yıl Sonra", "10 Saniye Demo", özel tarih-saat (geçmiş seçilemez), `Gün : Saat : Dakika : Saniye` geri sayım.

## 5. Kriptografi, Mühürleme ve Açma Akışı

1. **Mühürleme töreni:** 160 bit Crockford Base32 kurtarma anahtarı (`XXXX-…` 8×4) üretilir; içerik AES-GCM 256 ile şifrelenir. Yeni kapsüller (v2): `PBKDF2-SHA-256(anahtar, salt ‖ "|unlockAt=" ‖ unlockAt, 310.000 tur)` → HKDF-SHA-256 ile AES-GCM anahtarı ve `keyCheck` doğrulama değeri türetilir. Açılış tarihi tuza bağlı olduğundan dosyadaki tarih elle değiştirilirse türetilen anahtar değişir ve çözme otomatik reddedilir. Mektup katlanır, zarfa girer, `YN` monogramlı balmumu mühür basılır.
2. **Sonuç kartı:** `.capsule` indirme, anahtarı kopyalama, `.txt` ve PNG anahtar kartı indirme; anahtar yalnızca o an gösterilir, hiçbir yerde saklanmaz.
3. **Kapsül formatı:** `format: "yarinanot.capsule"`, `version: 2`, `app`, `title`, `createdAt`, `unlockTimestamp`, `unlockAt` (ISO), `salt`, `iv`, `keyCheck`, `ciphertext`, `kdf` (`saltBinding: "salt+unlockAt"`). Açık meta veriler AAD olarak `["YarinaNot", version, title, createdAt, unlockTimestamp]` ile şifreli veriye bağlanır. v2'de `unlockAt` ile `unlockTimestamp` birbirini tutmazsa dosya yüklenirken reddedilir.
   * **Geriye uyumluluk:** `version: 1` kapsüller (anahtar = `PBKDF2(anahtar, salt)`, AAD'de `1`) ve eski `chronovault.capsule` dosyaları (`"ChronoVault"` AAD etiketiyle) açılmaya devam eder. Eski LocalStorage kasası (`chronovault.capsules.v1`) ilk yüklemede `yarinanot.capsules.v1` anahtarına taşınır. Bu uyumluluk kodları silinmemelidir.
4. **Kasa (Kapsüllerim):** canlı geri sayımlı kartlar; şifreli dosya sığarsa tarayıcıda saklanır, anahtar asla saklanmaz.
5. **Açma:** `.capsule` sürükle-bırak + anahtar; dolmuşsa mühür kırılır, zarf açılır, mektup/polaroid/ses atmosferik animasyonla gelir.
6. **Kesin zaman kilidi:** Cihaz saati `unlockTimestamp`'ten önceyse içerik, anahtar doğru olsa bile **asla çözülmez** (`CV.open` de ayrıca `locked` hatası verir). Bunun yerine mühürlü kilit kartı (balmumu `YN` mühür + asma kilit rozeti), canlı geri sayım ve şu uyarı gösterilir: "Bu emanetin vakti henüz gelmedi. Doğru anahtara sahipsiniz ancak mühür [Tarih] tarihinden önce açılamaz." v2'de anahtar, içerik çözülmeden `keyCheck` ile doğrulanır; v1'de doğrulama ancak açılışta yapılabilir. Kilit cihaz saatine dayanır.

## 6. İsteğe Bağlı E-Posta ile Gönderim

* **Mühürleme paneli:** açılır-kapanır anahtar (switch) — "İsteğe bağlı: Kapsül özetini ve erişim şifresini e-posta ile gönder". Açıkken:
  * **Alıcı E-Posta Adresi** (zorunlu, doğrulanır; geçersizse mühürleme başlamaz)
  * **Kendine/Alıcıya Kısa Hatırlatma Başlığı** (isteğe bağlı, en fazla 80 karakter)
  * **Sitenin Canlı Adresi** (yalnızca site yerelde — `file://`, `localhost`, `127.0.0.1` — çalışıyorsa ve `EMAIL_CONFIG.siteUrl` boşsa görünür; `yarinanot.siteUrl.v1` anahtarıyla tarayıcıda hatırlanır)
* **Sonuç kartında** (yalnızca seçenek işaretliyse) e-posta bölümü: tek, altın vurgulu **"✉️ E-Postayı Hemen Gönder"** butonu. Tıklanınca `EMAIL_CONFIG` ile (EmailJS REST API: `service_id`, `template_id`, `user_id`, `template_params`; ya da Webhook'a JSON POST) doğrudan gönderir; buton "Gönderiliyor..." → "✓ E-posta gönderildi" durumlarını gösterir. Yalnızca bağlantı/sunucu hatasında (ya da yapılandırma yoksa) yedek olarak **E-Posta Uygulaması ile Gönder** (`mailto:`, konu: `YarınaNot — [Tarih] Tarihinde Açılacak Mühürlü Kapsülün`) ve **Metni Kopyala** seçenekleri görünür. Kartta "Zarfı Aç" bağlantısı da gösterilir.
  * Şablon değişkenleri (birincil, EmailJS şablonuyla birebir): `to_email`, `unlock_date`, `summary` (hatırlatma notu + kapsül özeti), `decryption_key`, `open_url`. Ek: `subject`, `message`, `capsule_title`, `capsule_summary`, `sealed_date`, `unlock_iso`, `recovery_key`, `reminder_title`, `capsule_file`, `app_name`.
* **"Zarfı Aç" bağlantısı (`open_url`):** `siteUrl + '?tab=open&key=' + encodeURIComponent(decryption_key)`. Canlı adres: `EMAIL_CONFIG.siteUrl = 'https://yarinanot.onrender.com/'`. `EMAIL_CONFIG.siteUrl` boşsa `window.location.origin + window.location.pathname` (yerelde kayıtlı canlı adres) kullanılır. Site `?tab=open` ile açılırsa doğrudan "Kapsül Aç" sekmesi gelir; `?key=` varsa anahtar kutusu otomatik dolar ve anahtar `history.replaceState` ile adres çubuğundan/geçmişten silinir. `<meta name="referrer" content="no-referrer">` anahtarın Referer ile sızmasını engeller.
* **Tutarlılık kuralı:** E-posta, `open_url`, `.txt`, anahtar kartı ve ekrandaki anahtar tek kaynaktan (`lastSeal.recoveryKey`) okunur; birebir aynı olmak zorundadır.
* **Ek hatırlatması:** Hem arayüzde hem e-posta metninde, kapsülü başka tarayıcıda açabilmek için `.capsule` dosyasının e-postaya ek olarak eklenmesi gerektiği belirtilir (tarayıcı güvenliği nedeniyle dosya otomatik eklenemez).
* E-posta gönderimi kullanıcı açıkça başlatmadıkça hiçbir veri sunucuya gitmez; arayüzde anahtarın e-posta sağlayıcısından geçeceğine dair kısa güvenlik notu bulunur.

## 7. Kesin Uygulama Kuralları

* **Tek seferde eksiksiz teslim:** Hiçbir `TODO`, eksik fonksiyon veya yer tutucu yok. Tüm HTML `index.html`, tüm CSS `style.css`, tüm JS `app.js` içinde.
* **Sıfır kurulum:** Node/Vite/Webpack veya paket kurulumu olmadan `index.html` çift tıklanınca çalışmalı (EmailJS için de SDK yüklenmez, REST API kullanılır).
* **Güvenlik:** Şifreleme ve rastgelelikte `Math.random()` yasak; yalnızca `crypto.subtle` ve `crypto.getRandomValues()`.
* **Dil:** Tüm arayüz metinleri, butonlar, tarih formatları, hata bildirimleri ve e-posta şablonu akıcı **Türkçe**.
