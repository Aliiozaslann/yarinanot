# Proje: ChronoVault — Dijital Zaman Kapsülü (Digital Time Capsule)

## 1. Proje Özeti ve Amaç

Kullanıcıların metin mektupları, fotoğraflar ve ses kayıtlarını gelecekteki belirli bir tarihe kadar **tarayıcı içinde (Client-Side) kriptografik olarak mühürleyebildiği** ve zamanı geldiğinde özel kurtarma anahtarı ile açabildiği güvenli, sıfır bilgi (Zero-Knowledge) prensibine dayalı, sinematik ve animasyonlu web uygulaması.

## 2. Teknoloji Yığını (Tech Stack)

* **Mimari (Saf Web — Tek Seferde Çalışır Prototip):**

  * `index.html` (Semantik HTML5, Google Fonts entegrasyonu: `Cormorant Garamond`, `Lora`, `Plus Jakarta Sans`)

  * `style.css` (Özel CSS değişkenleri, lüks gece atmosferi, parşömen dokusu, zarf & balmumu mühür animasyonları, duyarlı/responsive tasarım; harici ağır CSS kütüphanesi yok)

  * `app.js` (Vanilla ES6+ JavaScript, modüler ve eksiksiz iş mantığı)

  * **Tarayıcı API'leri:**

    * `Web Crypto API` (`AES-GCM` 256-bit şifreleme + `PBKDF2` anahtar türetme + `crypto.getRandomValues()`)

    * `MediaRecorder API` + `Web Audio API` (Mikrofondan ses kaydı ve kayıt sırasında canlı ses dalgası/frekans görselleştirmesi)

    * `FileReader API` (Fotoğraf yükleme ve `.capsule` dosyası okuma/indirme)

    * `LocalStorage` (Aktif mühürlü kapsüllerin meta verilerini tarayıcıda saklama)

## 3. Görsel Tasarım ve Kullanıcı Deneyimi (UI/UX) Gereksinimleri

1. **Atmosfer & Renk Paleti:**

   * Arka plan: Gece yarısı laciverti/antrasit (`#0b0f19`) üzerinde yavaşça süzülen yıldız/ışık tozları parçacık animasyonu (Canvas veya saf CSS).

   * Vurgu renkleri: Sıcak altın/kehribar (`#d4af37`), koyu bordo mühür kırmızısı (`#8b1e24`) ve cam efektli (glassmorphism) kontrol panelleri.

2. **Gerçekçi Mektup Kâğıdı Editörü (Standart Textbox Kesinlikle Olmayacak):**

   * Mektup yazma alanı sıradan bir form kutusu (`textarea` kenarlığı) gibi görünmeyecek.

   * Hafif krem/parşömen tonunda (`#f7f3e8`), ince yatay satır çizgilerine sahip, sol kenarında zarif dikey marj çizgisi bulunan, sağ üst köşesinde otomatik olarak bugünün tarihini (Türkçe formatta) gösteren gerçek bir mektup sayfası tasarlanacak.

   * Kullanıcı doğrudan kâğıdın satırlarının üzerine (`Lora` / `Cormorant Garamond` serif fontuyla, el yazısı estetiğinde) mektubunu yazacak; kâğıt gerçekçi katman gölgeleriyle masanın üzerinde duruyor hissi verecek.

3. **Ataçlı Ek Medya ve Ses Kaydı Alanı:**

   * Mektup kâğıdının alt kenarında kâğıda iliştirilmiş estetik bir ataç/klips görünümüyle fotoğraf ekleme (polaroid tarzı küçük önizleme çerçevesi ile) ve ses kaydı ekleme araçları yer alacak.

   * Mikrofon kaydı başlatıldığında canlı ses dalgası çubukları (visualizer) hareket edecek ve kayıt tamamlandığında mektuba ses bandı olarak eklenecek.

4. **Zaman Kilidi ve Geri Sayım Kontrol Paneli:**

   * Hızlı seçim butonları ("1 Ay Sonra", "1 Yıl Sonra", "5 Yıl Sonra", "10 Saniye Demo") ve özel tarih-saat seçici (geçmiş tarih seçilemez).

   * Seçilen tarihe kalan süreyi anlık gösteren şık bir geri sayım sayacı (`Gün : Saat : Dakika : Saniye`).

## 4. Kriptografi, Animasyonlu Mühürleme ve Açma Akışı

1. **Mühürleme Töreni (Seal Ceremony):**

   * "Kapsülü Mühürle" butonuna basıldığında sistem tarayıcı içinde yüksek entropili bir `Kurtarma Anahtarı (Recovery Key)` türetir ve mektup + fotoğraf + ses kaydını `AES-GCM 256-bit` ile şifreler.

   * Ekranda tam ekran/modal sinematik bir animasyon oynar: Mektup kâğıdı katlanarak koyu renkli lüks bir zarfın içine girer ve üzerine sıcak kırmızı/altın **balmumu mühür (Wax Seal)** basılır.

   * Tören sonunda kullanıcıya:

     * İndirilebilir şifreli **`.capsule`** dosyası (`iv`, `salt`, `ciphertext`, `unlockTimestamp`, `title`, `createdAt`).

     * Ekranda tek tıkla kopyalanabilir ve `.txt` / şık sertifika kartı olarak indirilebilir **Kurtarma Anahtarı** sunulur.

2. **Kapsül Kasası (Vault Dashboard):**

   * Üst navigasyondan erişilen "Kapsüllerim" sekmesinde mühürlenen kapsüller canlı geri sayım sayaçlarıyla listelenir; süresi dolmamış kapsüller kilitli ikonla korunur.

3. **Kapsül Açma Modu (Unlock Mode):**

   * "Kapsül Aç" sekmesinde kullanıcı `.capsule` dosyasını sürükleyip bırakır ve Kurtarma Anahtarını girer.

   * Sistem zamanı hedef tarihten önceyse kilit açılmaz ve kalan süre animasyonlu uyarıyla gösterilir (Test için "10 Saniye Demo" ile mühürlenen kapsüller 10 saniye sonra gerçek zamanlı olarak açılabilir).

   * Zaman dolmuşsa ve anahtar doğruysa balmumu mühür kırılarak zarf açılır; mektup kâğıdı, polaroid fotoğraf ve ses oynatıcı atmosferik bir açılış animasyonuyla ekrana gelir.

## 5. Claude Code İçin Kesin Uygulama Kuralları

* **Tek Seferde Eksiksiz Teslim:** Hiçbir `TODO`, eksik fonksiyon veya yer tutucu bırakma. Tüm HTML `index.html`, tüm CSS `style.css` ve tüm JavaScript `app.js` içinde tam çalışır halde tek seferde oluşturulmalıdır.

* **Sıfır Kurulum:** Node.js, Vite, Webpack veya harici paket kurulumu gerektirmeden `index.html` dosyasına çift tıklandığında tarayıcıda doğrudan hatasız çalışmalıdır.

* **Güvenlik:** Şifreleme ve rastgele değer üretiminde `Math.random()` yasaktır; yalnızca `window.crypto.subtle` ve `window.crypto.getRandomValues()` kullanılacaktır.

* **Dil:** Tüm arayüz metinleri, butonlar, tarih formatları ve hata bildirimleri akıcı ve özenli **Türkçe** olmalıdır.