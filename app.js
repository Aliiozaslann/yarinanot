/* =========================================================
   YarınaNot — Bugünden yarının kendine mühürlü bir emanet
   Saf ES6+ · Web Crypto (AES-GCM 256 + PBKDF2) · MediaRecorder
   Not: Rastgelelik için yalnızca crypto.getRandomValues() kullanılır.
   ========================================================= */

/* =========================================================
   E-POSTA GÖNDERİM AYARLARI (isteğe bağlı)
   ---------------------------------------------------------
   Otomatik (arka planda) gönderim için aşağıdaki iki yoldan birini doldurun.
   Hiçbiri doldurulmazsa uygulama kullanıcıya "mailto:" ve
   "E-Posta Metnini Kopyala" seçeneklerini sunar.

   1) EmailJS (https://www.emailjs.com) — SDK gerekmez, REST API kullanılır.
      • publicKey  : Account › General › Public Key
      • serviceId  : Email Services › Service ID
      • templateId : Email Templates › Template ID
      Şablonunuzda kullanabileceğiniz değişkenler:
        Birincil: {{to_email}} {{unlock_date}} {{summary}} {{decryption_key}} {{open_url}}
        Ek      : {{subject}} {{message}} {{capsule_title}}
        {{unlock_date}} {{sealed_date}} {{recovery_key}} {{reminder_title}}
        {{capsule_file}} {{capsule_summary}} {{app_name}}
      Şablonun "To Email" alanına {{to_email}} yazmayı unutmayın.

   2) Webhook — kendi sunucunuz / Make / Zapier / n8n vb.
      • url     : POST isteğinin gönderileceği adres (JSON gövde)
      • headers : İsteğe bağlı ek başlıklar (ör. { 'X-Token': '...' })
      Gövde, EmailJS şablon değişkenleriyle aynı alanları içerir.

   3) siteUrl — e-postadaki {{open_url}} ("Zarfı Aç") bağlantısının kökü.
      Boş bırakılırsa window.location.origin + window.location.pathname kullanılır.
      Site yerelde (file://, localhost, 127.0.0.1) çalışıyorsa bu adres alıcıda açılmaz:
      canlı adresinizi buraya yazın (ör. 'https://yarinanot.com/') ya da mühürleme
      panelindeki "Sitenin Canlı Adresi" alanını kullanın (tarayıcıda hatırlanır).
   ========================================================= */
const EMAIL_CONFIG = {
  provider: 'auto', // 'auto' | 'emailjs' | 'webhook' — auto: doldurulmuş olanı kullanır
  siteUrl: 'https://yarinanot.onrender.com/', // '' → window.location.origin + window.location.pathname
  emailjs: {
    publicKey: 'Y6im3QqeYxBfvgkkp',
    serviceId: 'service_87g2adg',
    templateId: 'template_iel89pq',
    endpoint: 'https://api.emailjs.com/api/v1.0/email/send',
  },
  webhook: {
    url: '',
    headers: {},
  },
  timeoutMs: 15000,
};

(() => {
  'use strict';

  // =======================================================
  // Sabitler
  // =======================================================
  const APP_NAME = 'YarınaNot';
  const APP_SLOGAN = 'Bugünden yarının kendine mühürlü bir emanet';
  const FILE_PREFIX = 'YarinaNot'; // dosya adlarında ASCII güvenli biçim
  const FORMAT_ID = 'yarinanot.capsule';
  const AAD_LABEL = 'YarinaNot';
  // Marka değişikliğinden önce mühürlenmiş kapsüller açılmaya devam eder
  const LEGACY_FORMATS = { 'chronovault.capsule': 'ChronoVault' };
  // v1: anahtar = PBKDF2(anahtar, salt). v2 (yeni kapsüller): anahtar = PBKDF2(anahtar, salt ‖ unlockAt) → HKDF ile
  // AES anahtarı + anahtar doğrulama değeri. v1 (ve eski ChronoVault) kapsülleri açılmaya devam eder.
  const FORMAT_VERSION = 2;
  const SUPPORTED_VERSIONS = [1, 2];
  const SALT_BINDING = 'salt+unlockAt';
  const HKDF_SALT = 'YarinaNot.hkdf.v2';
  const HKDF_INFO_ENC = 'YarinaNot/v2/aes-gcm-256';
  const HKDF_INFO_CHECK = 'YarinaNot/v2/key-check';
  const PBKDF2_ITERATIONS = 310000;
  const KEY_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford Base32
  const KEY_CHARS = 32; // 32 × 5 bit = 160 bit entropi
  const SITE_URL_KEY = 'yarinanot.siteUrl.v1';
  const VAULT_KEY = 'yarinanot.capsules.v1';
  const LEGACY_VAULT_KEY = 'chronovault.capsules.v1';
  const MAX_STORED_CHARS = 2000000;
  const MAX_PHOTOS = 6;
  const MAX_REC_MS = 5 * 60 * 1000;
  const MAX_CAPSULE_BYTES = 80 * 1024 * 1024;
  const DEMO_MS = 10000;

  // =======================================================
  // Yardımcılar
  // =======================================================
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const textEnc = new TextEncoder();
  const textDec = new TextDecoder();
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  /** Kriptografik olarak güvenli [0,1) sayı — Math.random() kullanılmaz. */
  const secureRandom = (() => {
    const pool = new Uint32Array(512);
    let idx = pool.length;
    return () => {
      if (idx >= pool.length) { crypto.getRandomValues(pool); idx = 0; }
      return pool[idx++] / 4294967296;
    };
  })();
  const randRange = (a, b) => a + secureRandom() * (b - a);
  const randomId = () => Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');

  const sleep = (ms) => new Promise((r) => setTimeout(r, reducedMotion ? Math.min(ms, 220) : ms));
  const pad2 = (n) => String(n).padStart(2, '0');

  const fmt = {
    dateLong: new Intl.DateTimeFormat('tr-TR', { day: 'numeric', month: 'long', year: 'numeric', weekday: 'long' }),
    date: new Intl.DateTimeFormat('tr-TR', { day: 'numeric', month: 'long', year: 'numeric' }),
    time: new Intl.DateTimeFormat('tr-TR', { hour: '2-digit', minute: '2-digit' }),
    timeSec: new Intl.DateTimeFormat('tr-TR', { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
  };
  /** Tarih + saat; yakın zamanlarda saniyeyi de gösterir. */
  function fmtWhen(ts) {
    const near = Math.abs(ts - Date.now()) < 86400000;
    return `${fmt.date.format(ts)}, ${(near ? fmt.timeSec : fmt.time).format(ts)}`;
  }
  function splitDuration(ms) {
    const total = Math.max(0, Math.floor(ms / 1000));
    return {
      d: Math.floor(total / 86400),
      h: Math.floor((total % 86400) / 3600),
      m: Math.floor((total % 3600) / 60),
      s: total % 60,
    };
  }
  function humanizeDuration(ms) {
    const { d, h, m, s } = splitDuration(ms);
    const parts = [];
    if (d) parts.push(`${d.toLocaleString('tr-TR')} gün`);
    if (h) parts.push(`${h} saat`);
    if (m && !d) parts.push(`${m} dakika`);
    if (!d && !h) parts.push(`${s} saniye`);
    return parts.slice(0, 2).join(' ') || '0 saniye';
  }
  const fmtClock = (ms) => {
    const t = Math.max(0, Math.floor(ms / 1000));
    return `${pad2(Math.floor(t / 60))}:${pad2(t % 60)}`;
  };
  function fmtBytes(n) {
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toLocaleString('tr-TR', { maximumFractionDigits: 1 })} KB`;
    return `${(n / 1048576).toLocaleString('tr-TR', { maximumFractionDigits: 1 })} MB`;
  }

  function bytesToBase64(bytes) {
    let bin = '';
    const CHUNK = 0x8000;
    for (let i = 0; i < bytes.length; i += CHUNK) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
    }
    return btoa(bin);
  }
  function base64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  /** Dosya adları için YYYY-AA-GG biçiminde yerel tarih. */
  function dateStamp(ts) {
    const d = new Date(ts);
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
  }

  function downloadBlob(blob, fileName) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.rel = 'noopener';
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  }

  async function copyText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { /* yedek yönteme geç */ }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    ta.remove();
    return ok;
  }

  function readFileAs(file, method) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(reader.result);
      reader.onerror = () => reject(reader.error || new Error('Dosya okunamadı.'));
      reader[method](file);
    });
  }

  function restartAnimation(el, cls) {
    el.classList.remove(cls);
    void el.offsetWidth;
    el.classList.add(cls);
  }

  function toast(message, type = 'info', timeout = 4600) {
    const host = $('#toasts');
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.setAttribute('role', type === 'error' ? 'alert' : 'status');
    el.textContent = message;
    host.append(el);
    requestAnimationFrame(() => requestAnimationFrame(() => el.classList.add('is-in')));
    setTimeout(() => {
      el.classList.remove('is-in');
      el.classList.add('is-out');
      setTimeout(() => el.remove(), 400);
    }, timeout);
    while (host.children.length > 4) host.firstElementChild.remove();
  }

  // Ortak zamanlayıcı (tüm canlı geri sayımlar)
  const ticker = {
    fns: new Set(),
    add(fn) {
      this.fns.add(fn);
      fn(Date.now());
      return () => this.fns.delete(fn);
    },
  };
  setInterval(() => {
    const now = Date.now();
    ticker.fns.forEach((fn) => {
      try { fn(now); } catch (err) { console.error(err); }
    });
  }, 250);

  // =======================================================
  // Geri sayım bileşeni (Gün : Saat : Dakika : Saniye)
  // =======================================================
  const CD_LABELS = { d: 'Gün', h: 'Saat', m: 'Dakika', s: 'Saniye' };
  function createCountdown(host, { compact = false } = {}) {
    host.classList.add('countdown');
    host.classList.toggle('is-compact', compact);
    host.setAttribute('role', 'timer');
    host.innerHTML = ['d', 'h', 'm', 's']
      .map((k, i) => `${i ? '<span class="cd-sep" aria-hidden="true">:</span>' : ''}<div class="cd-cell"><span class="cd-num" data-k="${k}">00</span><span class="cd-label">${CD_LABELS[k]}</span></div>`)
      .join('');
    const nums = {};
    $$('.cd-num', host).forEach((n) => { nums[n.dataset.k] = n; });
    const last = {};
    return {
      el: host,
      set(ms) {
        const p = splitDuration(ms);
        const vals = { d: String(p.d).padStart(2, '0'), h: pad2(p.h), m: pad2(p.m), s: pad2(p.s) };
        Object.keys(vals).forEach((k) => {
          if (last[k] !== vals[k]) {
            nums[k].textContent = vals[k];
            if (last[k] !== undefined && !reducedMotion) restartAnimation(nums[k], 'tick');
            last[k] = vals[k];
          }
        });
        host.setAttribute('aria-label', `${p.d} gün ${p.h} saat ${p.m} dakika ${p.s} saniye`);
      },
    };
  }

  // =======================================================
  // Kriptografi (Web Crypto API)
  // =======================================================
  const CV = {
    available: !!(window.crypto && window.crypto.subtle && window.crypto.getRandomValues),

    /** 160 bit kurtarma anahtarı: Crockford Base32, 4'lü gruplar. */
    generateRecoveryKey() {
      const bytes = crypto.getRandomValues(new Uint8Array(20));
      let bits = 0;
      let value = 0;
      let out = '';
      for (const b of bytes) {
        value = (value << 8) | b;
        bits += 8;
        while (bits >= 5) {
          out += KEY_ALPHABET[(value >>> (bits - 5)) & 31];
          bits -= 5;
          value &= (1 << bits) - 1;
        }
      }
      return out.match(/.{4}/g).join('-');
    },

    normalizeKey(input) {
      return String(input || '')
        .toUpperCase()
        .replace(/[^0-9A-Z]/g, '')
        .replace(/O/g, '0')
        .replace(/[IL]/g, '1');
    },

    isValidKey(norm) {
      if (norm.length !== KEY_CHARS) return false;
      for (const ch of norm) if (!KEY_ALPHABET.includes(ch)) return false;
      return true;
    },

    async deriveKey(normKey, salt, iterations) {
      const base = await crypto.subtle.importKey('raw', textEnc.encode(normKey), 'PBKDF2', false, ['deriveKey']);
      return crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
        base,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    },

    /** v2 tuzu: rastgele salt ‖ "|unlockAt=" ‖ ISO açılış zamanı. Tarih değişirse türetilen anahtar da değişir. */
    boundSalt(salt, unlockAt) {
      const tail = textEnc.encode(`|unlockAt=${unlockAt}`);
      const out = new Uint8Array(salt.length + tail.length);
      out.set(salt, 0);
      out.set(tail, salt.length);
      return out;
    },

    /** v2: PBKDF2(anahtar, salt ‖ unlockAt) → HKDF-SHA-256 → { AES-GCM anahtarı, 256 bit doğrulama değeri } */
    async deriveV2(normKey, salt, unlockAt, iterations) {
      const base = await crypto.subtle.importKey('raw', textEnc.encode(normKey), 'PBKDF2', false, ['deriveBits']);
      const master = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', salt: this.boundSalt(salt, unlockAt), iterations, hash: 'SHA-256' },
        base,
        256,
      );
      const hk = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey', 'deriveBits']);
      const hkdf = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: textEnc.encode(HKDF_SALT), info: textEnc.encode(info) });
      const aes = await crypto.subtle.deriveKey(hkdf(HKDF_INFO_ENC), hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      const check = new Uint8Array(await crypto.subtle.deriveBits(hkdf(HKDF_INFO_CHECK), hk, 256));
      return { aes, check };
    },

    /** Zamanlamaya duyarsız bayt karşılaştırması */
    sameBytes(a, b) {
      if (a.length !== b.length) return false;
      let diff = 0;
      for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
      return diff === 0;
    },

    /** Açık meta veriler şifreli veriye "ek doğrulanmış veri" olarak bağlanır: tarih değiştirilirse çözme başarısız olur. */
    buildAAD({ title, createdAt, unlockTimestamp, format = FORMAT_ID, version = FORMAT_VERSION }) {
      const label = LEGACY_FORMATS[format] || AAD_LABEL;
      return textEnc.encode(JSON.stringify([label, version, title, createdAt, unlockTimestamp]));
    },

    async seal({ title, createdAt, unlockTimestamp, payload, recoveryKey }) {
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const unlockAt = new Date(unlockTimestamp).toISOString();
      const { aes, check } = await this.deriveV2(this.normalizeKey(recoveryKey), salt, unlockAt, PBKDF2_ITERATIONS);
      const plaintext = textEnc.encode(JSON.stringify(payload));
      const ciphertext = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: this.buildAAD({ title, createdAt, unlockTimestamp, version: FORMAT_VERSION }), tagLength: 128 },
        aes,
        plaintext,
      ));
      return {
        format: FORMAT_ID,
        version: FORMAT_VERSION,
        app: APP_NAME,
        title,
        createdAt,
        unlockTimestamp,
        unlockAt,
        cipher: 'AES-GCM',
        keyLength: 256,
        kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: PBKDF2_ITERATIONS, saltBinding: SALT_BINDING, then: 'HKDF-SHA-256' },
        salt: bytesToBase64(salt),
        iv: bytesToBase64(iv),
        keyCheck: bytesToBase64(check),
        ciphertext: bytesToBase64(ciphertext),
      };
    },

    /** Zaman kilidi: cihaz saati açılış anından önceyse true. */
    isLocked(capsule, now = Date.now()) {
      return now < capsule.unlockTimestamp;
    },

    /**
     * İçeriği ÇÖZMEDEN anahtarın doğruluğunu sınar (yalnızca v2).
     * true: doğru anahtar · false: yanlış anahtar ya da tarihi değiştirilmiş dosya · null: v1 kapsül, içerik çözülmeden bilinemez.
     */
    async verifyKey(capsule, keyInput) {
      if (capsule.version < 2) return null;
      const norm = this.normalizeKey(keyInput);
      if (!this.isValidKey(norm)) return false;
      let salt; let expected;
      try {
        salt = base64ToBytes(capsule.salt);
        expected = base64ToBytes(capsule.keyCheck);
      } catch (_) {
        return false;
      }
      const { check } = await this.deriveV2(norm, salt, capsule.unlockAt, capsule.kdf.iterations);
      return this.sameBytes(check, expected);
    },

    parse(text) {
      let obj;
      try { obj = JSON.parse(text); } catch (_) {
        throw new Error('Dosya okunamadı: geçerli bir .capsule dosyası değil.');
      }
      const ok = obj && typeof obj === 'object'
        && (obj.format === FORMAT_ID || Object.prototype.hasOwnProperty.call(LEGACY_FORMATS, obj.format))
        && typeof obj.title === 'string'
        && typeof obj.createdAt === 'string'
        && Number.isFinite(obj.unlockTimestamp)
        && typeof obj.iv === 'string'
        && typeof obj.salt === 'string'
        && typeof obj.ciphertext === 'string';
      if (!ok) throw new Error('Bu dosya bir YarınaNot kapsülü değil ya da bozulmuş.');
      if (!SUPPORTED_VERSIONS.includes(obj.version)) throw new Error('Bu kapsül sürümü desteklenmiyor.');
      const it = obj.kdf && obj.kdf.iterations;
      if (!Number.isInteger(it) || it < 100000 || it > 5000000) throw new Error('Kapsülün anahtar türetme ayarları geçersiz.');
      if (obj.version >= 2) {
        // unlockAt ile unlockTimestamp birbirini tutmalı; ikisinden biri elle değiştirilmişse dosya reddedilir
        let iso = '';
        try { iso = new Date(obj.unlockTimestamp).toISOString(); } catch (_) { /* geçersiz tarih */ }
        if (typeof obj.unlockAt !== 'string' || obj.unlockAt !== iso || typeof obj.keyCheck !== 'string') {
          throw new Error('Kapsülün açılış tarihi bilgileri tutarsız: dosya değiştirilmiş olabilir.');
        }
      }
      return obj;
    },

    async open(capsule, keyInput) {
      // Kesin zaman kilidi: vakti gelmeden, anahtar doğru olsa bile içerik çözülmez
      if (this.isLocked(capsule)) {
        const e = new Error('Bu emanetin vakti henüz gelmedi.');
        e.code = 'locked';
        throw e;
      }
      const norm = this.normalizeKey(keyInput);
      if (!this.isValidKey(norm)) {
        const e = new Error('Kurtarma anahtarı biçimi geçersiz: 32 karakterlik (8 × 4) bir anahtar bekleniyor.');
        e.code = 'format';
        throw e;
      }
      let salt; let iv; let ct;
      try {
        salt = base64ToBytes(capsule.salt);
        iv = base64ToBytes(capsule.iv);
        ct = base64ToBytes(capsule.ciphertext);
      } catch (_) {
        const e = new Error('Kapsül dosyasının şifreli içeriği bozulmuş.');
        e.code = 'corrupt';
        throw e;
      }
      const key = capsule.version >= 2
        ? (await this.deriveV2(norm, salt, capsule.unlockAt, capsule.kdf.iterations)).aes
        : await this.deriveKey(norm, salt, capsule.kdf.iterations);
      let plain;
      try {
        plain = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv, additionalData: this.buildAAD(capsule), tagLength: 128 },
          key,
          ct,
        );
      } catch (_) {
        const e = new Error('Kurtarma anahtarı hatalı ya da kapsül dosyası değiştirilmiş.');
        e.code = 'auth';
        throw e;
      }
      const payload = JSON.parse(textDec.decode(plain));
      if (payload.unlockTimestamp !== capsule.unlockTimestamp) {
        const e = new Error('Kapsül bütünlük denetiminden geçemedi.');
        e.code = 'integrity';
        throw e;
      }
      return payload;
    },
  };

  // =======================================================
  // Kasa (LocalStorage)
  // =======================================================
  const Vault = {
    load() {
      try {
        let raw = localStorage.getItem(VAULT_KEY);
        if (raw === null) {
          // Eski marka altındaki kasayı bir kereliğine taşı
          const legacy = localStorage.getItem(LEGACY_VAULT_KEY);
          if (legacy !== null) {
            try {
              localStorage.setItem(VAULT_KEY, legacy);
              localStorage.removeItem(LEGACY_VAULT_KEY);
            } catch (_) { /* taşınamazsa eski veriyi okumaya devam et */ }
            raw = legacy;
          }
        }
        const arr = JSON.parse(raw || '[]');
        return Array.isArray(arr) ? arr : [];
      } catch (_) { return []; }
    },
    save(list) { localStorage.setItem(VAULT_KEY, JSON.stringify(list)); },
    /** Meta veriyi (ve sığarsa yalnızca şifreli dosyayı) saklar. Anahtar asla saklanmaz. */
    add(entry, capsuleText) {
      const list = this.load();
      const record = { ...entry, file: capsuleText.length <= MAX_STORED_CHARS ? capsuleText : null };
      list.unshift(record);
      try {
        this.save(list);
        return { saved: true, withFile: !!record.file };
      } catch (_) {
        record.file = null;
        try {
          this.save(list);
          return { saved: true, withFile: false };
        } catch (__) {
          return { saved: false, withFile: false };
        }
      }
    },
    remove(id) { this.save(this.load().filter((e) => e.id !== id)); },
    get(id) { return this.load().find((e) => e.id === id) || null; },
  };

  // =======================================================
  // Yıldız / ışık tozu arka planı
  // =======================================================
  function initStardust() {
    const canvas = $('#stardust');
    const ctx = canvas.getContext('2d');
    let w = 0; let h = 0; let particles = [];

    const makeParticle = (initial) => {
      const gold = secureRandom() < 0.28;
      return {
        x: randRange(0, w),
        y: initial ? randRange(0, h) : h + randRange(4, 30),
        r: gold ? randRange(0.8, 2.1) : randRange(0.3, 1.3),
        vy: -randRange(0.04, 0.24),
        vx: randRange(-0.05, 0.05),
        phase: randRange(0, Math.PI * 2),
        tw: randRange(0.4, 1.6),
        drift: randRange(0.02, 0.09),
        base: gold ? randRange(0.35, 0.85) : randRange(0.25, 0.8),
        gold,
      };
    };

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const count = Math.round(Math.min(230, (w * h) / 6500));
      particles = Array.from({ length: count }, () => makeParticle(true));
    }

    function draw(t, dt) {
      ctx.clearRect(0, 0, w, h);
      const k = dt / 16.67;
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        p.y += p.vy * k;
        p.x += (p.vx + Math.sin(t * 0.0003 + p.phase) * p.drift) * k;
        if (p.y < -10 || p.x < -20 || p.x > w + 20) { particles[i] = makeParticle(false); continue; }
        const a = p.base * (0.55 + 0.45 * Math.sin(t * 0.001 * p.tw + p.phase));
        if (p.gold) {
          ctx.fillStyle = `rgba(212,175,55,${(a * 0.18).toFixed(3)})`;
          ctx.beginPath(); ctx.arc(p.x, p.y, p.r * 4, 0, Math.PI * 2); ctx.fill();
          ctx.fillStyle = `rgba(244,222,150,${a.toFixed(3)})`;
        } else {
          ctx.fillStyle = `rgba(222,230,255,${a.toFixed(3)})`;
        }
        ctx.beginPath(); ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2); ctx.fill();
      }
    }

    let last = performance.now();
    function frame(t) {
      const dt = Math.min(64, t - last);
      last = t;
      draw(t, dt);
      requestAnimationFrame(frame);
    }

    let resizeTimer = 0;
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => { resize(); if (reducedMotion) draw(0, 0); }, 150);
    });
    resize();
    if (reducedMotion) draw(0, 0);
    else requestAnimationFrame(frame);
  }

  // =======================================================
  // Görünüm geçişleri
  // =======================================================
  function showView(name) {
    $$('.tab').forEach((t) => {
      const on = t.dataset.view === name;
      t.classList.toggle('is-active', on);
      t.setAttribute('aria-selected', String(on));
    });
    $$('.view').forEach((v) => v.classList.toggle('is-active', v.id === `view-${name}`));
    if (name === 'vault') renderVault();
    window.scrollTo({ top: 0, behavior: reducedMotion ? 'auto' : 'smooth' });
  }

  function openOverlay(el) {
    el.hidden = false;
    document.body.classList.add('no-scroll');
    void el.offsetWidth;
    el.classList.add('is-visible');
    el.scrollTop = 0;
  }
  function closeOverlay(el) {
    el.classList.remove('is-visible');
    document.body.classList.remove('no-scroll');
    setTimeout(() => { if (!el.classList.contains('is-visible')) el.hidden = true; }, 600);
  }

  // =======================================================
  // Durum
  // =======================================================
  const state = {
    photos: [],
    audio: null, // { blob, mime, duration, url }
    lock: null, // { type: 'abs', ts } | { type: 'demo' }
  };

  // =======================================================
  // Mektup kâğıdı
  // =======================================================
  const letterEl = $('#letter');
  const titleEl = $('#capsuleTitle');

  function autoGrow() {
    letterEl.style.height = 'auto';
    letterEl.style.height = `${letterEl.scrollHeight}px`;
  }
  function updateCharCount() {
    const text = letterEl.value;
    const words = text.trim() ? text.trim().split(/\s+/).length : 0;
    $('#charCount').textContent = `${text.length.toLocaleString('tr-TR')} karakter · ${words.toLocaleString('tr-TR')} kelime`;
  }
  let paperDay = '';
  function updatePaperDate(now) {
    const day = new Date(now).toDateString();
    if (day === paperDay) return;
    paperDay = day;
    const el = $('#paperDate');
    el.textContent = fmt.dateLong.format(now);
    el.dateTime = new Date(now).toISOString().slice(0, 10);
  }

  // =======================================================
  // Fotoğraflar (polaroid)
  // =======================================================
  function downscaleImage(src, maxSide, quality) {
    return new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => {
        const w = img.naturalWidth;
        const h = img.naturalHeight;
        const s = Math.min(1, maxSide / Math.max(w, h));
        const cw = Math.max(1, Math.round(w * s));
        const ch = Math.max(1, Math.round(h * s));
        const c = document.createElement('canvas');
        c.width = cw;
        c.height = ch;
        const cx = c.getContext('2d');
        cx.fillStyle = '#ffffff';
        cx.fillRect(0, 0, cw, ch);
        cx.drawImage(img, 0, 0, cw, ch);
        resolve(c.toDataURL('image/jpeg', quality));
      };
      img.onerror = () => reject(new Error('Görsel çözümlenemedi.'));
      img.src = src;
    });
  }

  async function addPhotos(fileList) {
    const files = Array.from(fileList || []).filter((f) => f.type.startsWith('image/'));
    if (!files.length) {
      toast('Lütfen bir görsel dosyası seçin.', 'error');
      return;
    }
    let added = 0;
    for (const f of files) {
      if (state.photos.length >= MAX_PHOTOS) {
        toast(`En fazla ${MAX_PHOTOS} fotoğraf ekleyebilirsiniz.`, 'error');
        break;
      }
      try {
        const raw = await readFileAs(f, 'readAsDataURL');
        const dataUrl = await downscaleImage(raw, 1600, 0.86);
        state.photos.push({ id: randomId(), name: f.name, dataUrl, caption: '', rot: Number(randRange(-5, 5).toFixed(2)) });
        added++;
      } catch (_) {
        toast(`"${f.name}" okunamadı.`, 'error');
      }
    }
    if (added) {
      renderPhotos();
      toast(added === 1 ? 'Fotoğraf mektubunuza iliştirildi.' : `${added} fotoğraf mektubunuza iliştirildi.`, 'success', 2800);
    }
  }

  function makePolaroid(photo, { editable = false, onRemove = null } = {}) {
    const fig = document.createElement('figure');
    fig.className = 'polaroid';
    fig.style.setProperty('--rot', `${Number(photo.rot) || 0}deg`);
    const img = new Image();
    img.src = photo.dataUrl;
    img.alt = photo.caption || 'Kapsül fotoğrafı';
    img.decoding = 'async';
    fig.append(img);
    if (editable) {
      const cap = document.createElement('input');
      cap.className = 'cap';
      cap.type = 'text';
      cap.maxLength = 40;
      cap.placeholder = 'Bir not yazın…';
      cap.value = photo.caption || '';
      cap.setAttribute('aria-label', 'Fotoğraf notu');
      cap.addEventListener('input', () => { photo.caption = cap.value; img.alt = cap.value || 'Kapsül fotoğrafı'; });
      fig.append(cap);
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.className = 'rm';
      rm.setAttribute('aria-label', 'Fotoğrafı kaldır');
      rm.textContent = '×';
      rm.addEventListener('click', onRemove);
      fig.append(rm);
    } else {
      const fc = document.createElement('figcaption');
      fc.className = 'cap';
      fc.textContent = photo.caption || '';
      fig.append(fc);
    }
    return fig;
  }

  function renderPhotos() {
    const host = $('#polaroids');
    host.innerHTML = '';
    state.photos.forEach((p) => {
      host.append(makePolaroid(p, {
        editable: true,
        onRemove: () => {
          state.photos = state.photos.filter((x) => x.id !== p.id);
          renderPhotos();
        },
      }));
    });
    if (state.photos.length < MAX_PHOTOS) {
      const slot = document.createElement('label');
      slot.className = 'polaroid add-slot';
      slot.htmlFor = 'photoInput';
      slot.tabIndex = 0;
      slot.innerHTML = '<span class="plus" aria-hidden="true">+</span><span>Fotoğraf ekle</span>';
      slot.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); $('#photoInput').click(); }
      });
      host.append(slot);
    }
  }

  // =======================================================
  // Ses bandı oynatıcı
  // =======================================================
  function createTape({ url, duration = 0, label = 'Ses kaydı', onRemove = null }) {
    const el = document.createElement('div');
    el.className = 'tape';
    el.innerHTML = `
      <div class="tape-reels" aria-hidden="true"><span class="reel"></span><span class="reel"></span></div>
      <button type="button" class="tape-play" aria-label="Oynat">
        <svg class="i-play" viewBox="0 0 24 24" aria-hidden="true"><path d="M8 5v14l11-7z"/></svg>
        <svg class="i-pause" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 5h4v14H7zM13 5h4v14h-4z"/></svg>
      </button>
      <div class="tape-body">
        <div class="tape-label"></div>
        <div class="tape-track" role="slider" tabindex="0" aria-label="Kayıt konumu" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><div class="tape-progress"></div></div>
      </div>
      <span class="tape-time">00:00 / 00:00</span>`;
    $('.tape-label', el).textContent = label;
    const playBtn = $('.tape-play', el);
    const track = $('.tape-track', el);
    const progress = $('.tape-progress', el);
    const timeEl = $('.tape-time', el);

    const audio = new Audio();
    audio.preload = 'metadata';
    audio.src = url;
    const fallback = duration / 1000;
    const total = () => (Number.isFinite(audio.duration) && audio.duration > 0 ? audio.duration : fallback);

    const update = () => {
      const t = total();
      const cur = audio.currentTime || 0;
      const ratio = t ? Math.min(1, cur / t) : 0;
      progress.style.width = `${ratio * 100}%`;
      track.setAttribute('aria-valuenow', String(Math.round(ratio * 100)));
      timeEl.textContent = `${fmtClock(cur * 1000)} / ${fmtClock(t * 1000)}`;
    };
    const seek = (seconds) => {
      const t = total();
      if (!t) return;
      try { audio.currentTime = Math.max(0, Math.min(t, seconds)); } catch (_) { /* bazı tarayıcılar akışta atlamaya izin vermez */ }
      update();
    };

    playBtn.addEventListener('click', () => {
      if (audio.paused) audio.play().catch(() => toast('Ses oynatılamadı.', 'error'));
      else audio.pause();
    });
    audio.addEventListener('play', () => { el.classList.add('is-playing'); playBtn.setAttribute('aria-label', 'Duraklat'); });
    const stopped = () => { el.classList.remove('is-playing'); playBtn.setAttribute('aria-label', 'Oynat'); };
    audio.addEventListener('pause', stopped);
    audio.addEventListener('ended', () => { stopped(); update(); });
    audio.addEventListener('timeupdate', update);
    audio.addEventListener('loadedmetadata', update);
    audio.addEventListener('durationchange', update);
    track.addEventListener('click', (e) => {
      const r = track.getBoundingClientRect();
      seek(((e.clientX - r.left) / r.width) * total());
    });
    track.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight') { e.preventDefault(); seek(audio.currentTime + 5); }
      if (e.key === 'ArrowLeft') { e.preventDefault(); seek(audio.currentTime - 5); }
    });

    if (onRemove) {
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.className = 'tape-rm';
      rm.setAttribute('aria-label', 'Ses kaydını kaldır');
      rm.textContent = '×';
      rm.addEventListener('click', onRemove);
      el.append(rm);
    }
    el.destroy = () => { audio.pause(); audio.removeAttribute('src'); audio.load(); };
    update();
    return el;
  }

  // =======================================================
  // Ses kaydı + canlı görselleştirici
  // =======================================================
  const recBtn = $('#recBtn');
  const recLabel = $('#recLabel');
  const recTime = $('#recTime');
  const vis = $('#visualizer');
  const vctx = vis.getContext('2d');
  let rec = null;

  function fillRoundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    if (ctx.roundRect) ctx.roundRect(x, y, w, h, r);
    else ctx.rect(x, y, w, h);
    ctx.fill();
  }

  function drawBars(values, alpha = 1) {
    const W = vis.width;
    const H = vis.height;
    vctx.clearRect(0, 0, W, H);
    const n = values.length;
    const slot = W / n;
    const gap = slot * 0.36;
    const bw = slot - gap;
    const grad = vctx.createLinearGradient(0, 0, 0, H);
    grad.addColorStop(0, '#f6e3a0');
    grad.addColorStop(0.5, '#d4af37');
    grad.addColorStop(1, '#8b1e24');
    vctx.globalAlpha = alpha;
    vctx.fillStyle = grad;
    for (let i = 0; i < n; i++) {
      const bh = Math.max(H * 0.05, values[i] * H * 0.92);
      fillRoundRect(vctx, i * slot + gap / 2, (H - bh) / 2, bw, bh, Math.min(bw / 2, 4 * (window.devicePixelRatio || 1)));
    }
    vctx.globalAlpha = 1;
  }
  function drawIdle() {
    const vals = Array.from({ length: 48 }, (_, i) => 0.05 + 0.05 * Math.abs(Math.sin(i * 0.42)));
    drawBars(vals, 0.45);
  }
  function sizeVisualizer() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const r = vis.getBoundingClientRect();
    vis.width = Math.max(1, Math.round(r.width * dpr));
    vis.height = Math.max(1, Math.round(r.height * dpr));
    if (!rec) drawIdle();
  }

  function setRecordingUI(on) {
    recBtn.classList.toggle('is-recording', on);
    recLabel.textContent = on ? 'Kaydı Bitir' : (state.audio ? 'Yeniden Kaydet' : 'Kaydı Başlat');
    if (!on) recTime.textContent = state.audio ? fmtClock(state.audio.duration) : '00:00';
  }

  async function startRecording() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof window.MediaRecorder === 'undefined') {
      toast('Tarayıcınız mikrofon kaydını desteklemiyor.', 'error');
      return;
    }
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true } });
    } catch (err) {
      const name = err && err.name;
      let msg = 'Mikrofona erişilemedi.';
      if (name === 'NotAllowedError' || name === 'SecurityError') msg = 'Mikrofon izni reddedildi. Tarayıcı ayarlarından izin verebilirsiniz.';
      else if (name === 'NotFoundError') msg = 'Bağlı bir mikrofon bulunamadı.';
      toast(msg, 'error');
      return;
    }
    const AC = window.AudioContext || window.webkitAudioContext;
    const actx = new AC();
    const source = actx.createMediaStreamSource(stream);
    const analyser = actx.createAnalyser();
    analyser.fftSize = 256;
    analyser.smoothingTimeConstant = 0.78;
    source.connect(analyser);

    const candidates = ['audio/webm;codecs=opus', 'audio/webm', 'audio/ogg;codecs=opus', 'audio/mp4'];
    const mime = candidates.find((t) => MediaRecorder.isTypeSupported && MediaRecorder.isTypeSupported(t)) || '';
    let recorder;
    try {
      recorder = mime ? new MediaRecorder(stream, { mimeType: mime }) : new MediaRecorder(stream);
    } catch (_) {
      stream.getTracks().forEach((t) => t.stop());
      actx.close();
      toast('Ses kaydedici başlatılamadı.', 'error');
      return;
    }
    const chunks = [];
    recorder.ondataavailable = (e) => { if (e.data && e.data.size) chunks.push(e.data); };
    recorder.onstop = finishRecording;
    rec = { stream, actx, analyser, recorder, chunks, start: performance.now(), duration: 0, raf: 0, data: new Uint8Array(analyser.frequencyBinCount) };
    recorder.start(250);
    setRecordingUI(true);
    visLoop();
  }

  function visLoop() {
    if (!rec) return;
    rec.analyser.getByteFrequencyData(rec.data);
    const bars = 48;
    const half = (bars - 1) / 2;
    const usable = Math.floor(rec.data.length * 0.7);
    const vals = [];
    for (let i = 0; i < bars; i++) {
      const idx = Math.floor((Math.abs(i - half) / half) * (usable - 1));
      vals.push(rec.data[idx] / 255);
    }
    drawBars(vals);
    const elapsed = performance.now() - rec.start;
    recTime.textContent = fmtClock(elapsed);
    if (elapsed >= MAX_REC_MS) {
      toast('Azami kayıt süresine (5 dakika) ulaşıldı.', 'info');
      stopRecording();
      return;
    }
    rec.raf = requestAnimationFrame(visLoop);
  }

  function stopRecording() {
    if (!rec || rec.stopping) return;
    rec.stopping = true;
    rec.duration = performance.now() - rec.start;
    cancelAnimationFrame(rec.raf);
    if (rec.recorder.state !== 'inactive') rec.recorder.stop();
    else finishRecording();
  }

  function finishRecording() {
    if (!rec) return;
    const { chunks, recorder, stream, actx } = rec;
    const duration = rec.duration || performance.now() - rec.start;
    stream.getTracks().forEach((t) => t.stop());
    actx.close().catch(() => {});
    const type = recorder.mimeType || (chunks[0] && chunks[0].type) || 'audio/webm';
    const blob = new Blob(chunks, { type });
    rec = null;
    if (!blob.size) {
      setRecordingUI(false);
      drawIdle();
      toast('Kayıt alınamadı, lütfen tekrar deneyin.', 'error');
      return;
    }
    setAudio({ blob, mime: type.split(';')[0], duration });
    setRecordingUI(false);
    drawIdle();
    toast('Ses kaydı mektubunuza ses bandı olarak eklendi.', 'success', 3000);
  }

  function setAudio(audio) {
    const slot = $('#tapeSlot');
    const old = slot.firstElementChild;
    if (old && old.destroy) old.destroy();
    slot.innerHTML = '';
    if (state.audio && state.audio.url) URL.revokeObjectURL(state.audio.url);
    state.audio = null;
    if (audio) {
      const url = URL.createObjectURL(audio.blob);
      state.audio = { ...audio, url };
      slot.append(createTape({
        url,
        duration: audio.duration,
        label: `Ses bandı · ${fmtClock(audio.duration)}`,
        onRemove: () => { setAudio(null); setRecordingUI(false); },
      }));
    }
  }

  // =======================================================
  // Zaman kilidi
  // =======================================================
  const unlockInput = $('#unlockInput');
  let composeCd = null;

  function toLocalInputValue(d) {
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
  }
  let lastMinMinute = -1;
  function refreshMin(now) {
    const minute = Math.floor(now / 60000);
    if (minute === lastMinMinute) return;
    lastMinMinute = minute;
    unlockInput.min = toLocalInputValue(new Date(now + 60000));
  }

  function setLock(lock, sourceBtn = null) {
    state.lock = lock;
    $$('#quickPicks .chip').forEach((b) => b.classList.toggle('is-selected', !!lock && b === sourceBtn));
    if (lock && lock.type === 'abs') unlockInput.value = toLocalInputValue(new Date(lock.ts));
    else unlockInput.value = '';
    unlockInput.classList.remove('is-error');
    updateLockUI(Date.now());
  }

  function updateLockUI(now) {
    refreshMin(now);
    const cdEl = $('#composeCountdown');
    const target = $('#targetText');
    const lock = state.lock;
    if (!lock) {
      composeCd.set(0);
      cdEl.classList.add('is-idle');
      target.textContent = 'Henüz bir açılış anı seçilmedi.';
      return;
    }
    if (lock.type === 'demo') {
      composeCd.set(DEMO_MS);
      cdEl.classList.remove('is-idle');
      target.textContent = 'Demo: mühürlendiği andan 10 saniye sonra açılabilir.';
      return;
    }
    const left = lock.ts - now;
    if (left <= 0) {
      composeCd.set(0);
      cdEl.classList.add('is-idle');
      target.textContent = 'Seçilen an geçti — lütfen yeni bir tarih seçin.';
      return;
    }
    composeCd.set(left);
    cdEl.classList.remove('is-idle');
    target.textContent = `Açılış: ${fmt.dateLong.format(lock.ts)}, ${fmt.time.format(lock.ts)}`;
  }

  function onQuickPick(btn) {
    const kind = btn.dataset.quick;
    if (kind === 'demo') { setLock({ type: 'demo' }, btn); return; }
    const d = new Date();
    if (kind === '1m') d.setMonth(d.getMonth() + 1);
    if (kind === '1y') d.setFullYear(d.getFullYear() + 1);
    if (kind === '5y') d.setFullYear(d.getFullYear() + 5);
    d.setSeconds(0, 0);
    setLock({ type: 'abs', ts: d.getTime() }, btn);
  }

  function onCustomDate() {
    if (!unlockInput.value) { setLock(null); return; }
    const ts = new Date(unlockInput.value).getTime();
    if (!Number.isFinite(ts) || ts <= Date.now()) {
      toast('Geçmiş bir tarih seçilemez. Lütfen ileri bir zaman seçin.', 'error');
      setLock(null);
      unlockInput.classList.add('is-error');
      restartAnimation(unlockInput, 'shake');
      return;
    }
    setLock({ type: 'abs', ts });
  }

  // =======================================================
  // Zarf (tören ve açılış için ortak)
  // =======================================================
  const MONOGRAM_HTML = '<span class="monogram"><b class="m-y">Y</b><b class="m-n">N</b></span>';

  function buildEnvelope(title) {
    const el = document.createElement('div');
    el.className = 'envelope';
    el.innerHTML = `
      <div class="env-back"></div>
      <div class="env-letter" aria-hidden="true">
        <div class="fold f-top"><span class="mini-title"></span></div>
        <div class="fold f-mid"></div>
        <div class="fold f-bot"></div>
      </div>
      <div class="env-front"><span class="env-address">${APP_NAME}</span></div>
      <div class="env-flap"></div>
      <div class="seal-ring"></div>
      <div class="wax-seal" aria-hidden="true">
        <div class="wax-half wax-left"><div class="wax-disc">${MONOGRAM_HTML}</div></div>
        <div class="wax-half wax-right"><div class="wax-disc">${MONOGRAM_HTML}</div></div>
      </div>`;
    $('.mini-title', el).textContent = title || '';
    return el;
  }

  function setStatus(el, text) {
    el.textContent = text;
    if (!reducedMotion) restartAnimation(el, 'swap');
  }

  // =======================================================
  // Mühürleme töreni
  // =======================================================
  const sealBtn = $('#sealBtn');
  let lastSeal = null;

  async function onSeal() {
    if (!CV.available) {
      toast('Bu tarayıcı Web Crypto API’yi desteklemiyor; kapsül mühürlenemez.', 'error');
      return;
    }
    if (rec) { toast('Önce devam eden ses kaydını bitirin.', 'error'); return; }
    const text = letterEl.value;
    if (!text.trim() && !state.photos.length && !state.audio) {
      toast('Kapsül boş olamaz: bir mektup yazın, fotoğraf ya da ses kaydı ekleyin.', 'error');
      letterEl.focus();
      return;
    }
    if (!state.lock) {
      toast('Lütfen kapsülün açılacağı anı seçin.', 'error');
      restartAnimation($('#lockPanel'), 'is-attention');
      return;
    }
    if (state.lock.type === 'abs' && state.lock.ts <= Date.now() + 1000) {
      toast('Seçtiğiniz an geçmişte kaldı. Lütfen yeni bir tarih seçin.', 'error');
      return;
    }
    const mail = readMailOptions();
    if (mail === false) return;

    const title = (titleEl.value.trim() || 'İsimsiz Kapsül').slice(0, 80);
    const createdMs = Date.now();
    const createdAt = new Date(createdMs).toISOString();
    const unlockTimestamp = state.lock.type === 'demo' ? createdMs + DEMO_MS : state.lock.ts;
    const trimmed = text.trim();
    const contents = {
      words: trimmed ? trimmed.split(/\s+/).length : 0,
      photos: state.photos.length,
      audioMs: state.audio ? Math.round(state.audio.duration) : 0,
    };

    sealBtn.disabled = true;
    const work = (async () => {
      const recoveryKey = CV.generateRecoveryKey();
      const audio = state.audio
        ? {
          mime: state.audio.mime,
          duration: Math.round(state.audio.duration),
          data: bytesToBase64(new Uint8Array(await state.audio.blob.arrayBuffer())),
        }
        : null;
      const payload = {
        v: FORMAT_VERSION,
        title,
        createdAt,
        unlockTimestamp,
        writtenOn: fmt.dateLong.format(createdMs),
        letter: text,
        photos: state.photos.map((p) => ({ name: p.name, caption: p.caption, rot: p.rot, dataUrl: p.dataUrl })),
        audio,
      };
      const capsule = await CV.seal({ title, createdAt, unlockTimestamp, payload, recoveryKey });
      return { capsule, capsuleText: JSON.stringify(capsule, null, 2), recoveryKey };
    })();
    work.catch(() => {});

    const overlay = $('#ceremony');
    try {
      const result = await runSealCeremony(work, title);
      const fileName = `${FILE_PREFIX}-Kapsul-${dateStamp(createdMs)}.capsule`;
      const entry = {
        id: randomId(),
        title,
        createdAt,
        unlockTimestamp,
        fileName,
        size: result.capsuleText.length,
      };
      const stored = Vault.add(entry, result.capsuleText);
      updateVaultCount();
      lastSeal = { ...entry, ...result, stored, contents, mail, mailSent: false, downloaded: false };
      showSealResult(lastSeal);
    } catch (err) {
      console.error(err);
      closeOverlay(overlay);
      toast(`Mühürleme sırasında bir hata oluştu: ${err && err.message ? err.message : 'bilinmeyen hata'}`, 'error');
    } finally {
      sealBtn.disabled = false;
    }
  }

  async function runSealCeremony(work, title) {
    const overlay = $('#ceremony');
    const stage = $('#ceremonyStage');
    const status = $('#ceremonyStatus');
    $('#sealResult').hidden = true;
    stage.className = 'stage';
    stage.innerHTML = '';
    const env = buildEnvelope(title);
    stage.append(env);
    status.textContent = '';
    openOverlay(overlay);

    setStatus(status, 'Kurtarma anahtarı bu cihazda doğuyor…');
    await sleep(1100);
    env.classList.add('is-folded');
    setStatus(status, 'Mektup özenle katlanıyor…');
    await sleep(1600);
    env.classList.add('is-inserted');
    setStatus(status, 'Zarfın içine yerleştiriliyor…');
    await sleep(1200);
    env.classList.add('is-closed');
    setStatus(status, 'AES-GCM 256 ile şifreleniyor…');
    const result = await work;
    await sleep(900);
    stage.classList.add('stamp-fx');
    env.classList.add('is-stamped');
    setStatus(status, 'Balmumu mühür basılıyor…');
    setTimeout(() => stage.classList.add('thud'), reducedMotion ? 0 : 430);
    await sleep(1500);
    stage.classList.add('is-done');
    setStatus(status, 'Mühür soğudu. Kapsülünüz artık zamana emanet.');
    await sleep(500);
    return result;
  }

  function showSealResult(info) {
    $('#resultTitle').textContent = `“${info.title}”`;
    $('#resultUnlock').textContent = `Açılış: ${fmtWhen(info.unlockTimestamp)} · ${humanizeDuration(info.unlockTimestamp - Date.now())} sonra`;
    $('#keyText').textContent = info.recoveryKey;
    let storageMsg;
    if (!info.stored.saved) storageMsg = 'Tarayıcı depolama alanı dolu olduğu için kapsül kasaya eklenemedi. Lütfen .capsule dosyasını mutlaka indirin.';
    else if (info.stored.withFile) storageMsg = 'Kapsülün şifreli bir kopyası bu tarayıcının kasasında da saklanıyor (anahtar hariç).';
    else storageMsg = 'Kapsül kasaya eklendi; ancak dosya boyutu nedeniyle şifreli kopya tarayıcıda saklanamadı. Lütfen .capsule dosyasını indirin.';
    $('#resultStorage').textContent = storageMsg;
    renderMailSection(info);
    $('#ackKey').checked = false;
    $('#doneBtn').disabled = true;
    $('#sealResult').hidden = false;
    $('#ceremony').scrollTo({ top: 0, behavior: 'auto' });
    setTimeout(() => $('#sealResult').scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'center' }), 200);
  }

  function keyTxtContent(info) {
    return [
      'YARINANOT — KURTARMA ANAHTARI',
      APP_SLOGAN,
      '==============================',
      '',
      `Kapsül         : ${info.title}`,
      `Mühürlendi     : ${fmtWhen(Date.parse(info.createdAt))}`,
      `Açılış zamanı  : ${fmtWhen(info.unlockTimestamp)}`,
      `Kapsül dosyası : ${info.fileName}`,
      '',
      'KURTARMA ANAHTARI',
      info.recoveryKey,
      '',
      'ÖNEMLİ',
      '• Bu anahtar yalnızca sizin cihazınızda üretildi ve hiçbir sunucuya gönderilmedi.',
      '• Anahtarı kaybederseniz kapsül hiçbir şekilde açılamaz.',
      '• Anahtarı ve .capsule dosyasını farklı yerlerde saklamanız önerilir.',
      '• Şifreleme: AES-GCM 256 · Anahtar türetme: PBKDF2-SHA-256 (310.000 tur)',
      '',
    ].join('\r\n');
  }

  // =======================================================
  // İsteğe bağlı e-posta ile gönderim
  // =======================================================
  const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]{2,}$/;
  const mailOpt = $('#mailOpt');
  let skipUnloadPrompt = false;
  const mailEnable = $('#mailEnable');
  const mailToEl = $('#mailTo');
  const mailNoteEl = $('#mailNote');

  const siteUrlField = $('#siteUrlField');
  const siteUrlEl = $('#siteUrlInput');

  // ---- "Zarfı Aç" bağlantısının kökü (siteUrl) ----
  /** file://, localhost, 127.x, ::1, 0.0.0.0, *.local → alıcının cihazında çalışmayan adresler */
  function isLocalEnv() {
    const { protocol, hostname } = window.location;
    if (protocol === 'file:' || !hostname) return true;
    return /^(localhost|127(\.\d{1,3}){3}|0\.0\.0\.0|\[?::1\]?)$/i.test(hostname) || /\.local$/i.test(hostname);
  }

  function defaultSiteUrl() {
    const { protocol, origin, pathname, href } = window.location;
    return protocol === 'file:' ? href.split(/[?#]/)[0] : origin + pathname;
  }

  /** Kullanıcı girdisini http(s) köküne çevirir; geçersizse '' döner. */
  function normalizeSiteUrl(v) {
    let s = String(v || '').trim();
    if (!s) return '';
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `https://${s}`;
    try {
      const u = new URL(s);
      if (!/^https?:$/.test(u.protocol) || !u.hostname.includes('.')) return '';
      u.search = '';
      u.hash = '';
      return u.href;
    } catch (_) {
      return '';
    }
  }

  function savedSiteUrl() {
    try { return localStorage.getItem(SITE_URL_KEY) || ''; } catch (_) { return ''; }
  }

  function resolveSiteUrl() {
    const configured = normalizeSiteUrl(EMAIL_CONFIG.siteUrl);
    if (configured) return configured;
    if (isLocalEnv()) {
      const saved = normalizeSiteUrl(savedSiteUrl());
      if (saved) return saved;
    }
    return defaultSiteUrl();
  }

  /** E-postadaki "Zarfı Aç" bağlantısı: siteUrl + '?tab=open&key=' + anahtar */
  function openUrl(info) {
    return `${resolveSiteUrl()}?tab=open&key=${encodeURIComponent(info.recoveryKey)}`;
  }

  /** Yalnızca yerel ortamda ve EMAIL_CONFIG.siteUrl boşsa canlı adres alanını göster. */
  function initSiteUrlField() {
    const show = isLocalEnv() && !normalizeSiteUrl(EMAIL_CONFIG.siteUrl);
    siteUrlField.hidden = !show;
    if (show) siteUrlEl.value = savedSiteUrl();
  }

  function setMailOpen(open, focus = true) {
    mailOpt.classList.toggle('is-open', open);
    mailEnable.checked = open;
    mailEnable.setAttribute('aria-expanded', String(open));
    $('#mailFields').setAttribute('aria-hidden', String(!open));
    mailToEl.disabled = !open;
    mailNoteEl.disabled = !open;
    siteUrlEl.disabled = !open;
    mailToEl.required = open;
    if (!open) mailToEl.classList.remove('is-error');
    if (open && focus) setTimeout(() => mailToEl.focus({ preventScroll: true }), reducedMotion ? 0 : 260);
  }

  /** Mühürlemeden önce e-posta seçeneklerini okur. Geçersizse false döner. */
  function readMailOptions() {
    if (!mailEnable.checked) return null;
    const to = mailToEl.value.trim();
    if (!EMAIL_RE.test(to)) {
      mailToEl.classList.add('is-error');
      restartAnimation(mailToEl, 'shake');
      mailToEl.focus();
      toast(to ? 'Lütfen geçerli bir alıcı e-posta adresi girin.' : 'E-posta ile gönderim için alıcı adresi zorunludur.', 'error');
      return false;
    }
    if (!siteUrlField.hidden) {
      const raw = siteUrlEl.value.trim();
      const url = normalizeSiteUrl(raw);
      if (raw && !url) {
        siteUrlEl.classList.add('is-error');
        restartAnimation(siteUrlEl, 'shake');
        siteUrlEl.focus();
        toast('Sitenin canlı adresi geçersiz. Örnek: https://alanadiniz.com/', 'error');
        return false;
      }
      try {
        if (url) localStorage.setItem(SITE_URL_KEY, url);
        else localStorage.removeItem(SITE_URL_KEY);
      } catch (_) { /* depolama kapalı: yalnızca bu oturumda geçerli */ }
      if (url) siteUrlEl.value = url;
    }
    return { to, note: mailNoteEl.value.trim().slice(0, 80) };
  }

  function contentsSummary(c) {
    if (!c) return '';
    const parts = [];
    if (c.words) parts.push(`${c.words.toLocaleString('tr-TR')} kelimelik mektup`);
    if (c.photos) parts.push(`${c.photos} fotoğraf`);
    if (c.audioMs) parts.push(`${fmtClock(c.audioMs)} ses kaydı`);
    return parts.join(' · ') || 'Mühürlü içerik';
  }

  function mailSubject(info) {
    return `${APP_NAME} — ${fmt.date.format(info.unlockTimestamp)} Tarihinde Açılacak Mühürlü Kapsülün`;
  }

  /**
   * E-posta gövdesi. Anahtar her zaman info.recoveryKey'den okunur —
   * ekranda gösterilen, .txt'ye ve anahtar kartına yazılan değerle birebir aynıdır.
   */
  function mailBody(info) {
    const lines = [
      'Merhaba,',
      '',
      `${APP_NAME} ile senin için mühürlü bir zaman kapsülü hazırlandı.`,
    ];
    if (info.mail && info.mail.note) lines.push('', `Hatırlatma: ${info.mail.note}`);
    lines.push(
      '',
      '— KAPSÜL ÖZETİ —',
      `Kapsül         : ${info.title}`,
      `İçerik         : ${contentsSummary(info.contents)}`,
      `Mühürlendi     : ${fmtWhen(Date.parse(info.createdAt))}`,
      `Açılış tarihi  : ${fmt.dateLong.format(info.unlockTimestamp)}, ${fmt.time.format(info.unlockTimestamp)}`,
      `Kapsül dosyası : ${info.fileName}`,
      '',
      '— ERİŞİM ŞİFRESİ (KURTARMA ANAHTARI) —',
      info.recoveryKey,
      '',
      '— ZARFI AÇ —',
      openUrl(info),
      '(Bağlantı "Kapsül Aç" sekmesini açar ve anahtarını otomatik doldurur.)',
      '',
      '— NASIL AÇILIR? —',
      '1. Açılış tarihi geldiğinde yukarıdaki "Zarfı Aç" bağlantısına tıkla.',
      `2. "${info.fileName}" dosyasını sürükleyip bırak.`,
      '3. Anahtarın dolu gelir; mührü kır. (Bağlantı çalışmazsa anahtarı elle gir.)',
      '',
      'Mühür, açılış tarihinden önce doğru anahtarla bile açılmaz.',
      '',
      `📎 ÖNEMLİ: Kapsülü başka bir tarayıcıda veya cihazda açabilmek için "${info.fileName}" dosyası bu e-postaya ek olarak eklenmiş olmalıdır. Ek yoksa, gönderenden dosyayı iste.`,
      '',
      'Anahtar olmadan kapsül hiçbir şekilde açılamaz; bu e-postayı güvenli bir yerde sakla.',
      '',
      `${APP_NAME} · ${APP_SLOGAN}`,
    );
    return lines.join('\r\n');
  }

  function mailtoHref(info) {
    const q = `subject=${encodeURIComponent(mailSubject(info))}&body=${encodeURIComponent(mailBody(info))}`;
    // Adres yolu kısmında yalnızca özel karakterler kodlanır; @ okunaklı kalır
    const to = encodeURIComponent(info.mail.to).replace(/%40/g, '@');
    return `mailto:${to}?${q}`;
  }

  function emailProvider() {
    const ej = EMAIL_CONFIG.emailjs || {};
    const wh = EMAIL_CONFIG.webhook || {};
    const ejReady = !!(ej.publicKey && ej.serviceId && ej.templateId);
    const whReady = !!(wh.url && /^https?:\/\//i.test(wh.url));
    if (EMAIL_CONFIG.provider === 'emailjs') return ejReady ? 'emailjs' : null;
    if (EMAIL_CONFIG.provider === 'webhook') return whReady ? 'webhook' : null;
    if (ejReady) return 'emailjs';
    if (whReady) return 'webhook';
    return null;
  }

  function mailParams(info) {
    const note = (info.mail.note || '').trim();
    const summary = contentsSummary(info.contents);
    return {
      // — EmailJS şablonundaki birincil değişkenler (birebir aynı adlar) —
      to_email: info.mail.to,
      unlock_date: `${fmt.dateLong.format(info.unlockTimestamp)}, ${fmt.time.format(info.unlockTimestamp)}`,
      summary: note ? `${note} — ${summary}` : summary,
      decryption_key: info.recoveryKey, // ekrandaki, .txt ve karttaki anahtarla aynı kaynak
      open_url: openUrl(info), // "Zarfı Aç": siteUrl + '?tab=open&key=' + anahtar
      // — Ek değişkenler (şablonda kullanılmasa da zararsız) —
      app_name: APP_NAME,
      subject: mailSubject(info),
      message: mailBody(info),
      capsule_title: info.title,
      capsule_summary: summary,
      sealed_date: fmtWhen(Date.parse(info.createdAt)),
      unlock_iso: new Date(info.unlockTimestamp).toISOString(),
      recovery_key: info.recoveryKey,
      reminder_title: info.mail.note || '',
      capsule_file: info.fileName,
    };
  }

  async function postJSON(url, body, headers = {}) {
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), EMAIL_CONFIG.timeoutMs || 15000) : 0;
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify(body),
        signal: ctrl ? ctrl.signal : undefined,
      });
      if (!res.ok) {
        let detail = '';
        try { detail = (await res.text()).slice(0, 160); } catch (_) { /* ayrıntı yok */ }
        throw new Error(`Sunucu yanıtı ${res.status}${detail ? `: ${detail}` : ''}`);
      }
      return res;
    } catch (err) {
      if (err && err.name === 'AbortError') throw new Error('İstek zaman aşımına uğradı.');
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async function sendMailViaApi(info) {
    const provider = emailProvider();
    const params = mailParams(info);
    if (provider === 'emailjs') {
      const ej = EMAIL_CONFIG.emailjs;
      await postJSON(ej.endpoint || 'https://api.emailjs.com/api/v1.0/email/send', {
        service_id: ej.serviceId,
        template_id: ej.templateId,
        user_id: ej.publicKey,
        template_params: params,
      });
    } else if (provider === 'webhook') {
      await postJSON(EMAIL_CONFIG.webhook.url, { event: 'capsule.sealed', ...params }, EMAIL_CONFIG.webhook.headers || {});
    } else {
      throw new Error('Otomatik gönderim yapılandırılmamış.');
    }
  }

  const MAIL_SEND_LABEL = '✉️ E-Postayı Hemen Gönder';

  function renderMailSection(info) {
    const section = $('#mailSend');
    $('#mailNotice').hidden = true;
    const sendBtn = $('#mailSendBtn');
    sendBtn.disabled = false;
    sendBtn.classList.remove('is-sent', 'is-busy');
    $('#mailSendLabel').textContent = MAIL_SEND_LABEL;
    if (!info.mail) {
      section.hidden = true;
      return;
    }
    $('#mailSendTo').textContent = info.mail.to;
    $('#mailSubject').textContent = mailSubject(info);
    $('#mailUnlock').textContent = `${fmt.dateLong.format(info.unlockTimestamp)}, ${fmt.time.format(info.unlockTimestamp)}`;
    $('#mailKey').textContent = info.recoveryKey;
    const link = openUrl(info);
    const linkEl = $('#mailOpenUrl');
    linkEl.href = link;
    linkEl.textContent = link;
    $('#mailUrlWarn').hidden = !(isLocalEnv() && resolveSiteUrl() === defaultSiteUrl());
    $('#mailFileName').textContent = info.fileName;
    $('#mailPreview').textContent = `Kime: ${info.mail.to}\nKonu: ${mailSubject(info)}\n\n${mailBody(info).replace(/\r\n/g, '\n')}`;
    section.hidden = false;
  }

  function openMailApp() {
    if (!lastSeal || !lastSeal.mail) return;
    // mailto: gezintisi "sayfadan ayrılıyor musunuz?" uyarısını tetiklemesin
    skipUnloadPrompt = true;
    setTimeout(() => { skipUnloadPrompt = false; }, 1500);
    window.location.href = mailtoHref(lastSeal);
    toast('E-posta uygulamanız açılıyor. .capsule dosyasını eklemeyi unutmayın.', 'info', 5200);
  }

  async function copyMailText(btn) {
    if (!lastSeal || !lastSeal.mail) return;
    const text = `Kime: ${lastSeal.mail.to}\r\nKonu: ${mailSubject(lastSeal)}\r\n\r\n${mailBody(lastSeal)}`;
    const ok = await copyText(text);
    if (ok) toast('E-posta metni kopyalandı. Dilediğiniz posta uygulamasına yapıştırabilirsiniz.', 'success', 3600);
    else toast('Kopyalanamadı; önizlemedeki metni elle seçip kopyalayın.', 'error');
    if (btn) {
      const label = $('span', btn);
      const old = label.textContent;
      label.textContent = ok ? 'Kopyalandı ✓' : 'Kopyalanamadı';
      setTimeout(() => { label.textContent = old; }, 1800);
    }
  }

  /** Yalnızca gönderim hatasında yedek seçenekleri (mailto + kopyala) gösterir. */
  function showMailFallback() {
    const notice = $('#mailNotice');
    notice.hidden = false;
    restartAnimation(notice, 'shake');
    setTimeout(() => notice.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'nearest' }), 60);
  }

  async function onMailSend() {
    if (!lastSeal || !lastSeal.mail || lastSeal.mailSent) return;
    $('#mailNotice').hidden = true;
    const btn = $('#mailSendBtn');
    const label = $('#mailSendLabel');
    btn.disabled = true;
    btn.classList.add('is-busy');
    label.textContent = 'Gönderiliyor...';
    try {
      await sendMailViaApi(lastSeal);
      lastSeal.mailSent = true;
      btn.classList.add('is-sent');
      label.textContent = '✓ E-posta gönderildi';
      toast(`Kapsül özeti ve anahtar ${lastSeal.mail.to} adresine gönderildi. .capsule dosyasını ayrıca iletmeyi unutmayın.`, 'success', 6500);
    } catch (err) {
      btn.disabled = false;
      label.textContent = '↻ Tekrar Dene';
      showMailFallback();
      toast(`E-posta gönderilemedi: ${err && err.message ? err.message : 'bilinmeyen hata'}`, 'error', 7500);
    } finally {
      btn.classList.remove('is-busy');
    }
  }

  // =======================================================
  // Sertifika kartı (PNG)
  // =======================================================
  function drawWaxSeal(ctx, cx, cy, r) {
    ctx.save();
    ctx.fillStyle = '#5b0f14';
    for (let i = 0; i < 9; i++) {
      const a = (i / 9) * Math.PI * 2 + 0.3;
      ctx.beginPath();
      ctx.arc(cx + Math.cos(a) * r * 0.78, cy + Math.sin(a) * r * 0.78, r * 0.3, 0, Math.PI * 2);
      ctx.fill();
    }
    const g = ctx.createRadialGradient(cx - r * 0.35, cy - r * 0.4, r * 0.1, cx, cy, r);
    g.addColorStop(0, '#d8545c');
    g.addColorStop(0.35, '#a5262e');
    g.addColorStop(0.65, '#8b1e24');
    g.addColorStop(1, '#560d12');
    ctx.fillStyle = g;
    ctx.shadowColor = 'rgba(0,0,0,0.6)';
    ctx.shadowBlur = 24;
    ctx.shadowOffsetY = 8;
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.fill();
    ctx.shadowColor = 'transparent';
    ctx.strokeStyle = 'rgba(212,175,55,0.85)';
    ctx.lineWidth = 3;
    ctx.beginPath();
    ctx.arc(cx, cy, r * 0.68, 0, Math.PI * 2);
    ctx.stroke();
    // YN monogramı: Y hafif yukarıda, N hafif aşağıda ve üst üste binmiş
    ctx.fillStyle = '#ebcb6c';
    ctx.shadowColor = 'rgba(0,0,0,0.55)';
    ctx.shadowBlur = 0;
    ctx.shadowOffsetY = -1.5;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    const fs = Math.round(r * 0.66);
    ctx.font = `italic 700 ${fs}px "Cormorant Garamond", Georgia, serif`;
    ctx.fillText('Y', cx - fs * 0.2, cy - fs * 0.08);
    ctx.font = `italic 700 ${Math.round(fs * 0.92)}px "Cormorant Garamond", Georgia, serif`;
    ctx.fillText('N', cx + fs * 0.22, cy + fs * 0.12);
    ctx.shadowColor = 'transparent';
    ctx.font = `${Math.round(r * 0.16)}px Georgia, serif`;
    ctx.fillText('✦', cx, cy - r * 0.52);
    ctx.fillText('✦', cx, cy + r * 0.54);
    ctx.restore();
  }

  function fitText(ctx, text, maxWidth) {
    if (ctx.measureText(text).width <= maxWidth) return text;
    let t = text;
    while (t.length > 1 && ctx.measureText(`${t}…`).width > maxWidth) t = t.slice(0, -1);
    return `${t}…`;
  }

  async function makeCertificate(info) {
    try {
      await Promise.all([
        document.fonts.load('600 72px "Cormorant Garamond"'),
        document.fonts.load('italic 700 40px "Cormorant Garamond"'),
        document.fonts.load('italic 400 30px "Lora"'),
        document.fonts.load('600 20px "Plus Jakarta Sans"'),
      ]);
    } catch (_) { /* yazı tipleri yüklenemezse sistem yazı tipleri kullanılır */ }

    const W = 1600;
    const H = 1000;
    const c = document.createElement('canvas');
    c.width = W;
    c.height = H;
    const x = c.getContext('2d');

    const bg = x.createLinearGradient(0, 0, W, H);
    bg.addColorStop(0, '#0b0f19');
    bg.addColorStop(1, '#161c31');
    x.fillStyle = bg;
    x.fillRect(0, 0, W, H);
    const glow = x.createRadialGradient(W / 2, 120, 20, W / 2, 120, 700);
    glow.addColorStop(0, 'rgba(212,175,55,0.16)');
    glow.addColorStop(1, 'rgba(212,175,55,0)');
    x.fillStyle = glow;
    x.fillRect(0, 0, W, H);
    for (let i = 0; i < 180; i++) {
      x.fillStyle = `rgba(230,235,255,${randRange(0.08, 0.55).toFixed(2)})`;
      x.beginPath();
      x.arc(randRange(0, W), randRange(0, H), randRange(0.4, 1.6), 0, Math.PI * 2);
      x.fill();
    }

    x.strokeStyle = '#d4af37';
    x.lineWidth = 3;
    x.strokeRect(40, 40, W - 80, H - 80);
    x.strokeStyle = 'rgba(212,175,55,0.45)';
    x.lineWidth = 1;
    x.strokeRect(58, 58, W - 116, H - 116);
    x.fillStyle = '#d4af37';
    [[40, 40], [W - 40, 40], [40, H - 40], [W - 40, H - 40]].forEach(([px, py]) => {
      x.save();
      x.translate(px, py);
      x.rotate(Math.PI / 4);
      x.fillRect(-9, -9, 18, 18);
      x.restore();
    });

    x.textAlign = 'center';
    x.textBaseline = 'alphabetic';
    x.fillStyle = '#d4af37';
    x.font = '600 20px "Plus Jakarta Sans", system-ui, sans-serif';
    if ('letterSpacing' in x) x.letterSpacing = '6px';
    x.fillText('YARINANOT · MÜHÜRLÜ EMANET KARTI', W / 2, 130);
    if ('letterSpacing' in x) x.letterSpacing = '0px';
    x.fillStyle = '#98a0b3';
    x.font = 'italic 400 22px "Cormorant Garamond", Georgia, serif';
    x.fillText(APP_SLOGAN, W / 2, 162);

    const tg = x.createLinearGradient(0, 180, 0, 245);
    tg.addColorStop(0, '#fbeab0');
    tg.addColorStop(1, '#c79d2e');
    x.fillStyle = tg;
    x.font = '600 70px "Cormorant Garamond", Georgia, serif';
    x.fillText('YarınaNot Kurtarma Anahtarı', W / 2, 240);

    x.strokeStyle = 'rgba(212,175,55,0.6)';
    x.beginPath();
    x.moveTo(W / 2 - 260, 272); x.lineTo(W / 2 - 16, 272);
    x.moveTo(W / 2 + 16, 272); x.lineTo(W / 2 + 260, 272);
    x.stroke();
    x.save();
    x.translate(W / 2, 272);
    x.rotate(Math.PI / 4);
    x.fillStyle = '#d4af37';
    x.fillRect(-6, -6, 12, 12);
    x.restore();

    x.fillStyle = '#ece6d6';
    x.font = 'italic 400 34px "Lora", Georgia, serif';
    x.fillText(fitText(x, `“${info.title}”`, W - 300), W / 2, 340);

    x.fillStyle = '#98a0b3';
    x.font = '600 16px "Plus Jakarta Sans", system-ui, sans-serif';
    if ('letterSpacing' in x) x.letterSpacing = '5px';
    x.fillText('KURTARMA ANAHTARI', W / 2, 400);
    if ('letterSpacing' in x) x.letterSpacing = '0px';

    x.fillStyle = 'rgba(0,0,0,0.38)';
    fillRoundRect(x, W / 2 - 640, 420, 1280, 140, 20);
    x.strokeStyle = 'rgba(212,175,55,0.7)';
    x.lineWidth = 2;
    x.setLineDash([12, 9]);
    x.beginPath();
    if (x.roundRect) x.roundRect(W / 2 - 640, 420, 1280, 140, 20);
    else x.rect(W / 2 - 640, 420, 1280, 140);
    x.stroke();
    x.setLineDash([]);
    x.fillStyle = '#f0d77a';
    x.font = '600 46px ui-monospace, "Cascadia Mono", Consolas, "Courier New", monospace';
    x.textBaseline = 'middle';
    x.fillText(fitText(x, info.recoveryKey, 1220), W / 2, 492);
    x.textBaseline = 'alphabetic';

    const cols = [
      ['MÜHÜRLENDİ', fmtWhen(Date.parse(info.createdAt))],
      ['AÇILIŞ ZAMANI', fmtWhen(info.unlockTimestamp)],
      ['KAPSÜL DOSYASI', info.fileName],
    ];
    cols.forEach(([label, value], i) => {
      const cx = W / 2 + (i - 1) * 430;
      x.fillStyle = '#98a0b3';
      x.font = '600 15px "Plus Jakarta Sans", system-ui, sans-serif';
      if ('letterSpacing' in x) x.letterSpacing = '4px';
      x.fillText(label, cx, 640);
      if ('letterSpacing' in x) x.letterSpacing = '0px';
      x.fillStyle = '#ece6d6';
      x.font = 'italic 500 30px "Cormorant Garamond", Georgia, serif';
      x.fillText(fitText(x, value, 400), cx, 684);
    });

    x.fillStyle = 'rgba(236,230,214,0.75)';
    x.font = 'italic 400 22px "Lora", Georgia, serif';
    x.fillText('Bu anahtar yalnızca sizin cihazınızda üretildi ve hiçbir sunucuya gönderilmedi.', W / 2 - 90, 800);
    x.fillStyle = '#f2b8bc';
    x.fillText('Anahtarı kaybederseniz kapsül sonsuza dek kilitli kalır.', W / 2 - 90, 840);
    x.fillStyle = '#98a0b3';
    x.font = '500 15px "Plus Jakarta Sans", system-ui, sans-serif';
    x.fillText('YarınaNot · AES-GCM 256 · PBKDF2-SHA-256 · 310.000 tur · Sıfır Bilgi', W / 2 - 90, 890);

    drawWaxSeal(x, W - 210, H - 200, 82);

    return new Promise((resolve, reject) => {
      c.toBlob((b) => (b ? resolve(b) : reject(new Error('Sertifika oluşturulamadı.'))), 'image/png');
    });
  }

  // =======================================================
  // Bestecinin formunu sıfırla
  // =======================================================
  function resetCompose() {
    titleEl.value = '';
    letterEl.value = '';
    autoGrow();
    updateCharCount();
    state.photos = [];
    renderPhotos();
    setAudio(null);
    setRecordingUI(false);
    setLock(null);
    mailToEl.value = '';
    mailNoteEl.value = '';
    setMailOpen(false);
  }

  // =======================================================
  // Kasa görünümü
  // =======================================================
  const ICON_LOCK = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>';
  const ICON_UNLOCK = '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 7.6-1.8"/></svg>';
  let vaultTickerOff = null;

  function updateVaultCount() {
    $('#vaultCount').textContent = String(Vault.load().length);
  }

  function renderVault() {
    if (vaultTickerOff) { vaultTickerOff(); vaultTickerOff = null; }
    const list = Vault.load();
    const host = $('#vaultList');
    host.innerHTML = '';
    updateVaultCount();
    $('#vaultEmpty').hidden = list.length > 0;
    if (!list.length) {
      $('#vaultSummary').textContent = 'Henüz mühürlenmiş bir kapsül yok.';
      return;
    }

    const cards = list.map((entry, i) => {
      const card = document.createElement('article');
      card.className = 'vcard glass';
      card.style.setProperty('--d', `${Math.min(i, 8) * 0.07}s`);
      card.dataset.id = entry.id;
      card.innerHTML = `
        <div class="mini-env" aria-hidden="true"><span class="mini-seal">YN</span></div>
        <div class="vcard-body">
          <h3></h3>
          <p class="vmeta"><span class="vm-created"></span><span class="vm-unlock"></span></p>
          <div class="vcd"></div>
          <span class="vstatus"></span>
        </div>
        <div class="vcard-actions">
          <button type="button" class="btn btn-small" data-action="open">${ICON_UNLOCK}<span>Aç</span></button>
          <button type="button" class="btn btn-small" data-action="download" ${entry.file ? '' : 'disabled title="Şifreli dosya bu tarayıcıda saklanmıyor"'}>
            <svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 4v11M7 10l5 5 5-5M5 20h14"/></svg><span>İndir</span>
          </button>
          <button type="button" class="btn btn-small btn-danger" data-action="delete">
            <svg class="ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg><span>Sil</span>
          </button>
        </div>`;
      $('h3', card).textContent = entry.title;
      $('.vm-created', card).textContent = `Mühürlendi: ${fmtWhen(Date.parse(entry.createdAt))}`;
      $('.vm-unlock', card).textContent = `Açılış: ${fmtWhen(entry.unlockTimestamp)}`;
      const cd = createCountdown($('.vcd', card), { compact: true });
      host.append(card);
      return { entry, card, cd, status: $('.vstatus', card), ready: null };
    });

    vaultTickerOff = ticker.add((now) => {
      let ready = 0;
      cards.forEach((c) => {
        const left = c.entry.unlockTimestamp - now;
        const isReady = left <= 0;
        if (isReady) ready++;
        c.cd.set(left);
        if (c.ready !== isReady) {
          c.ready = isReady;
          c.card.classList.toggle('is-ready', isReady);
          c.status.innerHTML = isReady ? `${ICON_UNLOCK}<span>Zamanı geldi — açılmaya hazır</span>` : `${ICON_LOCK}<span>Kilitli</span>`;
        }
      });
      const n = cards.length;
      $('#vaultSummary').textContent = `${n} kapsül · ${n - ready} kilitli · ${ready} açılmaya hazır`;
    });
  }

  function onVaultAction(e) {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const card = btn.closest('.vcard');
    const entry = Vault.get(card.dataset.id);
    if (!entry) { renderVault(); return; }
    const action = btn.dataset.action;
    if (action === 'download') {
      if (!entry.file) { toast('Bu kapsülün şifreli dosyası tarayıcıda saklanmıyor.', 'error'); return; }
      downloadBlob(new Blob([entry.file], { type: 'application/json' }), entry.fileName);
      toast('Şifreli kapsül dosyası indiriliyor.', 'success', 2600);
    } else if (action === 'open') {
      showView('unlock');
      if (entry.file) loadCapsuleText(entry.file, entry.fileName);
      else toast('Bu kapsülün dosyası tarayıcıda saklanmıyor; lütfen indirdiğiniz .capsule dosyasını yükleyin.', 'info', 6000);
    } else if (action === 'delete') {
      const ok = window.confirm(`“${entry.title}” kasadan kaldırılsın mı?\n\nİndirdiğiniz .capsule dosyası ve kurtarma anahtarınız varsa kapsülü yine de açabilirsiniz.`);
      if (!ok) return;
      Vault.remove(entry.id);
      renderVault();
      toast('Kapsül kasadan kaldırıldı.', 'info', 2600);
    }
  }

  // =======================================================
  // Kapsül açma
  // =======================================================
  const dropzone = $('#dropzone');
  const keyInput = $('#keyInput');
  const unlockBtn = $('#unlockBtn');
  let loaded = null;
  let infoCd = null;
  let warnCd = null;
  let infoTickerOff = null;
  let warnTickerOff = null;

  async function loadCapsuleFile(file) {
    if (!file) return;
    if (file.size > MAX_CAPSULE_BYTES) {
      toast('Dosya çok büyük; geçerli bir .capsule dosyası değil gibi görünüyor.', 'error');
      return;
    }
    try {
      const text = await readFileAs(file, 'readAsText');
      loadCapsuleText(text, file.name);
    } catch (_) {
      toast('Dosya okunamadı.', 'error');
    }
  }

  function loadCapsuleText(text, fileName) {
    let capsule;
    try { capsule = CV.parse(text); } catch (err) {
      toast(err.message, 'error');
      restartAnimation(dropzone, 'shake');
      return;
    }
    loaded = { capsule, fileName };
    dropzone.classList.add('is-loaded');
    $('#dzTitle').textContent = 'Kapsül yüklendi';
    $('#dzSub').textContent = `${fileName} · başka bir dosya için tıklayın`;
    $('#infoTitle').textContent = capsule.title;
    $('#infoCreated').textContent = fmtWhen(Date.parse(capsule.createdAt));
    $('#infoUnlock').textContent = fmtWhen(capsule.unlockTimestamp);
    $('#infoFile').textContent = `${fileName} (${fmtBytes(text.length)})`;
    $('#capsuleInfo').hidden = false;
    hideLockWarning();
    unlockBtn.disabled = false;

    if (infoTickerOff) infoTickerOff();
    let lastReady = null;
    infoTickerOff = ticker.add((now) => {
      if (!loaded) return;
      const left = loaded.capsule.unlockTimestamp - now;
      infoCd.set(left);
      const ready = left <= 0;
      if (ready !== lastReady) {
        lastReady = ready;
        const st = $('#infoStatus');
        st.classList.toggle('is-ready', ready);
        st.innerHTML = ready ? `${ICON_UNLOCK}<span>Zamanı geldi — açılmaya hazır</span>` : `${ICON_LOCK}<span>Kilitli — zamanı bekleniyor</span>`;
      }
    });
    keyInput.focus({ preventScroll: true });
  }

  function clearLoadedCapsule() {
    loaded = null;
    if (infoTickerOff) { infoTickerOff(); infoTickerOff = null; }
    hideLockWarning();
    $('#capsuleInfo').hidden = true;
    dropzone.classList.remove('is-loaded');
    $('#dzTitle').textContent = '.capsule dosyasını buraya sürükleyin';
    $('#dzSub').textContent = 'ya da tıklayarak bilgisayarınızdan seçin';
    unlockBtn.disabled = true;
    $('#capsuleInput').value = '';
  }

  function hideLockWarning() {
    $('#lockWarning').hidden = true;
    if (warnTickerOff) { warnTickerOff(); warnTickerOff = null; }
  }

  /**
   * Mühürlü kilit kartı. keyState: 'valid' (anahtar doğrulandı) | 'invalid' (eşleşmedi)
   * | 'unknown' (eski v1 kapsül, içerik çözülmeden sınanamaz) | 'none' (anahtar girilmedi)
   */
  function showLockWarning(capsule, keyState = 'none') {
    const box = $('#lockWarning');
    const when = fmtWhen(capsule.unlockTimestamp);
    box.hidden = false;
    box.classList.remove('is-ready');
    box.classList.toggle('is-key-ok', keyState === 'valid');
    restartAnimation(box, 'shake');
    $('#warnTitle').textContent = 'Mühür Henüz Kapalı';
    $('#warnDate').textContent = when;
    const texts = {
      valid: `Bu emanetin vakti henüz gelmedi. Doğru anahtara sahipsiniz ancak mühür ${when} tarihinden önce açılamaz.`,
      invalid: `Bu emanetin vakti henüz gelmedi ve girdiğiniz anahtar bu kapsülle eşleşmiyor. Mühür ${when} tarihinden önce açılamaz.`,
      unknown: `Bu emanetin vakti henüz gelmedi. Mühür ${when} tarihinden önce açılamaz; anahtarınız o an doğrulanacak.`,
      none: `Bu emanetin vakti henüz gelmedi. Mühür ${when} tarihinden önce açılamaz.`,
    };
    $('#warnText').textContent = texts[keyState] || texts.none;
    $('#warnKey').hidden = keyState !== 'valid';
    if (warnTickerOff) warnTickerOff();
    let wasReady = false;
    warnTickerOff = ticker.add((now) => {
      const left = capsule.unlockTimestamp - now;
      warnCd.set(left);
      if (left <= 0 && !wasReady) {
        wasReady = true;
        box.classList.add('is-ready');
        $('#warnTitle').textContent = 'Vakit Geldi!';
        $('#warnText').textContent = 'Beklenen an geldi. Kurtarma anahtarınızla mührü şimdi kırabilirsiniz.';
        $('#warnKey').hidden = true;
      }
    });
    setTimeout(() => box.scrollIntoView({ behavior: reducedMotion ? 'auto' : 'smooth', block: 'nearest' }), 80);
  }

  function setUnlockBusy(on, label = 'Mühür çözülüyor…') {
    unlockBtn.classList.toggle('is-busy', on);
    unlockBtn.disabled = on || !loaded;
    $('#unlockLabel').textContent = on ? label : 'Mührü Kır ve Aç';
  }

  function flagKeyError() {
    keyInput.classList.add('is-error');
    restartAnimation(keyInput, 'shake');
  }

  async function onUnlock() {
    if (!loaded) { toast('Önce bir .capsule dosyası yükleyin.', 'error'); return; }
    if (!CV.available) { toast('Bu tarayıcı Web Crypto API’yi desteklemiyor.', 'error'); return; }
    if (unlockBtn.classList.contains('is-busy')) return;
    const { capsule } = loaded;
    const norm = CV.normalizeKey(keyInput.value);

    // ---- Kesin zaman kilidi: vakti gelmediyse içerik ASLA çözülmez ----
    if (CV.isLocked(capsule)) {
      let keyState = 'none';
      if (norm) {
        if (!CV.isValidKey(norm)) {
          keyState = 'invalid';
        } else {
          setUnlockBusy(true, 'Anahtar doğrulanıyor…');
          try {
            const ok = await CV.verifyKey(capsule, keyInput.value);
            keyState = ok === null ? 'unknown' : (ok ? 'valid' : 'invalid');
          } catch (_) {
            keyState = 'unknown';
          } finally {
            setUnlockBusy(false);
          }
          if (!loaded || loaded.capsule !== capsule) return; // bu arada başka dosya yüklendi
        }
      }
      if (keyState === 'invalid') flagKeyError();
      showLockWarning(capsule, keyState);
      toast(`Sabır… Mührün açılmasına ${humanizeDuration(capsule.unlockTimestamp - Date.now())} var.`, 'error');
      return;
    }

    hideLockWarning();
    if (!CV.isValidKey(norm)) {
      flagKeyError();
      toast('Kurtarma anahtarı 32 karakterden (8 × 4 grup) oluşmalıdır.', 'error');
      return;
    }
    setUnlockBusy(true);
    let payload;
    try {
      payload = await CV.open(capsule, keyInput.value);
    } catch (err) {
      if (err && err.code === 'locked') {
        showLockWarning(capsule, 'none');
      } else {
        flagKeyError();
        toast((err && err.message) || 'Kapsül açılamadı.', 'error');
      }
      return;
    } finally {
      setUnlockBusy(false);
    }
    runOpening(payload, capsule);
  }

  // =======================================================
  // Açılış animasyonu + okuma görünümü
  // =======================================================
  const openedUrls = [];

  async function runOpening(payload, capsule) {
    const overlay = $('#opening');
    const scene = $('#openingScene');
    const stage = $('#openingStage');
    const status = $('#openingStatus');
    const reading = $('#reading');
    reading.hidden = true;
    scene.hidden = false;
    stage.className = 'stage';
    stage.innerHTML = '';
    status.textContent = '';
    const env = buildEnvelope(payload.title);
    env.classList.add('no-anim', 'is-folded', 'is-inserted', 'is-closed', 'is-stamped');
    stage.append(env);
    openOverlay(overlay);
    void env.offsetWidth;
    env.classList.remove('no-anim');

    setStatus(status, 'Zaman doldu. Anahtar doğrulandı.');
    await sleep(1100);
    env.classList.add('is-cracked');
    setStatus(status, 'Balmumu mühür kırılıyor…');
    await sleep(1300);
    env.classList.remove('is-closed');
    setStatus(status, 'Zarf açılıyor…');
    await sleep(1000);
    env.classList.remove('is-inserted');
    setStatus(status, 'Mektup gün ışığına çıkıyor…');
    await sleep(1150);
    env.classList.remove('is-folded');
    await sleep(1300);
    stage.classList.add('fade-out');
    await sleep(700);
    scene.hidden = true;
    renderReading(payload, capsule);
    reading.hidden = false;
    overlay.scrollTo({ top: 0, behavior: 'auto' });
  }

  function renderReading(payload, capsule) {
    cleanupReading();
    $('#readTitle').textContent = payload.title || capsule.title;
    $('#readDate').textContent = payload.writtenOn || fmt.dateLong.format(Date.parse(payload.createdAt));
    $('#readMeta').textContent = `Mühürlendi: ${fmtWhen(Date.parse(payload.createdAt))} · Açıldı: ${fmtWhen(Date.now())}`;
    $('#readBody').textContent = payload.letter && payload.letter.trim() ? payload.letter : '(Bu kapsülde yazılı bir mektup yok; yalnızca iliştirilen anılar var.)';

    const photosHost = $('#readPhotos');
    const photos = Array.isArray(payload.photos) ? payload.photos.filter((p) => p && typeof p.dataUrl === 'string' && p.dataUrl.startsWith('data:image/')) : [];
    photos.forEach((p, i) => {
      const pol = makePolaroid(p);
      pol.style.setProperty('--d', `${0.35 + i * 0.18}s`);
      pol.addEventListener('click', () => pol.classList.toggle('is-zoomed'));
      photosHost.append(pol);
    });

    const tapeHost = $('#readTape');
    const a = payload.audio;
    if (a && typeof a.data === 'string' && typeof a.mime === 'string' && a.mime.startsWith('audio/')) {
      try {
        const blob = new Blob([base64ToBytes(a.data)], { type: a.mime });
        const url = URL.createObjectURL(blob);
        openedUrls.push(url);
        tapeHost.append(createTape({ url, duration: Number(a.duration) || 0, label: `Geçmişten gelen ses · ${fmtClock(Number(a.duration) || 0)}` }));
      } catch (_) {
        toast('Ses kaydı çözümlenemedi.', 'error');
      }
    }
    $('#readMedia').hidden = !photos.length && !tapeHost.children.length;
  }

  function cleanupReading() {
    $$('#readTape .tape').forEach((t) => t.destroy && t.destroy());
    $('#readTape').innerHTML = '';
    $('#readPhotos').innerHTML = '';
    while (openedUrls.length) URL.revokeObjectURL(openedUrls.pop());
  }

  function closeReading() {
    closeOverlay($('#opening'));
    setTimeout(cleanupReading, 650);
  }

  // =======================================================
  // Olay bağlantıları
  // =======================================================
  function bindEvents() {
    $$('.tab').forEach((t) => t.addEventListener('click', () => showView(t.dataset.view)));
    document.addEventListener('click', (e) => {
      const go = e.target.closest('[data-goto]');
      if (go) { e.preventDefault(); showView(go.dataset.goto); }
    });

    // Kâğıt
    letterEl.addEventListener('input', () => { autoGrow(); updateCharCount(); });
    window.addEventListener('resize', autoGrow);

    // Fotoğraflar
    $('#photoInput').addEventListener('change', (e) => {
      addPhotos(e.target.files);
      e.target.value = '';
    });
    const sheet = $('#attachSheet');
    sheet.addEventListener('dragover', (e) => {
      if (e.dataTransfer && Array.from(e.dataTransfer.types).includes('Files')) {
        e.preventDefault();
        sheet.classList.add('is-over');
      }
    });
    sheet.addEventListener('dragleave', (e) => { if (!sheet.contains(e.relatedTarget)) sheet.classList.remove('is-over'); });
    sheet.addEventListener('drop', (e) => {
      e.preventDefault();
      sheet.classList.remove('is-over');
      addPhotos(e.dataTransfer.files);
    });

    // Ses
    recBtn.addEventListener('click', () => (rec ? stopRecording() : startRecording()));
    if (window.ResizeObserver) new ResizeObserver(sizeVisualizer).observe(vis);
    else window.addEventListener('resize', sizeVisualizer);

    // Zaman kilidi
    $$('#quickPicks .chip').forEach((b) => b.addEventListener('click', () => onQuickPick(b)));
    unlockInput.addEventListener('change', onCustomDate);

    // İsteğe bağlı e-posta seçeneği
    mailEnable.addEventListener('change', () => setMailOpen(mailEnable.checked));
    mailToEl.addEventListener('input', () => mailToEl.classList.remove('is-error'));
    siteUrlEl.addEventListener('input', () => siteUrlEl.classList.remove('is-error'));
    siteUrlEl.addEventListener('blur', () => {
      const v = siteUrlEl.value.trim();
      siteUrlEl.classList.toggle('is-error', !!v && !normalizeSiteUrl(v));
    });
    mailToEl.addEventListener('blur', () => {
      const v = mailToEl.value.trim();
      mailToEl.classList.toggle('is-error', !!v && !EMAIL_RE.test(v));
    });

    // Mühürle
    sealBtn.addEventListener('click', onSeal);

    // E-posta gönderimi (sonuç kartı)
    $('#mailSendBtn').addEventListener('click', onMailSend);
    $('#noticeMailto').addEventListener('click', openMailApp);
    $('#noticeCopy').addEventListener('click', (e) => copyMailText(e.currentTarget));

    // Tören sonucu
    $('#copyKey').addEventListener('click', async (e) => {
      if (!lastSeal) return;
      const btn = e.currentTarget;
      const ok = await copyText(lastSeal.recoveryKey);
      const label = $('span', btn);
      label.textContent = ok ? 'Kopyalandı ✓' : 'Kopyalanamadı';
      if (!ok) toast('Kopyalanamadı; anahtarı elle seçip kopyalayın.', 'error');
      setTimeout(() => { label.textContent = 'Kopyala'; }, 1800);
    });
    $('#dlCapsule').addEventListener('click', () => {
      if (!lastSeal) return;
      downloadBlob(new Blob([lastSeal.capsuleText], { type: 'application/json' }), lastSeal.fileName);
      lastSeal.downloaded = true;
      toast('Şifreli kapsül dosyası indiriliyor.', 'success', 2600);
    });
    $('#dlKeyTxt').addEventListener('click', () => {
      if (!lastSeal) return;
      downloadBlob(new Blob([keyTxtContent(lastSeal)], { type: 'text/plain;charset=utf-8' }), `${FILE_PREFIX}-Anahtar-${dateStamp(Date.parse(lastSeal.createdAt))}.txt`);
    });
    $('#dlCert').addEventListener('click', async (e) => {
      if (!lastSeal) return;
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const blob = await makeCertificate(lastSeal);
        downloadBlob(blob, `${FILE_PREFIX}-Anahtar-Karti-${dateStamp(Date.parse(lastSeal.createdAt))}.png`);
      } catch (err) {
        toast(err.message || 'Sertifika oluşturulamadı.', 'error');
      } finally {
        btn.disabled = false;
      }
    });
    $('#ackKey').addEventListener('change', (e) => { $('#doneBtn').disabled = !e.target.checked; });
    $('#doneBtn').addEventListener('click', () => {
      if (!lastSeal) return;
      if (!lastSeal.downloaded) {
        const msg = lastSeal.stored.withFile
          ? 'Şifreli .capsule dosyasını henüz indirmediniz. Kasada bir kopyası var, ancak tarayıcı verileri silinirse kaybolur.\n\nYine de töreni tamamlamak istiyor musunuz?'
          : 'Şifreli .capsule dosyasını henüz indirmediniz ve bu tarayıcıda bir kopyası saklanmıyor. Dosya olmadan kapsül açılamaz.\n\nYine de töreni tamamlamak istiyor musunuz?';
        if (!window.confirm(msg)) return;
      }
      lastSeal = null;
      $('#keyText').textContent = '';
      $('#mailKey').textContent = '';
      $('#mailPreview').textContent = '';
      $('#mailOpenUrl').removeAttribute('href');
      $('#mailOpenUrl').textContent = '';
      closeOverlay($('#ceremony'));
      resetCompose();
      showView('vault');
    });

    // Kasa
    $('#vaultList').addEventListener('click', onVaultAction);

    // Açma
    const capsuleInput = $('#capsuleInput');
    dropzone.addEventListener('click', () => capsuleInput.click());
    dropzone.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); capsuleInput.click(); }
    });
    capsuleInput.addEventListener('change', (e) => {
      loadCapsuleFile(e.target.files[0]);
      e.target.value = '';
    });
    ['dragenter', 'dragover'].forEach((ev) => dropzone.addEventListener(ev, (e) => {
      e.preventDefault();
      dropzone.classList.add('is-over');
    }));
    dropzone.addEventListener('dragleave', (e) => { if (!dropzone.contains(e.relatedTarget)) dropzone.classList.remove('is-over'); });
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.classList.remove('is-over');
      const f = e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) loadCapsuleFile(f);
    });
    // Sayfanın başka bir yerine bırakılan dosyanın tarayıcıda açılmasını engelle
    window.addEventListener('dragover', (e) => e.preventDefault());
    window.addEventListener('drop', (e) => e.preventDefault());

    $('#clearCapsule').addEventListener('click', clearLoadedCapsule);
    keyInput.addEventListener('input', () => {
      const raw = keyInput.value.toUpperCase().replace(/[^0-9A-Z]/g, '').slice(0, KEY_CHARS);
      const grouped = (raw.match(/.{1,4}/g) || []).join('-');
      if (grouped !== keyInput.value) keyInput.value = grouped;
      keyInput.classList.remove('is-error');
    });
    keyInput.addEventListener('keydown', (e) => { if (e.key === 'Enter') onUnlock(); });
    unlockBtn.addEventListener('click', onUnlock);

    // Okuma
    $('#closeReading').addEventListener('click', closeReading);
    $('#readNew').addEventListener('click', () => { closeReading(); showView('compose'); });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !$('#opening').hidden && !$('#reading').hidden) closeReading();
    });

    window.addEventListener('beforeunload', (e) => {
      if (skipUnloadPrompt) return;
      if (rec || (lastSeal && !lastSeal.downloaded)) {
        e.preventDefault();
        e.returnValue = '';
      }
    });
  }

  // =======================================================
  // "Zarfı Aç" bağlantısı: ?tab=open&key=...
  // =======================================================
  function applyUrlParams() {
    let params;
    try { params = new URLSearchParams(window.location.search); } catch (_) { return; }
    const tab = (params.get('tab') || '').toLowerCase();
    const rawKey = params.get('key');
    if (tab === 'open' || tab === 'unlock' || rawKey) showView('unlock');
    if (!rawKey) return;

    const norm = CV.normalizeKey(rawKey);
    if (CV.isValidKey(norm)) {
      keyInput.value = (norm.match(/.{1,4}/g) || []).join('-');
      keyInput.classList.remove('is-error');
      toast('Kurtarma anahtarınız bağlantıdan dolduruldu. Şimdi .capsule dosyanızı bırakın.', 'info', 6500);
    } else {
      toast('Bağlantıdaki anahtar geçersiz görünüyor; lütfen anahtarı elle girin.', 'error', 6500);
    }

    // Anahtar adres çubuğunda ve tarayıcı geçmişinde kalmasın
    params.delete('key');
    try {
      const qs = params.toString();
      window.history.replaceState(null, '', `${window.location.pathname}${qs ? `?${qs}` : ''}${window.location.hash}`);
    } catch (_) { /* file:// gibi ortamlarda replaceState kısıtlı olabilir */ }
  }

  // =======================================================
  // Başlat
  // =======================================================
  function init() {
    composeCd = createCountdown($('#composeCountdown'));
    infoCd = createCountdown($('#infoCountdown'), { compact: true });
    warnCd = createCountdown($('#warnCountdown'));

    initStardust();
    bindEvents();
    renderPhotos();
    sizeVisualizer();
    autoGrow();
    updateCharCount();
    updateVaultCount();
    ticker.add(updatePaperDate);
    ticker.add(updateLockUI);
    $('#footYear').textContent = String(new Date().getFullYear());
    initSiteUrlField();
    setMailOpen(mailEnable.checked, false);
    applyUrlParams();

    if (!CV.available) {
      sealBtn.disabled = true;
      toast('Bu tarayıcı ya da bağlam Web Crypto API’yi sağlamıyor. Lütfen güncel bir tarayıcı kullanın.', 'error', 9000);
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
