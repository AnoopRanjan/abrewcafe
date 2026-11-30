/* A Brew Cafe — Dynamic Pure-JS Storefront, Cart, User Panel & Secure Admin Panel */
(function () {
  "use strict";

  const {
    FREE_DELIVERY_THRESHOLD,
    STANDARD_DELIVERY_FEE,
    DELIVERY_ZONES,
    CATEGORY_THUMBS,
    MENU_ITEMS,
    COMBO_OFFERS,
    DEFAULT_SETTINGS,
  } = window.ABrewData;

  const DB_KEY = "abrewcafe_state_v3";
  const LEGACY_DB_KEY = "abrewcafe_state_v2";
  const CART_KEY = "abrewcafe_cart_v2";
  const VALID_STATUSES = ["New", "Preparing", "Out for Delivery", "Delivered", "Cancelled"];

  // Opaque 10,000-round salted SHA-256 digests (no plaintext admin credentials stored or disclosed)
  const ENCRYPTED_ADMIN_CRED = {
    salt: "89ceb6c974eba9edc4c788219381497c",
    userHash: "069b814742c6b4a6d6cea4e5e32eebf8825bbda1f7cd26889d69964cff806aa4",
    passHash: "159b21db14a8b034d09eb31b2c69123ee7d051b9d5d9f2bf98f1a06820982856",
  };

  // ---------------- Pure-JS SHA-256 (works on file:// and http://) ----------------
  function sha256(ascii) {
    function rightRotate(v, amount) {
      return (v >>> amount) | (v << (32 - amount));
    }
    const maxWord = Math.pow(2, 32);
    const words = [];
    const asciiBitLength = ascii.length * 8;
    let hash = sha256.h || [];
    let k = sha256.k || [];
    let primeCounter = k.length;
    const isComposite = {};
    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    sha256.h = hash;
    sha256.k = k;
    hash = hash.slice(0);
    ascii += "\x80";
    while ((ascii.length % 64) - 56) ascii += "\x00";
    for (let i = 0; i < ascii.length; i++) {
      const j = ascii.charCodeAt(i);
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;
    for (let j = 0; j < words.length; ) {
      const w = words.slice(j, (j += 16));
      const oldHash = hash;
      hash = hash.slice(0, 8);
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15];
        const w2 = w[i - 2];
        const a = hash[0];
        const e = hash[4];
        const temp1 =
          hash[7] +
          (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
          ((e & hash[5]) ^ (~e & hash[6])) +
          k[i] +
          (w[i] =
            i < 16
              ? w[i]
              : (w[i - 16] +
                  (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                  w[i - 7] +
                  (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                0);
        const temp2 =
          (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
          ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (let i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    let result = "";
    for (let i = 0; i < 8; i++) {
      for (let j = 3; j + 1; j--) {
        const b = (hash[i] >> (j * 8)) & 255;
        result += (b < 16 ? "0" : "") + b.toString(16);
      }
    }
    return result;
  }

  function randomHex(len = 16) {
    const arr = new Uint8Array(len);
    if (window.crypto && window.crypto.getRandomValues) {
      window.crypto.getRandomValues(arr);
    } else {
      for (let i = 0; i < len; i++) arr[i] = Math.floor(Math.random() * 256);
    }
    return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hashWithSalt(secret, salt) {
    return sha256(`${salt}::${secret}::abrewcafe`);
  }

  function iterHash(secret, salt, rounds = 10000) {
    let acc = sha256(`${salt}::${secret}::abrewcafe_v3`);
    for (let i = 0; i < rounds; i++) {
      acc = sha256(`${acc}:${salt}:${i}`);
    }
    return acc;
  }

  function constantTimeEq(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
      diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
  }

  function sanitizeText(str, maxLen = 240) {
    return String(str || "")
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "")
      .trim()
      .slice(0, maxLen);
  }

  function isValidPhone(phone) {
    const digits = String(phone || "").replace(/\D/g, "");
    return /^[0-9+\-\s()]{7,18}$/.test(String(phone || "").trim()) && digits.length >= 8 && digits.length <= 15;
  }

  // ---------------- Persistent State Layer (localStorage) ----------------
  function defaultState() {
    return {
      orders: [],
      nextOrderSeq: 1001,
      users: [],
      currentUserId: null,
      adminOverride: null,
      adminSessionToken: null,
      adminFailedAttempts: 0,
      adminLockUntil: 0,
      pausedMenuSlugs: [],
      pausedComboSlugs: [],
      settings: { ...DEFAULT_SETTINGS },
      auditLogs: [],
    };
  }

  function loadState() {
    try {
      const raw = localStorage.getItem(DB_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        return {
          ...defaultState(),
          ...parsed,
          settings: { ...DEFAULT_SETTINGS, ...(parsed.settings || {}) },
        };
      }
      // Migrate existing orders/users from v2 while applying updated cafe info & encrypted admin credentials
      const legRaw = localStorage.getItem(LEGACY_DB_KEY);
      if (legRaw) {
        const leg = JSON.parse(legRaw);
        const migrated = {
          ...defaultState(),
          orders: Array.isArray(leg.orders) ? leg.orders : [],
          nextOrderSeq: leg.nextOrderSeq || 1001,
          users: Array.isArray(leg.users) ? leg.users : [],
          currentUserId: leg.currentUserId || null,
          pausedMenuSlugs: Array.isArray(leg.pausedMenuSlugs) ? leg.pausedMenuSlugs : [],
          pausedComboSlugs: Array.isArray(leg.pausedComboSlugs) ? leg.pausedComboSlugs : [],
          auditLogs: Array.isArray(leg.auditLogs) ? leg.auditLogs : [],
        };
        localStorage.setItem(DB_KEY, JSON.stringify(migrated));
        return migrated;
      }
      return defaultState();
    } catch {
      return defaultState();
    }
  }

  function saveState() {
    try {
      localStorage.setItem(DB_KEY, JSON.stringify(state));
    } catch {
      // ignore quota errors
    }
  }

  function loadCart() {
    try {
      const raw = localStorage.getItem(CART_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }

  function saveCart() {
    try {
      localStorage.setItem(CART_KEY, JSON.stringify(cart));
    } catch {
      // ignore
    }
  }

  let state = loadState();
  let cart = loadCart();
  let activeCategory = "ALL";
  let currentQrTarget = "site";
  let lastOrderNumber = null;
  let adminFilterStatus = "";
  let adminSearchQuery = "";
  let adminActiveSection = "all"; // 'all' | 'orders' | 'users' | 'menu' | 'settings' | 'security'
  let serverUsersCache = null;

  function isHttpOrigin() {
    return window.location.protocol === "http:" || window.location.protocol === "https:";
  }

  function logAudit(eventType, actor, details) {
    const now = new Date();
    const stamp = `${now.toISOString().slice(0, 10)} ${now.toTimeString().slice(0, 8)}`;
    state.auditLogs.unshift({ eventType, actor, details, createdAt: stamp });
    state.auditLogs = state.auditLogs.slice(0, 60);
    saveState();
  }

  // ---------------- Helpers ----------------
  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    Object.entries(attrs).forEach(([k, v]) => {
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else if (k === "style") node.setAttribute("style", v);
      else if (k.startsWith("data-")) node.setAttribute(k, v);
      else if (k in node) node[k] = v;
      else node.setAttribute(k, v);
    });
    (Array.isArray(children) ? children : [children]).forEach((ch) => {
      if (ch == null) return;
      if (typeof ch === "string") node.appendChild(document.createTextNode(ch));
      else node.appendChild(ch);
    });
    return node;
  }

  function currentUser() {
    if (!state.currentUserId) return null;
    return state.users.find((u) => u.id === state.currentUserId) || null;
  }

  function getActiveAdminCred() {
    return state.adminOverride || ENCRYPTED_ADMIN_CRED;
  }

  function isAdminAuthenticated() {
    const cred = getActiveAdminCred();
    return Boolean(state.adminSessionToken && state.adminActiveToken && constantTimeEq(state.adminSessionToken, state.adminActiveToken) && cred);
  }

  function itemKey(itemType, slug, variant) {
    return `${itemType}::${slug}::${variant}`;
  }

  function calcDeliveryFee(subtotal) {
    if (subtotal <= 0) return 0;
    return subtotal > FREE_DELIVERY_THRESHOLD ? 0 : STANDARD_DELIVERY_FEE;
  }

  // ---------------- View Navigation ----------------
  function switchView(viewName, scrollTargetId) {
    document.querySelectorAll(".view-pane").forEach((pane) => {
      pane.classList.toggle("active", pane.id === `view-${viewName}`);
    });
    document.querySelectorAll(".nav-btn").forEach((b) => {
      const matches = b.dataset.nav === viewName && (!scrollTargetId || b.dataset.scroll === scrollTargetId);
      b.classList.toggle("active", matches || (viewName !== "store" && b.dataset.nav === viewName));
    });

    if (viewName === "user") renderUserPanel();
    if (viewName === "admin") renderAdminPanel();
    if (viewName === "thankyou" && lastOrderNumber) renderThankYou(lastOrderNumber);

    if (scrollTargetId) {
      setTimeout(() => {
        const target = document.getElementById(scrollTargetId);
        if (target) target.scrollIntoView({ behavior: "smooth" });
      }, 40);
    } else {
      window.scrollTo({ top: 0, behavior: "smooth" });
    }
  }

  // ---------------- Storefront Rendering ----------------
  function populateZonesAndSettings() {
    const headerZone = document.getElementById("headerZoneSelect");
    const custZone = document.getElementById("custZone");
    [headerZone, custZone].forEach((sel) => {
      if (!sel) return;
      sel.innerHTML = "";
      DELIVERY_ZONES.forEach((z) => {
        sel.appendChild(el("option", { value: z, text: z }));
      });
    });

    const s = state.settings;
    const setHref = (id, url) => {
      const a = document.getElementById(id);
      if (a) a.href = url;
    };
    setHref("linkSwiggy", s.swiggy_url);
    setHref("linkZomato", s.zomato_url);
    setHref("linkToing", s.toing_url);
    setHref("footerSwiggy", s.swiggy_url);
    setHref("footerZomato", s.zomato_url);
    setHref("footerToing", s.toing_url);

    const addrLine = document.getElementById("storeAddressLine");
    const phoneLine = document.getElementById("storePhoneLine");
    const hrsLine = document.getElementById("storeHoursLine");
    if (addrLine) addrLine.textContent = s.cafe_address;
    if (phoneLine) phoneLine.textContent = s.cafe_phone;
    if (hrsLine) {
      hrsLine.innerHTML = "";
      hrsLine.appendChild(el("strong", { text: "Hours: " }));
      const parts = (s.cafe_hours || "").split("|").map((x) => x.trim()).filter(Boolean);
      hrsLine.appendChild(document.createTextNode(parts.join(" • ")));
    }

    const fAddr = document.getElementById("footerAddress");
    const fPhone = document.getElementById("footerPhone");
    const fHours = document.getElementById("footerHours");
    if (fAddr) fAddr.textContent = s.cafe_address;
    if (fPhone) fPhone.textContent = `Phone: ${s.cafe_phone}`;
    if (fHours) {
      fHours.innerHTML = "";
      fHours.appendChild(el("strong", { text: "Hours:" }));
      (s.cafe_hours || "").split("|").map((x) => x.trim()).filter(Boolean).forEach((line) => {
        fHours.appendChild(el("div", { text: line }));
      });
    }

    const mapQuery = encodeURIComponent(s.cafe_map_query || s.cafe_address);
    const mapUrl = `https://www.google.com/maps/search/?api=1&query=${mapQuery}`;
    const mapVis = document.getElementById("miniMapVisualLink");
    const mapExt = document.getElementById("miniMapExternalLink");
    if (mapVis) mapVis.href = mapUrl;
    if (mapExt) mapExt.href = mapUrl;
  }

  function renderMindRailAndPills() {
    const availableItems = MENU_ITEMS.filter((m) => !state.pausedMenuSlugs.includes(m.slug));
    const categories = [];
    availableItems.forEach((m) => {
      if (!categories.includes(m.category)) categories.push(m.category);
    });

    const rail = document.getElementById("mindRail");
    const pills = document.getElementById("categoryPills");
    if (rail) {
      rail.innerHTML = "";
      const makeMind = (cat, label, imgSrc) => {
        const btn = el("button", {
          type: "button",
          class: `mind-item ${activeCategory === cat ? "active" : ""}`,
          "data-mind-cat": cat,
        });
        const thumb = el("div", { class: "mind-thumb" }, el("img", { src: imgSrc, alt: label }));
        btn.append(thumb, el("span", { text: label }));
        btn.addEventListener("click", () => {
          setCategory(cat);
          const elCat = document.getElementById("catalogue");
          if (elCat) elCat.scrollIntoView({ behavior: "smooth" });
        });
        return btn;
      };
      rail.appendChild(makeMind("ALL", "All Menu", "images/menu/hero-cafe.jpg"));
      categories.forEach((c) => rail.appendChild(makeMind(c, c, CATEGORY_THUMBS[c] || "images/menu/hero-cafe.jpg")));
    }

    if (pills) {
      pills.innerHTML = "";
      const makePill = (cat, label) => {
        const b = el("button", {
          type: "button",
          class: `cat-pill ${activeCategory === cat ? "active" : ""}`,
          "data-category": cat,
          text: label,
        });
        b.addEventListener("click", () => setCategory(cat));
        return b;
      };
      pills.appendChild(makePill("ALL", `All (${availableItems.length})`));
      categories.forEach((c) => pills.appendChild(makePill(c, c)));
    }
  }

  function setCategory(cat) {
    activeCategory = cat || "ALL";
    document.querySelectorAll(".cat-pill").forEach((p) => p.classList.toggle("active", p.dataset.category === activeCategory));
    document.querySelectorAll(".mind-item").forEach((m) => m.classList.toggle("active", m.dataset.mindCat === activeCategory));
    filterMenuCards();
  }

  function filterMenuCards() {
    const q = (document.getElementById("menuSearchInput")?.value || "").trim().toLowerCase();
    document.querySelectorAll("#menuGrid .menu-card").forEach((card) => {
      const catMatch = activeCategory === "ALL" || card.dataset.category === activeCategory;
      const textMatch = !q || (card.dataset.search || "").includes(q);
      card.style.display = catMatch && textMatch ? "" : "none";
    });
  }

  function buildControlWidget(itemType, slug, name, variant) {
    const k = itemKey(itemType, slug, variant.label);
    const inCart = cart.find((c) => itemKey(c.item_type, c.slug, c.variant) === k);
    if (inCart) {
      const stepper = el("div", { class: "qty-stepper" });
      const minus = el("button", { type: "button", text: "−", "aria-label": `Decrease ${name}` });
      minus.addEventListener("click", () => changeCartQty(k, -1));
      const qty = el("span", { text: String(inCart.quantity) });
      const plus = el("button", { type: "button", text: "+", "aria-label": `Increase ${name}` });
      plus.addEventListener("click", () => changeCartQty(k, 1));
      stepper.append(minus, qty, plus);
      return stepper;
    }
    const btn = el("button", { type: "button", class: "swiggy-add-btn", text: "ADD" });
    btn.addEventListener("click", () => {
      addToCart({
        item_type: itemType,
        slug,
        name,
        variant: variant.label,
        price: variant.price,
        quantity: 1,
      });
    });
    return btn;
  }

  function renderCombos() {
    const grid = document.getElementById("comboGrid");
    if (!grid) return;
    grid.innerHTML = "";
    const activeCombos = COMBO_OFFERS.filter((c) => !state.pausedComboSlugs.includes(c.slug));

    activeCombos.forEach((combo) => {
      let selected = combo.variants[0];
      const card = el("article", { class: "combo-card" });

      const media = el("div", { class: "card-media" }, [
        el("img", { src: combo.image, alt: combo.name, loading: "lazy" }),
        combo.badge ? el("span", { class: "badge-pill", text: combo.badge }) : null,
      ]);
      const saveBadge = el("span", {
        class: "badge-save",
        text: `SAVE ₹${selected.original_price - selected.price}`,
      });
      media.appendChild(saveBadge);

      const includesBox = el("div", { class: "combo-includes", text: selected.includes });
      const priceNow = el("span", { class: "price-now", text: `₹${selected.price}` });
      const priceOld = el("span", { class: "price-old", text: `₹${selected.original_price}` });
      const ctrlWrap = el("div");

      const refreshComboCard = () => {
        saveBadge.textContent = `SAVE ₹${Math.max(0, selected.original_price - selected.price)}`;
        includesBox.textContent = selected.includes;
        priceNow.textContent = `₹${selected.price}`;
        priceOld.textContent = `₹${selected.original_price}`;
        ctrlWrap.innerHTML = "";
        ctrlWrap.appendChild(buildControlWidget("combo", combo.slug, combo.name, selected));
      };

      const pillsWrap = el("div", { class: "variant-pills" });
      combo.variants.forEach((v, idx) => {
        const vb = el("button", {
          type: "button",
          class: `variant-btn ${idx === 0 ? "active" : ""}`,
          text: `${v.label} • ₹${v.price}`,
        });
        vb.addEventListener("click", () => {
          pillsWrap.querySelectorAll(".variant-btn").forEach((b) => b.classList.remove("active"));
          vb.classList.add("active");
          selected = v;
          refreshComboCard();
        });
        pillsWrap.appendChild(vb);
      });

      const body = el("div", { class: "card-body" }, [
        el("div", { class: "card-title-row" }, [
          el("span", { class: "veg-dot", title: "100% Vegetarian" }),
          el("h3", { text: combo.name }),
        ]),
        el("p", { class: "card-desc", text: combo.tagline }),
        includesBox,
        pillsWrap,
        el("div", { class: "card-footer" }, [
          el("div", { class: "price-block" }, [priceNow, priceOld]),
          ctrlWrap,
        ]),
      ]);

      card.append(media, body);
      refreshComboCard();
      grid.appendChild(card);
    });
  }

  function renderMenu() {
    const grid = document.getElementById("menuGrid");
    if (!grid) return;
    grid.innerHTML = "";
    const activeMenu = MENU_ITEMS.filter((m) => !state.pausedMenuSlugs.includes(m.slug));

    activeMenu.forEach((item) => {
      let selected = item.variants[0];
      const card = el("article", {
        class: "menu-card",
        "data-category": item.category,
        "data-search": `${item.name} ${item.category} ${item.description}`.toLowerCase(),
      });

      const priceNow = el("span", { class: "price-now", text: `₹${selected.price}` });
      const floatCtrl = el("div", { class: "dish-add-float" });

      const refreshDishCard = () => {
        priceNow.textContent = `₹${selected.price}`;
        floatCtrl.innerHTML = "";
        floatCtrl.appendChild(buildControlWidget("menu", item.slug, item.name, selected));
      };

      const titleRow = el("div", { class: "card-title-row" }, [
        el("span", { class: "veg-dot", title: "100% Vegetarian" }),
        item.is_bestseller
          ? el("span", { class: "bestseller-tag", text: "★ Bestseller" })
          : item.badge
          ? el("span", { class: "bestseller-tag", style: "color:var(--muted);", text: item.badge })
          : null,
      ]);

      let variantNode;
      if (item.variants.length > 1) {
        variantNode = el("div", { class: "variant-pills" });
        item.variants.forEach((v, idx) => {
          const vb = el("button", {
            type: "button",
            class: `variant-btn ${idx === 0 ? "active" : ""}`,
            text: `${v.label} ₹${v.price}`,
          });
          vb.addEventListener("click", () => {
            variantNode.querySelectorAll(".variant-btn").forEach((b) => b.classList.remove("active"));
            vb.classList.add("active");
            selected = v;
            refreshDishCard();
          });
          variantNode.appendChild(vb);
        });
      } else {
        variantNode = el("div", {
          style: "font-size:0.74rem; color:var(--muted); font-weight:700;",
          text: selected.label,
        });
      }

      const dishInfo = el("div", { class: "dish-info" }, [
        titleRow,
        el("h3", { text: item.name }),
        el("div", { class: "price-block" }, priceNow),
        variantNode,
        el("p", { class: "card-desc", text: item.description }),
      ]);

      const thumbWrap = el("div", { class: "dish-thumb-wrap" }, [
        el("img", { src: item.image, alt: item.name, loading: "lazy" }),
        floatCtrl,
      ]);

      card.append(dishInfo, thumbWrap);
      refreshDishCard();
      grid.appendChild(card);
    });

    filterMenuCards();
  }

  // ---------------- Home Page QR Rendering ----------------
  function getQrUrlForTarget(target) {
    if (target === "swiggy") return state.settings.swiggy_url;
    if (target === "zomato") return state.settings.zomato_url;
    if (target === "toing") return state.settings.toing_url;
    if (window.location.protocol.startsWith("http")) {
      return window.location.href.split("#")[0] + "#catalogue";
    }
    return "https://abrewcafe.local/#catalogue";
  }

  function renderHomeQr() {
    const box = document.getElementById("homeQrBox");
    if (!box || !window.ABrewQR) return;
    box.innerHTML = window.ABrewQR.generateQrSvg(getQrUrlForTarget(currentQrTarget), "#282C3F", "#FFFFFF", 3);
  }

  // ---------------- Cart Logic ----------------
  function addToCart(entry) {
    const k = itemKey(entry.item_type, entry.slug, entry.variant);
    const existing = cart.find((c) => itemKey(c.item_type, c.slug, c.variant) === k);
    if (existing) {
      existing.quantity = Math.min(30, existing.quantity + (entry.quantity || 1));
    } else {
      cart.push({
        item_type: entry.item_type,
        slug: entry.slug,
        name: entry.name,
        variant: entry.variant,
        price: Number(entry.price),
        quantity: entry.quantity || 1,
      });
    }
    saveCart();
    renderAllCatalogAndCart();
  }

  function changeCartQty(key, delta) {
    const idx = cart.findIndex((c) => itemKey(c.item_type, c.slug, c.variant) === key);
    if (idx === -1) return;
    cart[idx].quantity += delta;
    if (cart[idx].quantity <= 0) cart.splice(idx, 1);
    saveCart();
    renderAllCatalogAndCart();
  }

  function renderCartDrawer() {
    const headerCount = document.getElementById("headerCartCount");
    const mobileBar = document.getElementById("mobileCartBar");
    const mobileSummary = document.getElementById("mobileCartSummary");
    const mobileHint = document.getElementById("mobileDeliveryHint");
    const listEl = document.getElementById("cartItemsList");
    const totalsBox = document.getElementById("cartTotalsBox");
    const checkoutSec = document.getElementById("checkoutSection");
    const meter = document.getElementById("freeDeliveryMeter");
    const meterText = document.getElementById("freeDeliveryText");
    const meterFill = document.getElementById("freeDeliveryFill");

    const totalQty = cart.reduce((a, c) => a + c.quantity, 0);
    const subtotal = cart.reduce((a, c) => a + c.price * c.quantity, 0);
    const freeUnlocked = subtotal > FREE_DELIVERY_THRESHOLD;
    const deliveryFee = calcDeliveryFee(subtotal);
    const grandTotal = subtotal + deliveryFee;

    if (headerCount) headerCount.textContent = String(totalQty);
    if (mobileBar && mobileSummary && mobileHint) {
      if (totalQty > 0) {
        mobileBar.classList.add("has-items");
        mobileSummary.textContent = `${totalQty} item${totalQty > 1 ? "s" : ""} | ₹${grandTotal}`;
        mobileHint.textContent = freeUnlocked
          ? `FREE Delivery unlocked (above ₹${FREE_DELIVERY_THRESHOLD})!`
          : `Add ₹${FREE_DELIVERY_THRESHOLD + 1 - subtotal} more for FREE Delivery`;
      } else {
        mobileBar.classList.remove("has-items");
      }
    }

    if (meter && meterText && meterFill) {
      const pct = Math.min(100, Math.round((subtotal / (FREE_DELIVERY_THRESHOLD + 1)) * 100));
      meterFill.style.width = `${pct}%`;
      if (subtotal === 0) {
        meter.classList.remove("unlocked");
        meterText.textContent = `Orders above ₹${FREE_DELIVERY_THRESHOLD} get FREE Delivery (no delivery charge)!`;
      } else if (freeUnlocked) {
        meter.classList.add("unlocked");
        meterText.textContent = `FREE Delivery unlocked! Your order is above ₹${FREE_DELIVERY_THRESHOLD} (₹0 delivery charge).`;
      } else {
        meter.classList.remove("unlocked");
        meterText.textContent = `Add ₹${FREE_DELIVERY_THRESHOLD + 1 - subtotal} more to unlock FREE Delivery (above ₹${FREE_DELIVERY_THRESHOLD})!`;
      }
    }

    if (!listEl) return;
    listEl.innerHTML = "";
    if (cart.length === 0) {
      listEl.appendChild(
        el("div", {
          style: "text-align:center; padding:1.5rem 0.5rem; color:var(--muted);",
          text: "Your cart is empty. Add burgers, combos, momos, chaap, or shakes!",
        })
      );
      if (totalsBox) totalsBox.hidden = true;
      if (checkoutSec) checkoutSec.hidden = true;
      return;
    }

    cart.forEach((c) => {
      const k = itemKey(c.item_type, c.slug, c.variant);
      const stepper = el("div", { class: "qty-stepper" });
      const minus = el("button", { type: "button", text: "−" });
      minus.addEventListener("click", () => changeCartQty(k, -1));
      const qtySpan = el("span", { text: String(c.quantity) });
      const plus = el("button", { type: "button", text: "+" });
      plus.addEventListener("click", () => changeCartQty(k, 1));
      stepper.append(minus, qtySpan, plus);

      listEl.appendChild(
        el("div", { class: "cart-line" }, [
          el("div", { class: "cart-line-info" }, [
            el("strong", { text: c.name }),
            el("small", { text: `${c.variant} • ₹${c.price} × ${c.quantity} = ₹${c.price * c.quantity}` }),
          ]),
          stepper,
        ])
      );
    });

    if (totalsBox) {
      totalsBox.hidden = false;
      document.getElementById("cartSubtotal").textContent = `₹${subtotal}`;
      document.getElementById("cartDeliveryFee").textContent = deliveryFee === 0 ? "FREE (₹0)" : `₹${deliveryFee}`;
      document.getElementById("cartGrandTotal").textContent = `₹${grandTotal}`;
    }
    if (checkoutSec) {
      checkoutSec.hidden = false;
      const u = currentUser();
      if (u) {
        const nameEl = document.getElementById("custName");
        const phoneEl = document.getElementById("custPhone");
        const addrEl = document.getElementById("custAddress");
        if (nameEl && !nameEl.value) nameEl.value = u.name;
        if (phoneEl && !phoneEl.value) phoneEl.value = u.phone;
        if (addrEl && !addrEl.value && u.defaultAddress) addrEl.value = u.defaultAddress;
      }
    }
  }

  function renderAllCatalogAndCart() {
    renderCombos();
    renderMenu();
    renderCartDrawer();
  }

  // ---------------- Checkout & Thank You Screen ----------------
  function placeDirectOrder(e) {
    e.preventDefault();
    const errBox = document.getElementById("checkoutError");
    errBox.hidden = true;

    const customerName = sanitizeText(document.getElementById("custName").value, 80);
    const phone = sanitizeText(document.getElementById("custPhone").value, 20);
    const zone = sanitizeText(document.getElementById("custZone").value, 80);
    const address = sanitizeText(document.getElementById("custAddress").value, 320);
    const slot = sanitizeText(document.getElementById("custSlot").value, 60) || "ASAP (25-35 mins)";
    const note = sanitizeText(document.getElementById("custNote").value, 220);

    const showErr = (msg) => {
      errBox.textContent = msg;
      errBox.hidden = false;
    };

    if (cart.length === 0) return showErr("Your cart is empty.");
    if (customerName.length < 2) return showErr("Please enter a valid name.");
    if (!isValidPhone(phone)) return showErr("Please enter a valid 8-15 digit phone number.");
    if (address.length < 8) return showErr("Please enter a complete delivery address.");

    // Verify prices against official catalog (tamper protection)
    const verifiedItems = [];
    let subtotal = 0;
    for (const entry of cart) {
      const src =
        entry.item_type === "combo"
          ? COMBO_OFFERS.find((c) => c.slug === entry.slug)
          : MENU_ITEMS.find((m) => m.slug === entry.slug);
      if (!src) return showErr(`Item '${entry.name}' is unavailable.`);
      const matched = src.variants.find((v) => v.label === entry.variant);
      if (!matched) return showErr(`Invalid variant for ${src.name}.`);
      const qty = Math.max(1, Math.min(30, Number(entry.quantity) || 1));
      const lineTotal = matched.price * qty;
      subtotal += lineTotal;
      verifiedItems.push({
        item_type: entry.item_type,
        slug: src.slug,
        name: src.name,
        variant: matched.label,
        unitPrice: matched.price,
        quantity: qty,
        lineTotal,
      });
    }

    const deliveryFee = calcDeliveryFee(subtotal);
    const totalAmount = subtotal + deliveryFee;
    const now = new Date();
    const ymd = now.toISOString().slice(2, 10).replace(/-/g, "");
    const orderNumber = `ABC-${ymd}-${state.nextOrderSeq++}`;
    const orderDate = now.toISOString().slice(0, 10);
    const orderTime = now.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

    const u = currentUser();
    const newOrder = {
      id: Date.now(),
      orderNumber,
      userId: u ? u.id : null,
      customerName,
      phone,
      deliveryZone: zone,
      deliveryAddress: address,
      deliverySlot: slot,
      note,
      items: verifiedItems,
      subtotal,
      deliveryFee,
      totalAmount,
      status: "New",
      orderDate,
      orderTime,
    };

    state.orders.unshift(newOrder);
    if (u && !u.defaultAddress) u.defaultAddress = address;
    logAudit("ORDER_PLACED", customerName, `${orderNumber} • ₹${totalAmount}`);
    saveState();

    cart = [];
    saveCart();
    renderAllCatalogAndCart();
    closeCartDrawer();

    lastOrderNumber = orderNumber;
    switchView("thankyou");
  }

  function renderThankYou(orderNumber) {
    const card = document.getElementById("thankYouCard");
    if (!card) return;
    card.innerHTML = "";
    const order = state.orders.find((o) => o.orderNumber === orderNumber);
    if (!order) {
      card.appendChild(el("p", { text: "Order not found." }));
      return;
    }

    const header = el("div", { style: "display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.75rem; margin-bottom:1rem;" }, [
      el("div", {}, [
        el("span", { class: "status-badge status-New", text: `Status: ${order.status}` }),
        el("h1", { style: "margin-top:0.45rem;", text: "Thank You! Order Received" }),
      ]),
      el("div", { style: "text-align:right;" }, [
        el("div", { style: "font-size:0.74rem; color:var(--muted); font-weight:800;", text: "ORDER NUMBER" }),
        el("strong", { style: "font-size:1.4rem; color:var(--swiggy-orange);", text: order.orderNumber }),
      ]),
    ]);

    const infoGrid = el("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(210px, 1fr)); gap:1rem; background:var(--bg); padding:1rem; border-radius:12px; margin:1rem 0;" }, [
      el("div", {}, [
        el("div", { style: "font-size:0.74rem; color:var(--muted); font-weight:800;", text: "CUSTOMER" }),
        el("strong", { text: order.customerName }),
        el("div", { text: order.phone }),
      ]),
      el("div", {}, [
        el("div", { style: "font-size:0.74rem; color:var(--muted); font-weight:800;", text: "DELIVERY ADDRESS" }),
        el("strong", { text: order.deliveryZone }),
        el("div", { text: order.deliveryAddress }),
      ]),
      el("div", {}, [
        el("div", { style: "font-size:0.74rem; color:var(--muted); font-weight:800;", text: "DATE, TIME & SLOT" }),
        el("strong", { text: `${order.orderDate} • ${order.orderTime}` }),
        el("div", { text: `${order.deliverySlot}${order.note ? " • Note: " + order.note : ""}` }),
      ]),
    ]);

    const tbody = el("tbody");
    order.items.forEach((it) => {
      tbody.appendChild(
        el("tr", {}, [
          el("td", {}, el("strong", { text: it.name })),
          el("td", { text: it.variant }),
          el("td", { text: String(it.quantity) }),
          el("td", { text: `₹${it.lineTotal}` }),
        ])
      );
    });

    const tableWrap = el("div", { class: "orders-table-wrap" }, [
      el("table", { class: "orders-table" }, [
        el("thead", {}, el("tr", {}, [el("th", { text: "Item" }), el("th", { text: "Variant" }), el("th", { text: "Qty" }), el("th", { text: "Price" })])),
        tbody,
      ]),
    ]);

    const totals = el("div", { class: "totals-box", style: "margin-top:1rem;" }, [
      el("div", { class: "totals-row" }, [el("span", { text: "Item Total" }), el("strong", { text: `₹${order.subtotal}` })]),
      el("div", { class: "totals-row" }, [
        el("span", { text: "Delivery Charge" }),
        el("strong", { text: order.deliveryFee === 0 ? `FREE (Above ₹${FREE_DELIVERY_THRESHOLD})` : `₹${order.deliveryFee}` }),
      ]),
      el("div", { class: "totals-row grand" }, [el("span", { text: "Total Payable on Delivery" }), el("span", { text: `₹${order.totalAmount}` })]),
    ]);

    const actions = el("div", { style: "display:flex; flex-wrap:wrap; gap:0.75rem; margin-top:1.25rem;" });
    const trackBtn = el("button", { type: "button", class: "btn btn-primary", text: "Track in User Panel →" });
    trackBtn.addEventListener("click", () => {
      document.getElementById("lookupOrderInput").value = order.orderNumber;
      switchView("user");
      runOrderLookup();
    });
    const backBtn = el("button", { type: "button", class: "btn btn-outline", text: "Back to Menu" });
    backBtn.addEventListener("click", () => switchView("store"));
    actions.append(trackBtn, backBtn);

    card.append(
      header,
      el("p", { style: "color:var(--muted);", text: "Saved permanently in browser storage across refreshes with status 'New'." }),
      infoGrid,
      el("h3", { style: "margin-bottom:0.6rem;", text: "Items to be Delivered" }),
      tableWrap,
      totals,
      actions
    );
  }

  // ---------------- User Panel ----------------
  function buildOrdersTable(orders, allowReorder = true) {
    if (!orders.length) {
      return el("p", { style: "color:var(--muted); margin:0;", text: "No orders found yet." });
    }
    const tbody = el("tbody");
    orders.forEach((o) => {
      const statusCls = o.status === "Out for Delivery" ? "Out" : o.status;
      const ul = el("ul", { style: "margin:0; padding-left:1rem;" });
      o.items.forEach((it) => {
        ul.appendChild(el("li", { text: `${it.quantity}x ${it.name} (${it.variant}) — ₹${it.lineTotal}` }));
      });
      const reorderBtn = el("button", { type: "button", class: "btn btn-outline btn-sm", text: "Reorder" });
      reorderBtn.addEventListener("click", () => {
        o.items.forEach((it) => {
          addToCart({
            item_type: it.item_type,
            slug: it.slug,
            name: it.name,
            variant: it.variant,
            price: it.unitPrice,
            quantity: it.quantity,
          });
        });
        openCartDrawer();
      });

      const tr = el("tr", {}, [
        el("td", {}, [
          el("strong", { text: o.orderNumber }),
          el("br"),
          el("small", { style: "color:var(--muted);", text: `${o.orderDate} • ${o.orderTime}` }),
          el("br"),
          el("small", { text: o.deliverySlot }),
        ]),
        el("td", {}, el("span", { class: `status-badge status-${statusCls}`, text: o.status })),
        el("td", {}, [
          el("strong", { text: o.deliveryZone }),
          el("br"),
          el("span", { text: o.deliveryAddress }),
          o.note ? el("div", { style: "color:var(--swiggy-orange-dark); font-size:0.78rem; font-weight:700;", text: `Note: ${o.note}` }) : null,
        ]),
        el("td", {}, ul),
        el("td", {}, [
          el("strong", { text: `₹${o.totalAmount}` }),
          el("br"),
          el("small", { style: "color:var(--muted);", text: o.deliveryFee === 0 ? "Free Delivery" : `incl. ₹${o.deliveryFee} delivery` }),
        ]),
        allowReorder ? el("td", {}, reorderBtn) : null,
      ]);
      tbody.appendChild(tr);
    });

    return el("div", { class: "orders-table-wrap" }, [
      el("table", { class: "orders-table" }, [
        el("thead", {}, el("tr", {}, [
          el("th", { text: "Order & Time" }),
          el("th", { text: "Status" }),
          el("th", { text: "Delivery Address" }),
          el("th", { text: "Items to be Delivered" }),
          el("th", { text: "Total" }),
          allowReorder ? el("th", { text: "Action" }) : null,
        ])),
        tbody,
      ]),
    ]);
  }

  function runOrderLookup(showAll = false) {
    const resBox = document.getElementById("userLookupResults");
    if (!resBox) return;
    resBox.innerHTML = "";

    const qOrder = sanitizeText(document.getElementById("lookupOrderInput")?.value, 30).toUpperCase();
    const qPhone = sanitizeText(document.getElementById("lookupPhoneInput")?.value, 20).replace(/\D/g, "");

    let matches = state.orders;
    if (!showAll) {
      if (!qOrder && qPhone.length < 6) {
        resBox.appendChild(el("p", { style: "color:var(--muted);", text: "Enter an Order Number or at least 6 digits of your Phone Number." }));
        return;
      }
      matches = state.orders.filter((o) => {
        const ordOk = !qOrder || o.orderNumber.toUpperCase() === qOrder;
        const phoneDigits = o.phone.replace(/\D/g, "");
        const phOk = !qPhone || phoneDigits.includes(qPhone);
        return ordOk && phOk;
      });
    }
    resBox.appendChild(el("h4", { style: "margin-bottom:0.6rem;", text: `Found ${matches.length} Order(s)` }));
    resBox.appendChild(buildOrdersTable(matches, true));
  }

  function renderUserPanel() {
    const authPanel = document.getElementById("userAuthPanel");
    if (!authPanel) return;
    authPanel.innerHTML = "";
    const u = currentUser();

    if (u) {
      const signOutBtn = el("button", { type: "button", class: "btn btn-outline btn-sm", text: "Sign Out" });
      signOutBtn.addEventListener("click", () => {
        logAudit("USER_LOGOUT", u.email, "Customer signed out");
        state.currentUserId = null;
        saveState();
        renderUserPanel();
      });

      const uDigits = u.phone.replace(/\D/g, "").slice(-10);
      const userOrders = state.orders.filter(
        (o) => o.userId === u.id || (uDigits && o.phone.replace(/\D/g, "").endsWith(uDigits))
      );

      authPanel.append(
        el("div", { style: "display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.75rem; margin-bottom:1rem;" }, [
          el("div", {}, [
            el("h3", { text: `Welcome, ${u.name}` }),
            el("small", { style: "color:var(--muted);", text: `${u.email} • ${u.phone}` }),
          ]),
          signOutBtn,
        ]),
        el("h4", { style: "margin-bottom:0.6rem;", text: `Your Account Orders (${userOrders.length})` }),
        buildOrdersTable(userOrders, true)
      );
      return;
    }

    // Dual Sign In / Register cards
    const errBox = el("div", { class: "flash-error", hidden: true });
    const loginForm = el("form", { class: "form-grid" }, [
      el("h3", { text: "Customer Sign In" }),
      el("div", { class: "field" }, [el("label", { text: "Email" }), el("input", { id: "uLoginEmail", type: "email", required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Passphrase" }), el("input", { id: "uLoginPw", type: "password", required: true })]),
      el("button", { type: "submit", class: "btn btn-primary", text: "Sign In" }),
    ]);

    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      const email = sanitizeText(document.getElementById("uLoginEmail").value, 120).toLowerCase();
      const pw = document.getElementById("uLoginPw").value;

      if (isHttpOrigin()) {
        try {
          const resp = await fetch("/api/users/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password: pw }),
          });
          const data = await resp.json();
          if (resp.ok && data.user) {
            let localMatch = state.users.find((x) => x.email === email);
            if (!localMatch) {
              localMatch = { ...data.user, salt: "", pwHash: "" };
              state.users.push(localMatch);
            }
            state.currentUserId = localMatch.id;
            logAudit("USER_LOGIN", email, "Customer signed in (JSON store)");
            saveState();
            renderUserPanel();
            return;
          } else {
            errBox.textContent = data.error || "Invalid email or passphrase.";
            errBox.hidden = false;
            return;
          }
        } catch {
          // Fall back to localStorage below if offline
        }
      }

      const found = state.users.find((x) => x.email === email);
      if (!found || !found.salt || !constantTimeEq(iterHash(pw, found.salt), found.pwHash)) {
        errBox.textContent = "Invalid email or passphrase.";
        errBox.hidden = false;
        return;
      }
      state.currentUserId = found.id;
      logAudit("USER_LOGIN", email, "Customer signed in");
      saveState();
      renderUserPanel();
    });

    const regForm = el("form", { class: "form-grid" }, [
      el("h3", { text: "Create Customer Account" }),
      el("div", { class: "field" }, [el("label", { text: "Full Name *" }), el("input", { id: "uRegName", type: "text", required: true, minLength: 2 })]),
      el("div", { class: "field" }, [el("label", { text: "Phone *" }), el("input", { id: "uRegPhone", type: "tel", required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Email *" }), el("input", { id: "uRegEmail", type: "email", required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Default Address" }), el("input", { id: "uRegAddr", type: "text" })]),
      el("div", { class: "field" }, [el("label", { text: "Passphrase (min 8 chars) *" }), el("input", { id: "uRegPw", type: "password", required: true, minLength: 8 })]),
      el("button", { type: "submit", class: "btn btn-forest", text: "Create Account" }),
    ]);

    regForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      errBox.hidden = true;
      const name = sanitizeText(document.getElementById("uRegName").value, 80);
      const phone = sanitizeText(document.getElementById("uRegPhone").value, 20);
      const email = sanitizeText(document.getElementById("uRegEmail").value, 120).toLowerCase();
      const addr = sanitizeText(document.getElementById("uRegAddr").value, 260);
      const pw = document.getElementById("uRegPw").value;

      if (!isValidPhone(phone)) {
        errBox.textContent = "Please enter a valid phone number.";
        errBox.hidden = false;
        return;
      }
      if (pw.length < 8) {
        errBox.textContent = "Passphrase must be at least 8 characters.";
        errBox.hidden = false;
        return;
      }

      if (isHttpOrigin()) {
        try {
          const resp = await fetch("/api/users/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name, phone, email, defaultAddress: addr, password: pw }),
          });
          const data = await resp.json();
          if (!resp.ok) {
            errBox.textContent = data.error || "Could not register account.";
            errBox.hidden = false;
            return;
          }
          const savedUser = data.user;
          state.users = state.users.filter((x) => x.email !== email);
          state.users.push(savedUser);
          state.currentUserId = savedUser.id;
          serverUsersCache = null;
          logAudit("USER_REGISTER", email, "Saved to data/registered_users.json");
          saveState();
          renderUserPanel();
          return;
        } catch {
          // Fall back to localStorage if server unreachable
        }
      }

      if (state.users.some((x) => x.email === email)) {
        errBox.textContent = "Email already registered.";
        errBox.hidden = false;
        return;
      }
      const salt = randomHex(12);
      const nowStr = new Date().toISOString().slice(0, 10);
      const newUser = {
        id: Date.now(),
        name,
        phone,
        email,
        defaultAddress: addr,
        salt,
        pwHash: iterHash(pw, salt),
        registeredAt: nowStr,
      };
      state.users.push(newUser);
      state.currentUserId = newUser.id;
      logAudit("USER_REGISTER", email, "Customer account created");
      saveState();
      renderUserPanel();
    });

    authPanel.append(
      errBox,
      el("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(270px, 1fr)); gap:1.5rem; margin-top:0.5rem;" }, [
        loginForm,
        regForm,
      ])
    );
  }

  // ---------------- Owner Admin Panel (Highly Encrypted Credentials + List View) ----------------
  function renderAdminPanel() {
    const root = document.getElementById("adminRoot");
    if (!root) return;
    root.innerHTML = "";

    // 1. Admin Sign-In Gate (10,000-round Salted SHA-256 + Rate Limited)
    if (!isAdminAuthenticated()) {
      const err = el("div", { class: "flash-error", hidden: true });
      const form = el("form", { class: "form-grid", style: "margin-top:0.85rem;" }, [
        el("div", { class: "field" }, [el("label", { text: "Admin Username / Email" }), el("input", { id: "adLoginEmail", type: "email", required: true, autocomplete: "username" })]),
        el("div", { class: "field" }, [el("label", { text: "Admin Password" }), el("input", { id: "adLoginPw", type: "password", required: true, autocomplete: "current-password" })]),
        err,
        el("button", { type: "submit", class: "btn btn-primary", text: "Sign In to Admin Panel" }),
      ]);

      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        err.hidden = true;
        const nowMs = Date.now();
        if (state.adminLockUntil > nowMs) {
          const secs = Math.ceil((state.adminLockUntil - nowMs) / 1000);
          err.textContent = `Security lockout active. Try again in ${secs}s.`;
          err.hidden = false;
          return;
        }
        const email = sanitizeText(document.getElementById("adLoginEmail").value, 120).toLowerCase();
        const pw = document.getElementById("adLoginPw").value;
        const cred = getActiveAdminCred();
        const uOk = constantTimeEq(iterHash(email, cred.salt), cred.userHash);
        const pOk = constantTimeEq(iterHash(pw, cred.salt), cred.passHash);

        if (uOk && pOk) {
          if (isHttpOrigin()) {
            try {
              await fetch("/api/admin/login", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ email, password: pw }),
              });
              const ur = await fetch("/api/users");
              if (ur.ok) {
                const udata = await ur.json();
                serverUsersCache = Array.isArray(udata.users) ? udata.users : [];
              }
            } catch {
              // ignore if offline
            }
          }
          const token = randomHex(24);
          state.adminActiveToken = token;
          state.adminSessionToken = token;
          state.adminFailedAttempts = 0;
          state.adminLockUntil = 0;
          logAudit("ADMIN_LOGIN", "Owner (Verified)", "Authenticated via 10,000-round salted SHA-256");
          saveState();
          renderAdminPanel();
        } else {
          state.adminFailedAttempts = (state.adminFailedAttempts || 0) + 1;
          if (state.adminFailedAttempts >= 5) {
            state.adminLockUntil = Date.now() + 60 * 1000;
            state.adminFailedAttempts = 0;
          }
          logAudit("ADMIN_LOGIN_FAILED", "Unverified Attempt", "Invalid credentials");
          saveState();
          err.textContent = "Invalid admin credentials.";
          err.hidden = false;
        }
      });

      root.appendChild(
        el("div", { class: "panel-card", style: "max-width:460px; margin:0 auto;" }, [
          el("div", { class: "section-eyebrow", text: "Protected Owner Portal" }),
          el("h1", { style: "margin-bottom:0.4rem;", text: "Admin Panel Sign In" }),
          el("p", { style: "font-size:0.84rem; color:var(--muted);", text: "Protected with 10,000-round salted SHA-256 digests, zero plaintext credential disclosure, brute-force lockout, and audit logging." }),
          form,
        ])
      );
      return;
    }

    // 2. Authenticated Owner Dashboard
    const orders = state.orders;
    const totalOrders = orders.length;
    const newOrders = orders.filter((o) => o.status === "New").length;
    const activeOrders = orders.filter((o) => o.status === "Preparing" || o.status === "Out for Delivery").length;
    const deliveredOrders = orders.filter((o) => o.status === "Delivered").length;
    const freeOrders = orders.filter((o) => o.deliveryFee === 0 && o.status !== "Cancelled").length;
    const revenue = orders.filter((o) => o.status !== "Cancelled").reduce((a, o) => a + o.totalAmount, 0);

    const exportBtn = el("button", { type: "button", class: "btn btn-primary btn-sm", text: "Export Orders CSV" });
    exportBtn.addEventListener("click", exportOrdersCsv);
    const lockBtn = el("button", { type: "button", class: "btn btn-outline btn-sm", text: "Lock Admin Session" });
    lockBtn.addEventListener("click", async () => {
      if (isHttpOrigin()) {
        try {
          await fetch("/api/admin/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        } catch {
          // ignore
        }
      }
      serverUsersCache = null;
      logAudit("ADMIN_LOCKED", "Owner (Verified)", "Owner locked admin session");
      state.adminSessionToken = null;
      saveState();
      renderAdminPanel();
    });

    // Fetch latest registered users from data/registered_users.json if not cached
    if (isHttpOrigin() && serverUsersCache === null) {
      fetch("/api/users")
        .then((r) => (r.ok ? r.json() : null))
        .then((d) => {
          if (d && Array.isArray(d.users)) {
            serverUsersCache = d.users;
            renderAdminPanel();
          } else {
            serverUsersCache = [];
          }
        })
        .catch(() => {
          serverUsersCache = [];
        });
    }

    // Merge JSON file users + any offline-created local users
    const mergedUsersMap = new Map();
    (serverUsersCache || []).forEach((u) => mergedUsersMap.set(u.email, u));
    state.users.forEach((u) => {
      if (!mergedUsersMap.has(u.email)) mergedUsersMap.set(u.email, u);
    });
    const allRegisteredUsers = Array.from(mergedUsersMap.values());

    const header = el("div", { class: "section-header" }, [
      el("div", {}, [
        el("div", { class: "section-eyebrow", text: "A Brew Cafe Owner Console" }),
        el("h1", { class: "section-title", text: "Admin Panel — Delivery Address & Items List View" }),
      ]),
      el("div", { style: "display:flex; gap:0.5rem; flex-wrap:wrap;" }, [exportBtn, lockBtn]),
    ]);

    const kpis = el("div", { class: "stats-grid" }, [
      el("div", { class: "stat-card" }, [el("span", { text: "Total Saved Orders" }), el("strong", { text: String(totalOrders) })]),
      el("div", { class: "stat-card" }, [el("span", { text: "New Orders (Action Needed)" }), el("strong", { style: "color:var(--swiggy-orange);", text: String(newOrders) })]),
      el("div", { class: "stat-card" }, [el("span", { text: "Preparing / Out for Delivery" }), el("strong", { text: String(activeOrders) })]),
      el("div", { class: "stat-card" }, [el("span", { text: "Delivered" }), el("strong", { style: "color:var(--veg-green);", text: String(deliveredOrders) })]),
      el("div", { class: "stat-card" }, [el("span", { text: "Free Delivery (>₹300)" }), el("strong", { text: String(freeOrders) })]),
      el("div", { class: "stat-card" }, [el("span", { text: "Total Order Value" }), el("strong", { text: `₹${revenue}` })]),
    ]);

    // Filter Bar + Live Order List View
    const statusSelect = el("select", { style: "padding:0.45rem 0.7rem; border-radius:10px; border:1.5px solid var(--border);" });
    statusSelect.appendChild(el("option", { value: "", text: "All Statuses" }));
    VALID_STATUSES.forEach((st) => statusSelect.appendChild(el("option", { value: st, text: st, selected: adminFilterStatus === st })));
    statusSelect.addEventListener("change", () => {
      adminFilterStatus = statusSelect.value;
      renderAdminPanel();
    });

    const searchInput = el("input", {
      type: "search",
      value: adminSearchQuery,
      placeholder: "Search name, phone, address, order #",
      style: "padding:0.45rem 0.8rem; border-radius:10px; border:1.5px solid var(--border); min-width:220px;",
    });
    searchInput.addEventListener("input", () => {
      adminSearchQuery = searchInput.value;
      renderAdminOrderRows();
    });

    const ordersContainer = el("div");
    function renderAdminOrderRows() {
      ordersContainer.innerHTML = "";
      const q = adminSearchQuery.trim().toLowerCase();
      const filtered = state.orders.filter((o) => {
        const stOk = !adminFilterStatus || o.status === adminFilterStatus;
        const qOk =
          !q ||
          o.orderNumber.toLowerCase().includes(q) ||
          o.customerName.toLowerCase().includes(q) ||
          o.phone.toLowerCase().includes(q) ||
          o.deliveryAddress.toLowerCase().includes(q);
        return stOk && qOk;
      });

      if (!filtered.length) {
        ordersContainer.appendChild(el("p", { style: "color:var(--muted); margin:0;", text: "No orders match this filter yet." }));
        return;
      }

      const tbody = el("tbody");
      filtered.forEach((o) => {
        const statusCls = o.status === "Out for Delivery" ? "Out" : o.status;
        const itemsUl = el("ul", { style: "margin:0; padding-left:1rem;" });
        o.items.forEach((it) => {
          itemsUl.appendChild(el("li", { text: `${it.quantity}x ${it.name} (${it.variant}) — ₹${it.lineTotal}` }));
        });

        const stDrop = el("select", { style: "padding:0.32rem 0.5rem; border-radius:8px; border:1px solid var(--border); font-size:0.8rem;" });
        VALID_STATUSES.forEach((st) => stDrop.appendChild(el("option", { value: st, text: st, selected: o.status === st })));
        const saveStBtn = el("button", { type: "button", class: "btn btn-forest btn-sm", text: "Save" });
        saveStBtn.addEventListener("click", () => {
          o.status = stDrop.value;
          logAudit("ORDER_STATUS_UPDATED", "Owner (Verified)", `${o.orderNumber} -> ${o.status}`);
          saveState();
          renderAdminPanel();
        });

        tbody.appendChild(
          el("tr", {}, [
            el("td", {}, [
              el("strong", { text: o.orderNumber }),
              el("br"),
              el("small", { style: "color:var(--muted);", text: `${o.orderDate} • ${o.orderTime}` }),
              el("br"),
              el("small", { text: o.deliverySlot }),
            ]),
            el("td", {}, [el("strong", { text: o.customerName }), el("br"), el("span", { text: o.phone })]),
            el("td", { style: "min-width:220px;" }, [
              el("span", { style: "display:inline-block; background:var(--bg); padding:0.15rem 0.5rem; border-radius:6px; font-size:0.74rem; font-weight:700; margin-bottom:0.25rem;", text: o.deliveryZone }),
              el("br"),
              el("strong", { text: o.deliveryAddress }),
              o.note ? el("div", { style: "margin-top:0.25rem; font-size:0.78rem; color:var(--swiggy-orange-dark); font-weight:700;", text: `Note: ${o.note}` }) : null,
            ]),
            el("td", { style: "min-width:240px;" }, itemsUl),
            el("td", {}, [
              el("div", { text: `Sub: ₹${o.subtotal}` }),
              el("div", { text: o.deliveryFee === 0 ? "Del: FREE" : `Del: ₹${o.deliveryFee}` }),
              el("strong", { style: "font-size:1rem;", text: `₹${o.totalAmount}` }),
            ]),
            el("td", {}, [
              el("div", { style: "margin-bottom:0.4rem;" }, el("span", { class: `status-badge status-${statusCls}`, text: o.status })),
              el("div", { style: "display:flex; gap:0.35rem; flex-wrap:wrap;" }, [stDrop, saveStBtn]),
            ]),
          ])
        );
      });

      ordersContainer.appendChild(
        el("div", { class: "orders-table-wrap" }, [
          el("table", { class: "orders-table" }, [
            el("thead", {}, el("tr", {}, [
              el("th", { text: "Order / Date & Time" }),
              el("th", { text: "Customer" }),
              el("th", { text: "Delivery Address (To Deliver)" }),
              el("th", { text: "Items to be Delivered" }),
              el("th", { text: "Billing" }),
              el("th", { text: "Status & Update" }),
            ])),
            tbody,
          ]),
        ])
      );
    }
    renderAdminOrderRows();

    const listCard = el("div", { class: "panel-card", style: "margin-bottom:1.4rem;" }, [
      el("div", { style: "display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.75rem; margin-bottom:1rem;" }, [
        el("div", {}, [
          el("h2", { text: "Live Order List View" }),
          el("p", { style: "margin:0; font-size:0.85rem; color:var(--muted);", text: "Full delivery address, items to be delivered, date/time, and instant status updates." }),
        ]),
        el("div", { style: "display:flex; gap:0.5rem; flex-wrap:wrap;" }, [statusSelect, searchInput]),
      ]),
      ordersContainer,
    ]);

    // Menu & Combo Toggles
    const comboRows = el("tbody");
    COMBO_OFFERS.forEach((c) => {
      const paused = state.pausedComboSlugs.includes(c.slug);
      const toggleBtn = el("button", { type: "button", class: "btn btn-outline btn-sm", text: paused ? "Enable" : "Pause" });
      toggleBtn.addEventListener("click", () => {
        if (paused) state.pausedComboSlugs = state.pausedComboSlugs.filter((s) => s !== c.slug);
        else state.pausedComboSlugs.push(c.slug);
        logAudit("COMBO_TOGGLE", "Owner (Verified)", `${c.name} paused=${!paused}`);
        saveState();
        renderAllCatalogAndCart();
        renderAdminPanel();
      });
      comboRows.appendChild(
        el("tr", {}, [
          el("td", {}, el("strong", { text: c.name })),
          el("td", {}, el("span", { class: `status-badge ${paused ? "status-Cancelled" : "status-Delivered"}`, text: paused ? "Paused" : "Active" })),
          el("td", {}, toggleBtn),
        ])
      );
    });

    const menuRows = el("tbody");
    MENU_ITEMS.forEach((m) => {
      const paused = state.pausedMenuSlugs.includes(m.slug);
      const toggleBtn = el("button", { type: "button", class: "btn btn-outline btn-sm", text: paused ? "Enable" : "Pause" });
      toggleBtn.addEventListener("click", () => {
        if (paused) state.pausedMenuSlugs = state.pausedMenuSlugs.filter((s) => s !== m.slug);
        else state.pausedMenuSlugs.push(m.slug);
        logAudit("MENU_TOGGLE", "Owner (Verified)", `${m.name} paused=${!paused}`);
        saveState();
        renderMindRailAndPills();
        renderAllCatalogAndCart();
        renderAdminPanel();
      });
      menuRows.appendChild(
        el("tr", {}, [
          el("td", { text: m.category }),
          el("td", {}, el("strong", { text: m.name })),
          el("td", {}, el("span", { class: `status-badge ${paused ? "status-Cancelled" : "status-Delivered"}`, text: paused ? "Paused" : "Active" })),
          el("td", {}, toggleBtn),
        ])
      );
    });

    const managerCard = el("div", { class: "panel-card", style: "margin-bottom:1.4rem;" }, [
      el("h2", { style: "margin-bottom:0.75rem;", text: "Menu & Special Combo Availability" }),
      el("h4", { style: "margin-bottom:0.4rem;", text: `Special Combos (${COMBO_OFFERS.length})` }),
      el("div", { class: "orders-table-wrap", style: "margin-bottom:1rem;" }, [
        el("table", { class: "orders-table" }, [
          el("thead", {}, el("tr", {}, [el("th", { text: "Combo" }), el("th", { text: "Status" }), el("th", { text: "Action" })])),
          comboRows,
        ]),
      ]),
      el("h4", { style: "margin-bottom:0.4rem;", text: `Menu Items (${MENU_ITEMS.length})` }),
      el("div", { class: "orders-table-wrap", style: "max-height:300px; overflow-y:auto;" }, [
        el("table", { class: "orders-table" }, [
          el("thead", {}, el("tr", {}, [el("th", { text: "Category" }), el("th", { text: "Item" }), el("th", { text: "Status" }), el("th", { text: "Action" })])),
          menuRows,
        ]),
      ]),
    ]);

    // Settings & Audit Log
    const setMsg = el("div", { class: "flash-success", hidden: true });
    const settingsForm = el("form", { class: "form-grid" }, [
      el("h2", { text: "Swiggy, Zomato, Toing & Store Links" }),
      el("div", { class: "field" }, [el("label", { text: "Swiggy URL" }), el("input", { id: "sSwiggy", type: "url", value: state.settings.swiggy_url, required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Zomato URL" }), el("input", { id: "sZomato", type: "url", value: state.settings.zomato_url, required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Toing URL" }), el("input", { id: "sToing", type: "url", value: state.settings.toing_url, required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Cafe Address" }), el("input", { id: "sAddr", type: "text", value: state.settings.cafe_address, required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Cafe Phone" }), el("input", { id: "sPhone", type: "text", value: state.settings.cafe_phone, required: true })]),
      el("div", { class: "field" }, [el("label", { text: "Cafe Hours" }), el("input", { id: "sHours", type: "text", value: state.settings.cafe_hours, required: true })]),
      setMsg,
      el("button", { type: "submit", class: "btn btn-primary", text: "Save Store Settings" }),
    ]);
    settingsForm.addEventListener("submit", (e) => {
      e.preventDefault();
      state.settings.swiggy_url = sanitizeText(document.getElementById("sSwiggy").value, 240);
      state.settings.zomato_url = sanitizeText(document.getElementById("sZomato").value, 240);
      state.settings.toing_url = sanitizeText(document.getElementById("sToing").value, 240);
      state.settings.cafe_address = sanitizeText(document.getElementById("sAddr").value, 200);
      state.settings.cafe_phone = sanitizeText(document.getElementById("sPhone").value, 40);
      state.settings.cafe_hours = sanitizeText(document.getElementById("sHours").value, 100);
      logAudit("SETTINGS_UPDATED", "Owner (Verified)", "Store URLs & info updated");
      saveState();
      populateZonesAndSettings();
      renderHomeQr();
      setMsg.textContent = "Store links and settings saved!";
      setMsg.hidden = false;
    });

    const auditRows = el("tbody");
    state.auditLogs.slice(0, 25).forEach((l) => {
      auditRows.appendChild(
        el("tr", {}, [
          el("td", { text: l.createdAt }),
          el("td", {}, el("strong", { text: l.eventType })),
          el("td", { text: l.actor }),
          el("td", { text: l.details }),
        ])
      );
    });

    const securityCard = el("div", { class: "panel-card" }, [
      el("h2", { style: "margin-bottom:0.5rem;", text: "Security Audit Log" }),
      el("div", { style: "background:var(--veg-soft); border:1px solid #a7f3d0; color:#0f6845; padding:0.65rem 0.85rem; border-radius:10px; font-size:0.8rem; margin-bottom:0.85rem;", text: "Active Controls: 10,000-Round Salted SHA-256 Credentials • Zero Plaintext Disclosure • Brute-force 5-Attempt Lockout • Safe DOM Rendering (Zero XSS) • Price Verification." }),
      el("div", { class: "orders-table-wrap", style: "max-height:280px; overflow-y:auto;" }, [
        el("table", { class: "orders-table", style: "font-size:0.78rem;" }, [
          el("thead", {}, el("tr", {}, [el("th", { text: "Time" }), el("th", { text: "Event" }), el("th", { text: "Actor" }), el("th", { text: "Details" })])),
          auditRows,
        ]),
      ]),
    ]);

    // Registered Users (JSON File) Card
    const exportUsersBtn = el("button", { type: "button", class: "btn btn-outline btn-sm", text: "Download registered_users.json" });
    exportUsersBtn.addEventListener("click", () => {
      const safeUsers = allRegisteredUsers.map((u) => ({
        id: u.id,
        name: u.name,
        phone: u.phone,
        email: u.email,
        defaultAddress: u.defaultAddress || "",
        registeredAt: u.registeredAt || "",
      }));
      const blob = new Blob([JSON.stringify({ users: safeUsers }, null, 2)], { type: "application/json;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = el("a", { href: url, download: "registered_users.json" });
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    const usersTbody = el("tbody");
    allRegisteredUsers.forEach((u) => {
      const uDigits = String(u.phone || "").replace(/\D/g, "").slice(-10);
      const ordCount = state.orders.filter(
        (o) => o.userId === u.id || (uDigits && o.phone.replace(/\D/g, "").endsWith(uDigits))
      ).length;
      usersTbody.appendChild(
        el("tr", {}, [
          el("td", {}, [el("strong", { text: u.name }), el("br"), el("small", { style: "color:var(--muted);", text: `ID: ${u.id}` })]),
          el("td", { text: u.phone }),
          el("td", { text: u.email }),
          el("td", { text: u.defaultAddress || "—" }),
          el("td", { text: u.registeredAt || "Saved" }),
          el("td", {}, el("span", { class: "status-badge status-Delivered", text: `${ordCount} order(s)` })),
        ])
      );
    });

    const usersCard = el("div", { class: "panel-card", style: "margin-bottom:1.4rem;" }, [
      el("div", { style: "display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.75rem; align-items:center; margin-bottom:0.9rem;" }, [
        el("div", {}, [
          el("h2", { text: `Registered Users (${allRegisteredUsers.length})` }),
          el("p", { style: "margin:0; font-size:0.84rem; color:var(--muted);", text: "Maintained in JSON store (data/registered_users.json) — password hashes are never exposed." }),
        ]),
        exportUsersBtn,
      ]),
      allRegisteredUsers.length
        ? el("div", { class: "orders-table-wrap" }, [
            el("table", { class: "orders-table" }, [
              el("thead", {}, el("tr", {}, [
                el("th", { text: "Name & ID" }),
                el("th", { text: "Phone" }),
                el("th", { text: "Email" }),
                el("th", { text: "Saved Address" }),
                el("th", { text: "Registered At" }),
                el("th", { text: "Orders" }),
              ])),
              usersTbody,
            ]),
          ])
        : el("p", { style: "margin:0; color:var(--muted);", text: "No registered users yet. Accounts created in User Panel are automatically saved to data/registered_users.json." }),
    ]);

    // Left Scrollable Horizontal / Vertical Admin Menu
    const menuItemsDef = [
      { id: "all", label: "📋 All Overview", count: null },
      { id: "orders", label: "📦 Orders List View", count: totalOrders },
      { id: "users", label: "👥 Registered Users (JSON)", count: allRegisteredUsers.length },
      { id: "menu", label: "🍔 Menu & Combos", count: MENU_ITEMS.length + COMBO_OFFERS.length },
      { id: "settings", label: "🔗 Store Links", count: null },
      { id: "security", label: "🛡️ Security Audit", count: state.auditLogs.length },
    ];

    const menuList = el("div", { class: "admin-menu-list" });
    menuItemsDef.forEach((item) => {
      const b = el("button", {
        type: "button",
        class: `admin-menu-btn ${adminActiveSection === item.id ? "active" : ""}`,
      }, [
        el("span", { text: item.label }),
        item.count !== null ? el("span", { class: "admin-menu-count", text: String(item.count) }) : null,
      ]);
      b.addEventListener("click", () => {
        adminActiveSection = item.id;
        renderAdminPanel();
      });
      menuList.appendChild(b);
    });

    const leftMenu = el("aside", { class: "admin-left-menu", "aria-label": "Admin navigation menu" }, [
      el("div", { class: "admin-menu-title", text: "Owner Navigation Menu" }),
      menuList,
    ]);

    const mainArea = el("div", { class: "admin-main-area" });
    if (adminActiveSection === "all" || adminActiveSection === "orders") mainArea.appendChild(listCard);
    if (adminActiveSection === "all" || adminActiveSection === "users") mainArea.appendChild(usersCard);
    if (adminActiveSection === "all" || adminActiveSection === "menu") mainArea.appendChild(managerCard);
    if (adminActiveSection === "all" || adminActiveSection === "settings" || adminActiveSection === "security") {
      const bottomGrid = el("div", { style: "display:grid; grid-template-columns:repeat(auto-fit, minmax(320px, 1fr)); gap:1.15rem;" });
      if (adminActiveSection === "all" || adminActiveSection === "settings") bottomGrid.appendChild(el("div", { class: "panel-card" }, settingsForm));
      if (adminActiveSection === "all" || adminActiveSection === "security") bottomGrid.appendChild(securityCard);
      mainArea.appendChild(bottomGrid);
    }

    root.append(
      header,
      kpis,
      el("div", { class: "admin-shell" }, [leftMenu, mainArea])
    );
  }

  function exportOrdersCsv() {
    const header = ["Order Number", "Date", "Time", "Status", "Customer Name", "Phone", "Delivery Address", "Zone", "Slot", "Items", "Note", "Subtotal", "Delivery Fee", "Total"];
    const esc = (v) => `"${String(v || "").replace(/"/g, '""')}"`;
    const lines = [header.map(esc).join(",")];
    state.orders.forEach((o) => {
      const itemsText = o.items.map((it) => `${it.quantity}x ${it.name} (${it.variant}) = Rs.${it.lineTotal}`).join("; ");
      lines.push([o.orderNumber, o.orderDate, o.orderTime, o.status, o.customerName, o.phone, o.deliveryAddress, o.deliveryZone, o.deliverySlot, itemsText, o.note, o.subtotal, o.deliveryFee, o.totalAmount].map(esc).join(","));
    });
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = el("a", { href: url, download: "abrewcafe-orders.csv" });
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // ---------------- Drawer & Event Wiring ----------------
  function openCartDrawer() {
    document.getElementById("cartDrawer").classList.add("open");
    document.getElementById("drawerBackdrop").classList.add("open");
    document.getElementById("cartDrawer").setAttribute("aria-hidden", "false");
  }

  function closeCartDrawer() {
    document.getElementById("cartDrawer").classList.remove("open");
    document.getElementById("drawerBackdrop").classList.remove("open");
    document.getElementById("cartDrawer").setAttribute("aria-hidden", "true");
  }

  function init() {
    populateZonesAndSettings();
    renderMindRailAndPills();
    renderAllCatalogAndCart();
    renderHomeQr();

    document.getElementById("brandHomeBtn")?.addEventListener("click", () => switchView("store"));
    document.getElementById("headerUserBtn")?.addEventListener("click", () => switchView("user"));
    document.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", (e) => {
        if (btn.tagName === "A") e.preventDefault();
        switchView(btn.dataset.nav, btn.dataset.scroll);
      });
    });

    const hZone = document.getElementById("headerZoneSelect");
    const cZone = document.getElementById("custZone");
    if (hZone && cZone) {
      hZone.addEventListener("change", () => (cZone.value = hZone.value));
      cZone.addEventListener("change", () => (hZone.value = cZone.value));
    }

    document.getElementById("menuSearchInput")?.addEventListener("input", filterMenuCards);

    document.querySelectorAll(".qr-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        document.querySelectorAll(".qr-tab").forEach((t) => t.classList.remove("active"));
        tab.classList.add("active");
        currentQrTarget = tab.dataset.qrTarget || "site";
        document.getElementById("qrCaption").textContent = tab.dataset.qrLabel || "Direct Website Catalogue";
        renderHomeQr();
      });
    });

    document.getElementById("qrDownloadBtn")?.addEventListener("click", () => {
      const svg = window.ABrewQR.generateQrSvg(getQrUrlForTarget(currentQrTarget), "#282C3F", "#FFFFFF", 3);
      const blob = new Blob([svg], { type: "image/svg+xml;charset=utf-8;" });
      const url = URL.createObjectURL(blob);
      const a = el("a", { href: url, download: `abrewcafe-${currentQrTarget}-qr.svg` });
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    document.getElementById("printQrBtn")?.addEventListener("click", () => window.print());
    document.getElementById("openCartBtn")?.addEventListener("click", openCartDrawer);
    document.getElementById("mobileOpenCartBtn")?.addEventListener("click", openCartDrawer);
    document.getElementById("closeCartBtn")?.addEventListener("click", closeCartDrawer);
    document.getElementById("drawerBackdrop")?.addEventListener("click", closeCartDrawer);
    document.getElementById("checkoutForm")?.addEventListener("submit", placeDirectOrder);

    document.getElementById("userLookupForm")?.addEventListener("submit", (e) => {
      e.preventDefault();
      runOrderLookup(false);
    });
    document.getElementById("showAllSavedOrdersBtn")?.addEventListener("click", () => runOrderLookup(true));

    // Bottom-Middle Mini Map Collapse Toggle
    const mapDock = document.getElementById("miniMapDock");
    const mapToggle = document.getElementById("miniMapToggleBtn");
    if (mapDock && mapToggle) {
      mapToggle.addEventListener("click", () => {
        const collapsed = mapDock.classList.toggle("collapsed");
        document.body.classList.toggle("map-collapsed", collapsed);
        mapToggle.textContent = collapsed ? "Show" : "Hide";
      });
    }

    // Bottom-Right Google-Style RAG Chatbot
    if (window.ABrewRagBot) {
      window.ABrewRagBot.initChatWidget(() => state.settings);
    }
  }

  init();
})();
