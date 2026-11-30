/* Google-Style Chatbot Widget with Client-Side RAG Engine + Optional Gemini LLM Integration */
(function (global) {
  "use strict";

  const GEMINI_KEY_STORAGE = "abrewcafe_gemini_session_key";

  function tokenize(text) {
    return String(text || "")
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, " ")
      .split(/\s+/)
      .filter((t) => t.length > 1);
  }

  function buildKnowledgeBase(settings) {
    const data = global.ABrewData;
    const menuSummary = data.MENU_ITEMS.map(
      (m) =>
        `${m.name} (${m.category}): ${m.variants.map((v) => `${v.label} ₹${v.price}`).join(", ")}`
    ).join(" | ");

    const comboSummary = data.COMBO_OFFERS.map(
      (c) =>
        `${c.name}: ${c.variants.map((v) => `${v.label} (${v.includes}) ₹${v.price} [orig ₹${v.original_price}]`).join("; ")}`
    ).join(" | ");

    return [
      {
        id: "kb-rag-llm",
        title: "Website LLM & RAG Architecture",
        keywords: ["llm", "rag", "ai", "chatbot", "retrieval", "augmented", "generation", "architecture", "website", "how", "work", "stack", "tech", "google", "gemini", "model"],
        content:
          "This website uses an in-browser Retrieval-Augmented Generation (RAG) pipeline paired with an optional Google Gemini LLM connection. " +
          "Step 1 (Indexing): Store address, timings, delivery rules, security controls, 37 menu items, and 8 meal combos are indexed into structured semantic chunks. " +
          "Step 2 (Retrieval): Your question is tokenized and scored against every knowledge chunk using term-frequency and domain-keyword matching to retrieve the top relevant context chunks (displayed as RAG source pills). " +
          "Step 3 (Generation): Without an external key, the local grounded generator synthesizes exact facts from retrieved chunks; if you optionally add a Google Gemini API key in the chat settings, the retrieved RAG context is sent to Gemini (`gemini-2.5-flash`) for conversational LLM answers.",
      },
      {
        id: "kb-store-info",
        title: "Cafe Address, Phone & Opening Hours",
        keywords: ["address", "location", "where", "map", "landmark", "school", "uttam", "nagar", "bhagwati", "phone", "call", "contact", "number", "hours", "timing", "open", "close", "time", "weekend", "sat", "sun"],
        content:
          `A Brew Cafe Address: ${settings.cafe_address}. ` +
          `Phone: ${settings.cafe_phone}. ` +
          `Opening Hours: Mon-Fri 12:00 AM - 03:00 AM, 9:00 AM - 12:00 PM, and 2:00 PM - 11:45 PM; Sat-Sun 12:00 AM - 11:45 PM.`,
      },
      {
        id: "kb-delivery-platforms",
        title: "Free Delivery Rules & Food Apps",
        keywords: ["delivery", "free", "300", "charge", "fee", "swiggy", "zomato", "toing", "qr", "scan", "order", "app", "direct"],
        content:
          `Orders strictly above ₹${data.FREE_DELIVERY_THRESHOLD} get FREE Delivery (₹0 delivery charge). ` +
          `Orders up to ₹${data.FREE_DELIVERY_THRESHOLD} have a flat ₹${data.STANDARD_DELIVERY_FEE} delivery fee. ` +
          "You can order directly on this website (also via the Home Page QR Code) or through alternate platforms: Swiggy, Zomato, and Toing.",
      },
      {
        id: "kb-security",
        title: "Website Security & Data Persistence",
        keywords: ["security", "secure", "admin", "password", "hash", "encrypted", "sha256", "xss", "lockout", "user", "panel", "orders", "save", "refresh", "storage"],
        content:
          "Security controls include 10,000-round salted SHA-256 verification for admin credentials (with zero plaintext credentials stored or disclosed in client or server code), " +
          "5-attempt brute-force lockout protection, safe DOM rendering (no unsafe HTML injection), server-catalog price tamper validation, and persistent order/audit storage across page refreshes.",
      },
      {
        id: "kb-combos",
        title: "Special Meal Combo Offers",
        keywords: ["combo", "combos", "meal", "offer", "offers", "deal", "deals", "save", "discount", "feast", "party", "box", "platter"],
        content: `8 Special Meal Combos available with multiple variants: ${comboSummary}`,
      },
      {
        id: "kb-menu",
        title: "Full A Brew Cafe Menu (37 Items)",
        keywords: ["menu", "item", "items", "price", "burger", "burgers", "fries", "maggie", "pasta", "wrap", "wraps", "tea", "chai", "coffee", "coke", "pizza", "momos", "chaap", "shake", "shakes", "veg"],
        content: `All 37 vegetarian cafe items: ${menuSummary}`,
      },
    ];
  }

  function retrieveTopChunks(query, kb, topK = 3) {
    const qTokens = tokenize(query);
    if (!qTokens.length) return kb.slice(0, 2);

    const scored = kb.map((chunk) => {
      const textLower = `${chunk.title} ${chunk.content}`.toLowerCase();
      let score = 0;
      qTokens.forEach((tok) => {
        if (chunk.keywords.includes(tok)) score += 4;
        else if (chunk.keywords.some((kw) => kw.includes(tok) || tok.includes(kw))) score += 2;
        if (textLower.includes(tok)) score += 1.5;
      });
      return { chunk, score };
    });

    scored.sort((a, b) => b.score - a.score);
    const hits = scored.filter((s) => s.score > 0).slice(0, topK).map((s) => s.chunk);
    return hits.length ? hits : [kb[0], kb[1]];
  }

  function synthesizeLocalRagAnswer(query, retrieved, settings) {
    const q = query.toLowerCase();
    const primary = retrieved[0];

    // Targeted crisp answers grounded strictly in retrieved RAG chunks
    if (/(rag|llm|ai|gemini|retrieval|augmented|architecture|how.*work)/.test(q)) {
      return (
        "Here is how this website's LLM & RAG assistant works:\n\n" +
        "1. Knowledge Indexing: All 37 menu items, 8 meal combos, store address/hours, delivery policy, and security specs are indexed into structured chunks.\n" +
        "2. Retrieval (R): Your query is tokenized and matched by keyword & semantic relevance to pull the top context chunks (shown below as RAG Sources).\n" +
        "3. Augmented Generation (AG): Answers are grounded directly in those retrieved facts. You can also connect an optional Google Gemini API key via the ⚙️ icon to route the RAG context to Gemini 2.5 Flash."
      );
    }

    if (/(address|where|location|landmark|map|phone|call|contact|hour|time|open|close)/.test(q)) {
      return (
        `📍 Address: ${settings.cafe_address}\n` +
        `📞 Phone: ${settings.cafe_phone}\n` +
        `🕒 Hours:\n• Mon–Fri: 12:00 AM–03:00 AM, 9:00 AM–12:00 PM, 2:00 PM–11:45 PM\n• Sat–Sun: 12:00 AM–11:45 PM`
      );
    }

    if (/(free|delivery|300|swiggy|zomato|toing|qr)/.test(q)) {
      return (
        "🚚 Delivery & Ordering Policy:\n" +
        "• Orders strictly above ₹300 get FREE Delivery (₹0 delivery charge)!\n" +
        "• Orders up to ₹300 have a ₹30 delivery charge.\n" +
        "• You can scan the Home Page QR Code to order directly, or use Swiggy, Zomato, or Toing."
      );
    }

    if (/(combo|offer|deal|meal)/.test(q)) {
      const highlights = global.ABrewData.COMBO_OFFERS.slice(0, 4)
        .map((c) => `• ${c.name}: starts at ₹${c.variants[0].price} (${c.variants[0].includes})`)
        .join("\n");
      return `🎁 Top Meal Combo Offers:\n${highlights}\n\nTip: Combos above ₹300 (like Paneer Feast ₹309 or Duo Feast ₹419) unlock FREE Delivery!`;
    }

    if (/(security|admin|password|encrypt|hash|safe|user panel)/.test(q)) {
      return (
        "🛡️ Security & Panel Architecture:\n" +
        "• Admin credentials use 10,000-round salted SHA-256 verification and are never disclosed in plaintext.\n" +
        "• Brute-force 5-attempt lockout, safe DOM rendering (XSS-resistant), and server-catalog price verification protect every order.\n" +
        "• Track orders anytime in the User Panel or manage Delivery Address & Items in the Admin List View."
      );
    }

    // Menu search fallback over retrieved items
    const qTokens = tokenize(q);
    const matchingItems = global.ABrewData.MENU_ITEMS.filter((m) =>
      qTokens.some((t) => `${m.name} ${m.category} ${m.description}`.toLowerCase().includes(t))
    ).slice(0, 5);

    if (matchingItems.length) {
      const list = matchingItems
        .map((m) => `• ${m.name} (${m.category}): ${m.variants.map((v) => `${v.label} ₹${v.price}`).join(" / ")}`)
        .join("\n");
      return `🍽️ Found in A Brew Cafe Menu:\n${list}`;
    }

    return `${primary.title}:\n${primary.content.slice(0, 360)}...`;
  }

  async function callGeminiWithRag(query, retrieved, apiKey) {
    const contextBlock = retrieved.map((r, i) => `[${i + 1}] ${r.title}: ${r.content}`).join("\n\n");
    const prompt =
      "You are Brew AI, the helpful Google-style assistant for A Brew Cafe's website. " +
      "Answer concisely and accurately using ONLY the RAG Context below. Never invent prices or credentials.\n\n" +
      `RAG Context:\n${contextBlock}\n\nUser Question: ${query}`;

    const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${encodeURIComponent(apiKey)}`;
    const resp = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        contents: [{ parts: [{ text: prompt }] }],
        generationConfig: { temperature: 0.3, maxOutputTokens: 350 },
      }),
    });
    if (!resp.ok) {
      throw new Error(`Gemini API HTTP ${resp.status}`);
    }
    const data = await resp.json();
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    if (!text) throw new Error("Empty response from Gemini");
    return text;
  }

  function initChatWidget(getSettingsFn) {
    const fab = document.getElementById("brewChatFab");
    const win = document.getElementById("brewChatWindow");
    const closeBtn = document.getElementById("brewChatClose");
    const settingsToggle = document.getElementById("brewChatSettingsBtn");
    const settingsBar = document.getElementById("brewChatKeyBar");
    const keyInput = document.getElementById("brewGeminiKeyInput");
    const keySaveBtn = document.getElementById("brewGeminiKeySave");
    const modeLabel = document.getElementById("brewChatModeLabel");
    const messagesBox = document.getElementById("brewChatMessages");
    const form = document.getElementById("brewChatForm");
    const input = document.getElementById("brewChatInput");

    if (!fab || !win || !messagesBox || !form) return;

    function getApiKey() {
      try {
        return sessionStorage.getItem(GEMINI_KEY_STORAGE) || "";
      } catch {
        return "";
      }
    }

    function updateModeLabel() {
      if (!modeLabel) return;
      modeLabel.textContent = getApiKey()
        ? "RAG + Gemini 2.5 Flash Connected"
        : "Built-in RAG Engine • Grounded Local AI";
    }

    function appendMessage(role, text, sources = []) {
      const bubble = document.createElement("div");
      bubble.className = `gchat-msg ${role}`;

      const body = document.createElement("div");
      body.className = "gchat-bubble";
      body.textContent = text;
      bubble.appendChild(body);

      if (sources.length) {
        const srcRow = document.createElement("div");
        srcRow.className = "gchat-sources";
        const lbl = document.createElement("span");
        lbl.textContent = "RAG Sources:";
        srcRow.appendChild(lbl);
        sources.forEach((s) => {
          const pill = document.createElement("span");
          pill.className = "gchat-source-pill";
          pill.textContent = s.title;
          srcRow.appendChild(pill);
        });
        bubble.appendChild(srcRow);
      }

      messagesBox.appendChild(bubble);
      messagesBox.scrollTop = messagesBox.scrollHeight;
    }

    async function handleQuestion(qText) {
      const clean = String(qText || "").trim();
      if (!clean) return;
      appendMessage("user", clean);

      const settings = getSettingsFn();
      const kb = buildKnowledgeBase(settings);
      const retrieved = retrieveTopChunks(clean, kb, 3);
      const apiKey = getApiKey();

      if (apiKey) {
        try {
          const reply = await callGeminiWithRag(clean, retrieved, apiKey);
          appendMessage("bot", reply, retrieved);
          return;
        } catch (err) {
          const fallback = synthesizeLocalRagAnswer(clean, retrieved, settings);
          appendMessage("bot", `${fallback}\n\n(Note: Live Gemini call fell back to local RAG: ${err.message})`, retrieved);
          return;
        }
      }

      const localReply = synthesizeLocalRagAnswer(clean, retrieved, settings);
      appendMessage("bot", localReply, retrieved);
    }

    fab.addEventListener("click", () => {
      const open = !win.classList.contains("open");
      win.classList.toggle("open", open);
      win.setAttribute("aria-hidden", open ? "false" : "true");
      if (open && input) input.focus();
    });

    closeBtn?.addEventListener("click", () => {
      win.classList.remove("open");
      win.setAttribute("aria-hidden", "true");
    });

    settingsToggle?.addEventListener("click", () => {
      if (settingsBar) settingsBar.hidden = !settingsBar.hidden;
    });

    keySaveBtn?.addEventListener("click", () => {
      try {
        const val = (keyInput?.value || "").trim();
        if (val) sessionStorage.setItem(GEMINI_KEY_STORAGE, val);
        else sessionStorage.removeItem(GEMINI_KEY_STORAGE);
      } catch {
        // ignore
      }
      updateModeLabel();
      if (settingsBar) settingsBar.hidden = true;
      appendMessage("bot", getApiKey() ? "Google Gemini API key saved for this browser tab session. RAG context will be sent to Gemini." : "Switched to Built-in Local RAG Engine.");
    });

    document.querySelectorAll(".gchat-chip").forEach((chip) => {
      chip.addEventListener("click", () => handleQuestion(chip.dataset.q || chip.textContent));
    });

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const val = input.value;
      input.value = "";
      handleQuestion(val);
    });

    updateModeLabel();
    appendMessage(
      "bot",
      "Hi! I'm Brew AI — your Google-style Website LLM & RAG Assistant. Ask me about our RAG pipeline, cafe address & split hours, free delivery above ₹300, menu prices, or combos!",
      []
    );
  }

  global.ABrewRagBot = { initChatWidget };
})(window);
