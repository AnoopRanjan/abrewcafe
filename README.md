# A Brew Cafe — Swiggy-Themed Dynamic HTML/CSS/JS Web Application

A self-contained, dynamic **HTML5, CSS3, and Vanilla JavaScript** web application styled in a **Swiggy-inspired food-delivery theme** for **A Brew Cafe**. Opens directly in any modern browser (`index.html`) or over any static HTTP server with zero external dependencies.

## Features
- **Swiggy-Style Storefront**
  - Top promo strip, sticky white header with delivery zone selector, store info card, and real cafe kitchen & dining showcase photo (`images/menu/cafe-interior.jpg`).
  - *"What's on your mind?"* circular food category rail, live search, and 2-column dish cards with floating green `ADD` / `- 1 +` buttons.
  - All **37 menu items** from the A Brew Cafe menu (Burgers + Cheese Slice add-on, Fries, Maggie, Pasta, Wraps, Beverages, Pizza, Momos, Chaap, Shakes).
- **8 Special Meal Combo Combinations**
  - Multi-variant combos (Solo, Duo, Paneer Feast, Sharing Box, Celebration Box) with savings badges and instant `ADD` support.
- **Delivery Policy & Alternate Platforms**
  - Orders strictly above **₹300** get **FREE Delivery (₹0 delivery charge)**; orders up to ₹300 include a ₹30 delivery fee with a live progress bar.
  - Alternate order links for **Swiggy**, **Zomato**, and **Toing**.
- **Home Page QR Code, Location Map & Google-Style RAG Chatbot**
  - Pure-JavaScript SVG QR code generator (`js/qr.js`) embedded on the Home Page with instant switcher tabs (`This Website`, `Swiggy`, `Zomato`, `Toing`), SVG download, and printable poster mode.
  - Compact **Location Map Widget** docked at the bottom-middle corner showing A Brew Cafe's Uttam Nagar address with direct Google Maps directions.
  - Floating **Google-Style Brew AI Chatbot** (`js/rag_bot.js`) in the bottom-right corner with an in-browser Retrieval-Augmented Generation (RAG) engine and optional session-only Google Gemini LLM integration.
- **Customer User Panel & Owner Admin Panel**
  - **User Panel**: Order lookup by Order Number or Phone Number, optional customer account registration/login, persistent order history across refreshes (`localStorage`), and 1-click **Reorder**.
  - **Admin Panel**: Protected with 10,000-round salted SHA-256 credential verification (no plaintext credentials stored or disclosed on client or server), 5-attempt brute-force lockout, **Live Order List View** showing Delivery Address & Items to be Delivered, 1-click status updates (`New`, `Preparing`, `Out for Delivery`, `Delivered`, `Cancelled`), search/filter, CSV export, menu/combo toggles, store link settings, and security audit log.

## Running
- Open `index.html` directly in your browser, **or** serve the folder locally:
  ```bash
  python -m http.server 5000
  ```
  and visit `http://127.0.0.1:5000/`.
