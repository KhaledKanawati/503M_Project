"use strict";

const apiRoot = "/api/v1";
const $ = (id) => document.getElementById(id);
const money = (cents) => new Intl.NumberFormat("en-US", {style: "currency", currency: "USD"}).format(cents / 100);
const bag = new Map();
let profile = null;
let activeView = "shop";
let csrf = null;
let checkoutAttempt = null;
let editing = null;
let catalogSequence = 0;
let selectedProduct = null;
let returnToCart = false;

function element(tag, label, className) {
  const node = document.createElement(tag);
  // Render product names and other user content as text to prevent XSS.
  if (label !== undefined) node.textContent = label;
  if (className) node.className = className;
  return node;
}

function button(label, run, className = "outline", target = "notice") {
  const node = element("button", label, className);
  node.type = "button";
  node.addEventListener("click", () => withButton(node, run, target));
  return node;
}

function statusBadge(state) {
  const node = element("span", state, "status");
  node.dataset.state = state;
  return node;
}

function message(target, text, error = false) {
  const node = $(target);
  // Render API messages as text, even when they contain markup.
  node.textContent = text;
  node.dataset.error = String(error);
  node.hidden = !text;
}

async function withButton(node, run, target = "notice") {
  if (node?.disabled) return;
  if (node) node.disabled = true;
  try {
    message(target, "");
    await run();
  } catch (error) {
    message(target, error.message || "The request failed. Please try again.", true);
  } finally {
    if (node) node.disabled = false;
  }
}

async function api(method, path, body) {
  const options = {method, credentials: "same-origin", headers: {"Accept": "application/json"}};
  if (body !== undefined) {
    // Include the current session's CSRF token on writes.
    if (csrf === null) {
      const session = await api("GET", "/auth/csrf");
      csrf = session.csrf_token;
    }
    options.headers["Content-Type"] = body instanceof File ? body.type : "application/json";
    options.headers["X-CSRF-Token"] = csrf;
    options.body = body instanceof File ? body : JSON.stringify(body);
  }
  const response = await fetch(apiRoot + path, options);
  if (response.status === 204) return null;
  const result = await response.json();
  if (!response.ok) {
    if (result.error === "csrf_rejected") csrf = null;
    if (response.status === 401 && profile && path !== "/auth/login") {
      profile = null;
      csrf = null;
      clearBag();
      updateProfile();
      showView("shop");
    }
    throw Object.assign(new Error(result.message || "The request failed."), {status: response.status});
  }
  return result;
}

function formBody(form) {
  return Object.fromEntries(new FormData(form));
}

function onForm(id, run, target = "notice") {
  $(id).addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    withButton(form.querySelector('button[type="submit"]'), () => run(form), target);
  });
}

function can(role) {
  return profile?.roles.includes(role) || false;
}

function updateProfile() {
  $("account").textContent = profile ? "Account" : "Sign in";
  document.querySelector('[data-view="buy"]').hidden = !can("buyer");
  document.querySelector('[data-view="sell"]').hidden = !can("seller");
  $("staff-note").hidden = !profile || can("buyer");
  $("show-application").hidden = !can("buyer") || can("seller");
  $("show-password").hidden = !can("buyer");
  $("account-name").textContent = profile?.full_name || "";
  $("account-email").textContent = profile?.email || "";
  accountTab(profile ? "summary" : "login");
  $("store-heading").textContent = profile?.store_name || "";
  $("verification").hidden = profile?.seller_state !== "unverified";
  renderBag();
}

async function loadProfile() {
  try {
    profile = await api("GET", "/auth/me");
  } catch (error) {
    if (error.status !== 401) throw error;
    profile = null;
  }
  updateProfile();
}

function showView(view) {
  activeView = view;
  document.querySelectorAll(".view").forEach((section) => { section.hidden = section.id !== view; });
  document.querySelectorAll("[data-view]").forEach((node) => {
    if (node.dataset.view === view) node.setAttribute("aria-current", "page");
    else node.removeAttribute("aria-current");
  });
}

async function loadView(view) {
  showView(view);
  if (view === "shop") await loadCatalog();
  if (view === "buy") await loadOrders(false);
  if (view === "sell") await Promise.all([loadSellerProducts(), loadOrders(true)]);
}

function pages(id, result, load) {
  const region = $(id);
  region.replaceChildren();
  if (result.page > 1) region.append(button("Previous", () => load(result.page - 1)));
  if (result.has_more) region.append(button("Next", () => load(result.page + 1)));
}

function stockLabel(item) {
  return item.stock > 0 ? item.stock + " in stock" : "Sold out";
}

function safePhoto(value) {
  const url = new URL(value, location.origin);
  if (url.origin === location.origin && /^\/api\/v1\/(seller\/)?products\/[0-9a-f]{32}\/photo$/.test(url.pathname)) return url.href;
  if (url.protocol === "https:" && url.hostname === "localhost" && /^\/media\/[A-Za-z0-9_.-]+$/.test(url.pathname)
      && !url.username && !url.password && !url.search && !url.hash) return url.href;
  return "";
}

function productPhoto(item) {
  const frame = element("div", undefined, "product-photo");
  // Construct a same-origin URL from a validated ID, never from a seller supplied URL.
  if (item.photo_url && /^[0-9a-f]{32}$/.test(item.id)) {
    const image = element("img");
    image.crossOrigin = "anonymous";
    image.referrerPolicy = "no-referrer";
    image.src = safePhoto(item.photo_url);
    image.alt = item.name;
    image.loading = "lazy";
    image.addEventListener("error", () => frame.replaceChildren(element("span", "Photo unavailable")), {once: true});
    frame.append(image);
  } else frame.append(element("span", "Photo coming soon"));
  return frame;
}

async function openCatalogProduct(id) {
  const item = await api("GET", "/products/" + id);
  selectedProduct = item;
  $("catalog-photo").replaceChildren(productPhoto(item));
  $("catalog-store").textContent = item.store_name;
  $("catalog-product-title").textContent = item.name;
  $("catalog-description").textContent = item.description;
  $("catalog-price").textContent = money(item.price_cents);
  $("catalog-stock").textContent = stockLabel(item);
  $("catalog-add").disabled = item.stock === 0;
  $("catalog-add").textContent = item.stock ? "Add to cart" : "Sold out";
  message("catalog-message", "");
  $("catalog-dialog").showModal();
}

async function loadCatalog(page = 1) {
  const sequence = ++catalogSequence;
  const params = new URLSearchParams({q: $("query").value, page: String(page),
    sort: $("sort").value, stock: $("stock-filter").value, store: $("store-filter").value.trim()});
  const result = await api("GET", "/products?" + params);
  if (sequence !== catalogSequence) return;
  const list = $("products");
  list.replaceChildren();
  if (result.items.length === 0) list.append(element("p", "No matching products.", "muted"));
  for (const item of result.items) {
    const card = element("article", undefined, "card product-card");
    const photoButton = button("", () => openCatalogProduct(item.id), "photo-button");
    photoButton.setAttribute("aria-label", "See photo and details for " + item.name);
    photoButton.append(productPhoto(item));
    card.append(photoButton);
    card.append(element("p", item.store_name, "store"), element("h3", item.name),
                element("p", item.description, "description"));
    const details = element("div", undefined, "line");
    details.append(element("strong", money(item.price_cents), "product-price"),
                   element("span", stockLabel(item), "stock-label"));
    const actions = element("div", undefined, "product-actions");
    const view = button("View details", () => openCatalogProduct(item.id));
    view.setAttribute("aria-label", "View details for " + item.name);
    const add = button("Add to cart", () => addToBag(item), "primary");
    add.setAttribute("aria-label", "Add " + item.name + " to cart");
    add.disabled = item.stock === 0;
    actions.append(view, add);
    card.append(details, actions);
    list.append(card);
  }
  const featured = result.items.find((item) => item.photo_url);
  if (featured && !$("hero-photo").getAttribute("src")) {
    $("hero-photo").crossOrigin = "anonymous";
    $("hero-photo").src = safePhoto(featured.photo_url);
    $("hero-photo").hidden = false;
  }
  pages("catalog-pages", result, loadCatalog);
}

function addToBag(item, target = "notice") {
  const first = bag.values().next().value;
  if (first && first.item.store_name !== item.store_name) {
    throw new Error("Start a separate order for the other seller.");
  }
  if (!bag.has(item.id) && bag.size === 20) throw new Error("Select at most 20 products per order.");
  const quantity = (bag.get(item.id)?.quantity || 0) + 1;
  if (quantity > item.stock) throw new Error("There is no more stock for this item.");
  bag.set(item.id, {item, quantity});
  renderBag();
  message(target, "Added to your cart.");
}

function clearBag() {
  bag.clear();
  checkoutAttempt = null;
  $("checkout").reset();
  renderBag();
}

function renderBag() {
  const list = $("bag");
  list.replaceChildren();
  message("estimate", "");
  const count = [...bag.values()].reduce((total, line) => total + line.quantity, 0);
  $("cart-count").textContent = String(count);
  $("open-cart").setAttribute("aria-label", "Cart, " + count + (count === 1 ? " item" : " items"));
  $("checkout").hidden = !bag.size || !can("buyer");
  $("bag-help").hidden = Boolean(bag.size);
  if (!bag.size) {
    list.append(element("p", "Your cart is empty.", "muted"));
    return;
  }
  let subtotal = 0;
  for (const {item, quantity} of bag.values()) {
    const line = element("div", undefined, "bag-row");
    const summary = element("div", undefined, "cart-item");
    summary.append(element("strong", item.name), element("small", money(item.price_cents) + " each", "field-help"));
    const quantityField = element("div", undefined, "cart-quantity");
    const input = element("input");
    input.type = "number";
    input.min = "1";
    input.max = String(item.stock);
    input.step = "1";
    input.value = String(quantity);
    input.setAttribute("aria-label", "Quantity for " + item.name);
    const hint = element("small", "1–" + item.stock + " units", "field-help");
    hint.id = "quantity-example-" + item.id;
    input.setAttribute("aria-describedby", hint.id);
    input.addEventListener("change", () => {
      const count = input.valueAsNumber;
      if (Number.isInteger(count) && count >= 1 && count <= item.stock) {
        bag.set(item.id, {item, quantity: count});
      }
      renderBag();
    });
    quantityField.append(input, hint);
    const remove = button("Remove", () => { bag.delete(item.id); renderBag(); }, "link", "cart-message");
    remove.setAttribute("aria-label", "Remove " + item.name);
    line.append(summary, quantityField, remove);
    list.append(line);
    subtotal += item.price_cents * quantity;
  }
  const total = element("div", undefined, "line cart-total");
  total.append(element("span", "Estimated subtotal", "muted"), element("strong", money(subtotal)));
  list.append(total);
  if (!can("buyer")) {
    if (profile) list.append(element("p", "A buyer account is required for checkout.", "muted"));
    else list.append(button("Sign in to order", () => openAccount(true), "primary wide", "cart-message"));
  }
}

function cartPayload() {
  const items = [...bag.values()].map(({item, quantity}) => ({product_id: item.id, quantity}));
  const code = $("coupon").value.trim();
  return code ? {items, coupon_code: code} : {items};
}

function openCart() {
  message("cart-message", "");
  $("cart-dialog").showModal();
}

function openAccount(fromCart = false) {
  returnToCart = fromCart;
  if (fromCart) $("cart-dialog").close();
  updateProfile();
  message("account-message", "");
  $("account-dialog").showModal();
}

function accountTab(panel) {
  const panels = {login: ["login", "Sign in"], register: ["register", "Create an account"],
                  summary: ["account-details", "Account"], seller: ["seller-application", "Apply to sell"],
                  password: ["password", "Change password"], mfa: ["mfa", "Verify sign in"], enroll: ["mfa-ticket", "Set up authenticator"],
                  recovery: ["mfa-recovery", "Save recovery codes"]};
  for (const [name, [id]] of Object.entries(panels)) $(id).hidden = name !== panel;
  $("account-title").textContent = panels[panel][1];
  message("account-message", "");
}

async function loadSellerProducts(page = 1) {
  const result = await api("GET", "/seller/products?page=" + page);
  const list = $("seller-products");
  list.replaceChildren();
  if (!result.items.length) list.append(element("p", "Create your first draft product.", "muted"));
  for (const product of result.items) {
    const article = element("article", undefined, "card");
    const heading = element("div", undefined, "line");
    heading.append(element("h3", product.name), statusBadge(product.status));
    article.append(heading, element("p", money(product.price_cents) + " · " + product.stock + " in stock", "muted"));
    const actions = element("div", undefined, "field-row");
    actions.append(button("Edit", () => openProduct(product)));
    if (profile?.seller_state === "verified") {
      const publish = product.status === "Draft";
      actions.append(button(publish ? "Publish" : "Unpublish", async () => {
        await api("POST", "/seller/products/" + product.id + (publish ? "/publish" : "/unpublish"), {});
        await loadSellerProducts(page);
      }));
    }
    article.append(actions);
    list.append(article);
  }
  pages("seller-product-pages", result, loadSellerProducts);
}

async function openProduct(product = null) {
  if (product) product = await api("GET", "/seller/products/" + product.id);
  editing = product?.id || null;
  $("product-form").reset();
  $("product-title").textContent = product ? "Edit product" : "New product";
  message("product-message", "");
  $("photo-preview").replaceChildren();
  $("remove-photo").hidden = !product?.photo_url;
  if (product?.photo_url) $("photo-preview").append(productPhoto(product));
  if (product) {
    $("product-name").value = product.name;
    $("description").value = product.description;
    $("price").value = (product.price_cents / 100).toFixed(2);
    $("stock").value = String(product.stock);
  }
  $("product-dialog").showModal();
  if (!product) $("product-photo").focus();
}

function ordersPath(seller) {
  return seller ? "/seller/orders" : "/orders";
}

async function loadOrders(seller, page = 1) {
  const result = await api("GET", ordersPath(seller) + "?page=" + page);
  const region = $(seller ? "seller-orders" : "buyer-orders");
  region.replaceChildren();
  if (!result.items.length) region.append(element("p", "No orders yet.", "muted"));
  for (const order of result.items) {
    const article = element("article", undefined, "card");
    const title = element("div", undefined, "line");
    title.append(element("h3", order.item_summary || "Order " + order.id.slice(0, 8)), statusBadge(order.status));
    const action = element("div", undefined, "line");
    action.append(element("strong", money(order.total_cents)),
                  button("View details", () => openOrder(seller, order.id, page)));
    const meta = [order.store_name, "Order " + order.id.slice(0, 8), new Date(order.created_at).toLocaleString()];
    article.append(title, element("p", meta.filter(Boolean).join(" · "), "muted"), action);
    region.append(article);
  }
  pages(seller ? "seller-order-pages" : "buyer-pages", result, (next) => loadOrders(seller, next));
}

async function openOrder(seller, id, page) {
  const path = ordersPath(seller) + "/" + id;
  const order = await api("GET", path);
  const region = $("order-details");
  region.replaceChildren();
  const list = element("ul");
  for (const item of order.items) {
    list.append(element("li", item.quantity + " × " + item.name + " · " + money(item.unit_price_cents) + " each"));
  }
  region.append(statusBadge(order.status), list, element("p", "Total " + money(order.total_cents)));
  if (order.discount_cents) region.append(element("p", "Discount " + money(order.discount_cents)));
  if (order.shipping_address) region.append(element("p", "Ship to " + order.shipping_address));
  if (order.tracking_number) region.append(element("p", "Tracking " + order.tracking_number));
  async function transition(action, body) {
    await api("POST", path + action, body);
    await loadOrders(seller, page);
    $("order-dialog").close();
  }
  if (seller && order.status === "Paid") {
    const form = element("form");
    const label = element("label", "Tracking number");
    label.htmlFor = "tracking";
    const input = element("input");
    input.id = "tracking";
    input.required = true;
    input.pattern = "[A-Za-z0-9][A-Za-z0-9\\x2d]{2,63}";
    input.maxLength = 64;
    input.setAttribute("aria-describedby", "tracking-example");
    const hint = element("small", "Example TRACK-102. Use letters, numbers or hyphens.", "field-help");
    hint.id = "tracking-example";
    const submit = element("button", "Mark shipped", "primary wide");
    submit.type = "submit";
    form.append(label, input, hint, submit);
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      withButton(submit, () => transition("/ship", {tracking_number: input.value}), "order-message");
    });
    region.append(form);
  } else if (!seller && order.status === "Shipped") {
    const confirm = button("Confirm delivery", () => transition("/deliver", {}), "primary wide", "order-message");
    region.append(confirm);
  }
  message("order-message", "");
  $("order-dialog").showModal();
}

document.querySelectorAll("[data-view]").forEach((node) => {
  node.addEventListener("click", () => withButton(node, () => loadView(node.dataset.view)));
});
document.querySelectorAll("[data-close]").forEach((node) => {
  node.addEventListener("click", () => $(node.dataset.close).close());
});
$("account").addEventListener("click", () => openAccount());
$("open-cart").addEventListener("click", openCart);
$("catalog-add").addEventListener("click", () => {
  withButton($("catalog-add"), () => addToBag(selectedProduct, "catalog-message"), "catalog-message");
});
$("show-register").addEventListener("click", () => accountTab("register"));
$("show-login").addEventListener("click", () => accountTab("login"));
$("show-application").addEventListener("click", () => accountTab("seller"));
$("show-password").addEventListener("click", () => accountTab("password"));
document.querySelectorAll("[data-account-back]").forEach((node) => {
  node.addEventListener("click", () => {
    $("password").reset();
    accountTab("summary");
  });
});
$("account-dialog").addEventListener("close", () => {
  for (const id of ["password", "mfa", "mfa-ticket"]) $(id).reset();
  $("mfa-secret").textContent = "";
  $("mfa-recovery-codes").textContent = "";
});
$("new-product").addEventListener("click", () => openProduct());
$("coupon").addEventListener("input", () => message("estimate", ""));

onForm("search", () => loadCatalog());
onForm("filters", () => loadCatalog());
$("clear-filters").addEventListener("click", () => withButton(null, async () => {
  $("filters").reset();
  $("search").reset();
  await loadCatalog();
}));
$("browse-products").addEventListener("click", () => $("catalog-title").scrollIntoView({behavior: "smooth"}));
$("remove-photo").addEventListener("click", () => withButton($("remove-photo"), async () => {
  await api("DELETE", "/seller/products/" + editing + "/photo", {});
  $("photo-preview").replaceChildren();
  $("remove-photo").hidden = true;
  await loadSellerProducts();
}, "product-message"));
onForm("register", async (form) => {
  const body = formBody(form);
  const result = await api("POST", "/auth/register", body);
  form.reset();
  accountTab("login");
  $("login-email").value = body.email;
  message("account-message", result.message);
}, "account-message");
onForm("login", async (form) => {
  const result = await api("POST", "/auth/login", formBody(form));
  csrf = result.csrf_token;
  form.reset();
  if (result.mfa_required) {
    accountTab(result.enrollment_required ? "enroll" : "mfa");
    $("mfa-enrollment").hidden = true;
    return;
  }
  await loadProfile();
  $("account-dialog").close();
  if (returnToCart && can("buyer")) openCart();
  if (!can("buyer")) message("notice", "Use the staff terminal for this account.");
}, "account-message");
onForm("mfa-ticket", async (form) => {
  const result = await api("POST", "/auth/mfa/enroll", formBody(form));
  form.reset();
  accountTab("mfa");
  $("mfa-enrollment").hidden = false;
  $("mfa-secret").textContent = result.enrollment_secret;
}, "account-message");
onForm("mfa", async (form) => {
  const result = await api("POST", "/auth/mfa/verify", formBody(form));
  csrf = result.csrf_token;
  form.reset();
  $("mfa-secret").textContent = "";
  await loadProfile();
  if (result.recovery_codes) {
    accountTab("recovery");
    $("mfa-recovery-codes").textContent = result.recovery_codes.join("\n");
  } else $("account-dialog").close();
}, "account-message");
$("mfa-saved").addEventListener("click", () => {
  $("mfa-recovery-codes").textContent = "";
  accountTab("summary");
});
onForm("seller-application", async (form) => {
  await api("POST", "/seller/application", formBody(form));
  form.reset();
  await loadProfile();
  message("account-message", "Application received. You can create drafts in Seller desk.");
}, "account-message");
onForm("password", async (form) => {
  const result = await api("POST", "/auth/password", formBody(form));
  csrf = result.csrf_token;
  form.reset();
  accountTab("summary");
  message("account-message", "Password changed. Other sessions have been signed out.");
}, "account-message");
$("logout").addEventListener("click", () => withButton($("logout"), async () => {
  await api("POST", "/auth/logout", {});
  csrf = null;
  profile = null;
  clearBag();
  updateProfile();
  $("account-dialog").close();
  if (activeView !== "shop") await loadView("shop");
}, "account-message"));

$("check-coupon").addEventListener("click", () => withButton($("check-coupon"), async () => {
  const body = cartPayload();
  const quote = await api("POST", "/checkout/quote", body);
  if (JSON.stringify(body) === JSON.stringify(cartPayload())) {
    message("estimate", "Discount " + money(quote.discount_cents) + " · Total " + money(quote.total_cents));
  }
}, "cart-message"));

onForm("checkout", async (form) => {
  const body = {...cartPayload(), shipping_address: $("address").value, card_label: $("card").value};
  const snapshot = JSON.stringify(body);
  // Reuse the idempotency key when retrying the same checkout.
  if (checkoutAttempt?.snapshot !== snapshot) checkoutAttempt = {snapshot, key: crypto.randomUUID()};
  const order = await api("POST", "/checkout", {...body, idempotency_key: checkoutAttempt.key});
  if (order.status === "Failed") {
    checkoutAttempt = null;
    message("cart-message", "The test card was declined. Your failed order is in My orders.", true);
    return;
  }
  clearBag();
  await loadView("buy");
  $("cart-dialog").close();
  message("notice", "Order placed successfully.");
}, "cart-message");

onForm("product-form", async (form) => {
  const body = formBody(form);
  const photo = $("product-photo").files[0];
  if (photo && (photo.size > 5 * 1024 * 1024 || !["image/jpeg", "image/png"].includes(photo.type))) {
    throw new Error("Choose a JPEG or PNG photo up to 5 MiB.");
  }
  body.stock = Number(body.stock);
  body.description = body.description.replace(/[\r\n]+/g, " ");
  const product = await api(editing ? "PATCH" : "POST", "/seller/products" + (editing ? "/" + editing : ""), body);
  editing = product.id;
  if (photo) {
    message("product-message", "Product saved. Uploading photo…");
    await api("PUT", "/seller/products/" + editing + "/photo", photo);
  }
  $("product-dialog").close();
  await loadSellerProducts();
}, "product-message");

withButton(null, async () => {
  await Promise.all([loadProfile(), loadCatalog()]);
});

