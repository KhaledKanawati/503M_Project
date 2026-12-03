const assert = require("node:assert/strict");
const path = require("node:path");
const {chromium} = require("playwright");
const base = process.argv[2];
const url = new URL(base);
assert.equal(url.protocol, "https:");
assert.equal(url.hostname, "127.0.0.1");
const suspicious = '<img src=x onerror="window.marketXss=1">';
const product = "Pocket notebook";
const mediaRequests = [];

function totp(secret) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const bits = [...secret].map(c => alphabet.indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const hash = require("node:crypto").createHmac("sha1", key).update(step).digest();
  return ((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1000000).toString().padStart(6, "0");
}

async function login(page, email, password) {
  await page.getByRole("button", {name: "Sign in", exact: true}).click();
  const dialog = page.locator("#login");
  await dialog.getByLabel("Email", {exact: true}).fill(email);
  await dialog.getByLabel("Password", {exact: true}).fill(password);
  await dialog.getByRole("button", {name: "Sign in", exact: true}).click();
  await page.getByRole("button", {name: "Account", exact: true}).waitFor();
}

async function main() {
  const browser = await chromium.launch({headless: true,
    executablePath: process.env.MARKET_BROWSER_EXECUTABLE || undefined});
  try {
    const seller = await browser.newPage({ignoreHTTPSErrors: true, viewport: {width: 1366, height: 960}});
    const buyer = await browser.newPage({ignoreHTTPSErrors: true, viewport: {width: 1366, height: 960}});
    const jsErrors = [];
    for (const page of [seller, buyer]) {
      page.on("request", request => {
        const target = new URL(request.url());
        if (target.hostname === "localhost" && target.pathname.startsWith("/media/")) mediaRequests.push(request.allHeaders());
      });
      page.on("pageerror", (err) => jsErrors.push(err.message));
      await page.goto(base);
      await page.getByRole("heading", {name: product, exact: true}).waitFor();
    }
    await login(seller, "seller@market.example", "Workshop Seller 2026!");
    await seller.getByRole("button", {name: "Seller desk"}).click();
    await seller.getByRole("button", {name: "New product", exact: true}).click();
    const productDialog = seller.locator("#product-dialog");
    await productDialog.getByLabel("Product name").fill(suspicious);
    await productDialog.getByLabel("Description").fill("Payload should remain literal text.");
    await productDialog.getByLabel("Price (USD)").fill("12.00");
    await productDialog.getByLabel("Stock").fill("4");
    await productDialog.locator('#product-photo').setInputFiles(path.join(__dirname, '..', 'demo-photos', 'notebook.jpg'));
    await productDialog.getByRole("button", {name: "Save product"}).click();
    const draft = seller.locator("#seller-products article").filter({hasText: suspicious});
    await draft.getByRole("button", {name: "Publish", exact: true}).click();
    await draft.getByRole("button", {name: "Unpublish", exact: true}).waitFor();
    await draft.getByRole("button", {name: "Edit", exact: true}).click();
    await seller.locator('#photo-preview img').waitFor();
    await seller.getByRole('button', {name: 'Remove saved photo', exact: true}).click();
    await seller.locator('#photo-preview img').waitFor({state: 'detached'});
    await productDialog.locator('#product-photo').setInputFiles(path.join(__dirname, '..', 'demo-photos', 'cup.jpg'));
    await productDialog.getByRole('button', {name: 'Save product', exact: true}).click();
    await productDialog.waitFor({state: 'hidden'});

    await buyer.reload();
    await buyer.getByRole("heading", {name: suspicious, exact: true}).waitFor();
    assert.ok(await buyer.locator("#products img").count() >= 5);
    await buyer.waitForFunction(() => [...document.querySelectorAll("#products img")].every(img => img.complete && img.naturalWidth > 0));
    assert.equal(await buyer.locator('#products img[onerror]').count(), 0);
    assert.equal(await buyer.evaluate(() => window.marketXss), undefined);
    const query = buyer.getByRole("searchbox", {name: "Find a product"});
    await query.fill('<svg onload="window.marketXss=2">');
    await buyer.getByRole("button", {name: "Search", exact: true}).click();
    await buyer.getByText("No matching products.").waitFor();
    assert.equal(await buyer.locator("#products svg").count(), 0);
    await query.fill("");
    await buyer.getByRole("button", {name: "Search", exact: true}).click();

    await login(buyer, "buyer@market.example", "Basket Buyer 2026!");
    assert.equal(await buyer.evaluate(() => document.cookie.includes("__Host-market_session")), false);
    await buyer.getByRole("button", {name: "View details for " + product, exact: true}).click();
    const details = buyer.locator("#catalog-dialog");
    await details.getByText("A stitched, unlined notebook for notes on the go.").waitFor();
    await details.getByText("15 in stock").waitFor();
    await details.getByRole("button", {name: "Add to cart", exact: true}).click();
    await details.getByRole("button", {name: "Close product details"}).click();
    assert.equal(await buyer.getByLabel("Shipping address").isVisible(), false);
    await buyer.getByRole("button", {name: "Cart, 1 item", exact: true}).click();
    const cart = buyer.locator("#cart-dialog");
    await cart.getByLabel("Shipping address").fill("42 Orchard Road, Beirut");
    await cart.getByLabel("Coupon (optional)").fill("HALFUP");
    await cart.getByRole("button", {name: "Check", exact: true}).click();
    await cart.getByText("Discount $0.53 · Total $0.52", {exact: true}).waitFor();
    await cart.getByRole("combobox", {name: "Test card"}).selectOption("TEST-DECLINE");
    await cart.getByRole("button", {name: "Place order", exact: true}).click();
    await cart.getByText("The test card was declined. Your failed order is in My orders.").waitFor();
    await cart.getByRole("combobox", {name: "Test card"}).selectOption("TEST-APPROVE");
    await cart.getByRole("button", {name: "Place order", exact: true}).click();
    await buyer.getByText("Order placed successfully.").waitFor();
    await buyer.locator("#buyer-orders").getByText("Paid", {exact: true}).waitFor();

    await seller.getByRole("button", {name: "Shop", exact: true}).click();
    await seller.getByRole("button", {name: "Seller desk", exact: true}).click();
    await seller.locator("#seller-orders article").filter({hasText: "Paid"})
      .getByRole("button", {name: "View details"}).click();
    const shipping = seller.locator("#order-dialog");
    await shipping.getByLabel("Tracking number").fill("SHIP-125");
    await shipping.getByRole("button", {name: "Mark shipped"}).click();
    await seller.locator("#seller-orders").getByText("Shipped", {exact: true}).waitFor();

    await buyer.getByRole("button", {name: "My orders", exact: true}).click();
    await buyer.locator("#buyer-orders").getByText("Shipped", {exact: true}).waitFor();
    await buyer.locator("#buyer-orders article").filter({hasText: "Shipped"})
      .getByRole("button", {name: "View details"}).click();
    await buyer.locator("#order-dialog").getByRole("button", {name: "Confirm delivery"}).click();
    await buyer.locator("#buyer-orders").getByText("Delivered", {exact: true}).waitFor();
    await buyer.getByRole("button", {name: "Account", exact: true}).click();
    const account = buyer.locator("#account-dialog");
    await account.getByRole("button", {name: /Apply to sell/}).click();
    await account.getByLabel("Store name").waitFor();
    assert.equal(await account.getByLabel("Current password").isVisible(), false);
    await account.getByRole("button", {name: "Back to account"}).click();
    await account.getByRole("button", {name: /Change password/}).click();
    await account.getByLabel("Current password").waitFor();
    assert.equal(await account.getByLabel("Store name").isVisible(), false);
    assert.equal(await buyer.locator('a[href="/openapi.json"]').count(), 0);

    const mobile = await browser.newPage({ignoreHTTPSErrors: true, viewport: {width: 390, height: 844}});
    const fragment = '<img src=x onerror="window.fragmentXss=1">';
    await mobile.goto(base + "/#" + encodeURIComponent(fragment));
    await mobile.getByRole("heading", {name: product, exact: true}).waitFor();
    assert.ok(await mobile.locator("#products img").count() >= 5);
    assert.equal(await mobile.locator('#products img[onerror]').count(), 0);
    assert.equal(await mobile.evaluate(() => window.fragmentXss), undefined);
    assert.equal(await mobile.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    assert.deepEqual(jsErrors, []);
    if (process.env.MARKET_FINANCE_TICKET) {
      const staff = await browser.newPage({ignoreHTTPSErrors: true});
      await staff.goto(base);
      await staff.getByRole("button", {name: "Sign in", exact: true}).click();
      await staff.locator("#login-email").fill("finance@market.example");
      await staff.locator("#login-password").fill("Ledger Finance 2026!");
      await staff.locator("#login").getByRole("button", {name: "Sign in", exact: true}).click();
      await staff.locator("#enrollment-ticket").fill(process.env.MARKET_FINANCE_TICKET);
      await staff.getByRole("button", {name: "Set up authenticator", exact: true}).click();
      await staff.locator("#mfa-code").waitFor({state: "visible"});
      const secret = await staff.locator("#mfa-secret").textContent();
      assert.match(secret, /^[A-Z2-7]{32}$/);
      await staff.locator("#mfa-code").fill(totp(secret));
      await staff.getByRole("button", {name: "Verify and sign in", exact: true}).click();
      await staff.locator("#mfa-recovery-codes").waitFor({state: "visible"});
      assert.equal((await staff.locator("#mfa-recovery-codes").textContent()).split("\n").length, 10);
      await staff.getByRole("button", {name: "I saved my recovery codes", exact: true}).click();
      assert.equal((await staff.request.get(base + "/api/v1/finance/payments")).status(), 200);
      await staff.close();
    }
    assert.ok(mediaRequests.length > 0);
    for (const headers of await Promise.all(mediaRequests)) {
      assert.equal(headers.cookie, undefined);
      assert.equal(headers.authorization, undefined);
    }
    if (process.env.MARKET_SCREENSHOT_DIR) {
      await draft.getByRole('button', {name: 'Unpublish', exact: true}).click();
      await draft.getByRole('button', {name: 'Publish', exact: true}).waitFor();
      await mobile.reload();
      await mobile.getByRole('heading', {name: product, exact: true}).waitFor();
      await mobile.screenshot({path: path.join(process.env.MARKET_SCREENSHOT_DIR, 'store-mobile.png'), fullPage: true});
      const desktop = await browser.newPage({ignoreHTTPSErrors: true, viewport: {width: 1366, height: 960}});
      await desktop.goto(base);
      await desktop.getByRole('heading', {name: product, exact: true}).waitFor();
      await desktop.screenshot({path: path.join(process.env.MARKET_SCREENSHOT_DIR, 'store-desktop.png'), fullPage: true});
    }
    console.log("Browser QA passed: loaded photos, upload, removal, replacement, product details, cart, account panels, purchase, fulfillment, XSS" + (process.env.MARKET_FINANCE_TICKET ? ", staff MFA and cookie-free media." : "."));
  } finally {
    await browser.close();
  }
}
main().catch((error) => { console.error(error); process.exitCode = 1; });
