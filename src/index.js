const PORKBUN_BASE = "https://api.porkbun.com/api/json/v3";
const QUOTE_TTL_SECONDS = 30 * 60;
const BUILD_VERSION = "approve-link-pin-v1";

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "access-control-allow-origin": "*",
      "access-control-allow-headers": "authorization, content-type, idempotency-key",
      "access-control-allow-methods": "GET, POST, OPTIONS",
    },
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

function normalizeDomain(input) {
  return String(input || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "");
}

function validateDomain(domain) {
  if (!domain.endsWith(".com")) return "Only .com domains are allowed.";
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.com$/.test(domain)) {
    return "Invalid .com domain format.";
  }
  return null;
}

function requireAuth(request, env) {
  const auth = request.headers.get("authorization") || "";
  return auth === `Bearer ${env.PROXY_API_TOKEN}`;
}

async function hmacSign(payload, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payload)
  );

  return btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function base64urlEncode(value) {
  return btoa(unescape(encodeURIComponent(JSON.stringify(value))))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

function base64urlDecode(value) {
  const padded =
    value.replaceAll("-", "+").replaceAll("_", "/") +
    "=".repeat((4 - (value.length % 4)) % 4);

  return JSON.parse(decodeURIComponent(escape(atob(padded))));
}

async function createQuoteToken(payload, env) {
  const encoded = base64urlEncode(payload);
  const signature = await hmacSign(encoded, env.QUOTE_SIGNING_SECRET);
  return `${encoded}.${signature}`;
}

async function verifyQuoteToken(token, env) {
  const [encoded, signature] = String(token || "").split(".");
  if (!encoded || !signature) throw new Error("Invalid quote token.");

  const expected = await hmacSign(encoded, env.QUOTE_SIGNING_SECRET);
  if (signature !== expected) throw new Error("Quote signature is invalid.");

  const payload = base64urlDecode(encoded);

  if (!payload.expiresAt || Date.now() > payload.expiresAt) {
    throw new Error("Quote expired. Run a new preview.");
  }

  return payload;
}

async function porkbun(path, env, body = {}) {
  const response = await fetch(`${PORKBUN_BASE}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "X-API-Key": env.PORKBUN_API_KEY,
      "X-Secret-API-Key": env.PORKBUN_SECRET_KEY,
    },
    body: JSON.stringify(body),
  });

  const text = await response.text();

  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { status: "ERROR", message: text || `HTTP ${response.status}` };
  }

  if (!response.ok) {
    throw new Error(data.message || `Porkbun HTTP ${response.status}`);
  }

  if (String(data.status || "").toUpperCase() === "ERROR") {
    throw new Error(data.message || "Porkbun returned an error.");
  }

  return data;
}

function unwrapPorkbun(result) {
  return result?.response ?? result?.data ?? result;
}

function isAvailable(result) {
  const data = unwrapPorkbun(result);

  const value =
    data?.avail ??
    data?.available ??
    data?.availability;

  if (typeof value === "boolean") return value;

  const text = String(value ?? "").toLowerCase().trim();

  return text === "yes" || text === "true" || text === "available";
}

function getPrice(result) {
  const data = unwrapPorkbun(result);

  const raw =
    data?.price ??
    data?.priceUsd ??
    data?.registrationPrice ??
    data?.registration_price ??
    data?.prices?.registration ??
    data?.prices?.register ??
    data?.pricing?.registration ??
    data?.pricing?.register;

  if (raw === null || raw === undefined || raw === "") return null;

  const cleaned = String(raw).replace(/[^0-9.]/g, "");
  const price = Number(cleaned);

  return Number.isFinite(price) ? price : null;
}

function usdToPorkbunCost(priceUsd) {
  const price = Number(priceUsd);
  const cost = Math.round(price * 100);

  if (!Number.isInteger(cost) || cost <= 0) {
    throw new Error("Cost must be a positive integer in pennies.");
  }

  return cost;
}

function isPremium(result) {
  const data = unwrapPorkbun(result);

  const value =
    data?.premium ??
    data?.isPremium ??
    data?.premiumDomain ??
    data?.is_premium;

  if (typeof value === "boolean") return value;

  const text = String(value ?? "").toLowerCase().trim();

  return text === "yes" || text === "true" || text === "premium";
}

async function checkDomain(domain, env) {
  const result = await porkbun(
    `/domain/checkDomain/${encodeURIComponent(domain)}`,
    env
  );

  const data = result.response ?? result;

  return {
    buildVersion: BUILD_VERSION,
    domain,
    available: isAvailable(data),
    priceUsd: getPrice(data),
    premium: isPremium(data),
    registrar: "Porkbun",
    checkedAt: new Date().toISOString(),
    rawStatus: result.status ?? null,
  };
}

async function previewPurchase(domain, env, origin = "") {
  const checked = await checkDomain(domain, env);
  const maxPerDomain = Number(env.MAX_DOMAIN_PRICE_USD || "15");

  const reasons = [];

  if (!checked.available) reasons.push("Domain is not available.");
  if (checked.premium) reasons.push("Premium domains are blocked.");
  if (checked.priceUsd == null) reasons.push("Price could not be verified.");

  if (checked.priceUsd != null && checked.priceUsd > maxPerDomain) {
    reasons.push(`Price exceeds per-domain limit of $${maxPerDomain}.`);
  }

  if (reasons.length) {
    return {
      buildVersion: BUILD_VERSION,
      previewUsesCreate: false,
      allowed: false,
      reasons,
      checked,
    };
  }

  const issuedAt = Date.now();
  const expiresAt = issuedAt + QUOTE_TTL_SECONDS * 1000;
  const finalPrice = Number(checked.priceUsd.toFixed(2));
  const finalCost = usdToPorkbunCost(finalPrice);
  const confirmationPhrase = `AL ${domain} ${finalPrice.toFixed(2)}`;

  const quote = {
    domain,
    priceUsd: finalPrice,
    cost: finalCost,
    issuedAt,
    expiresAt,
    autoRenew: false,
  };

  const quoteToken = await createQuoteToken(quote, env);

  const approveLink = origin
    ? `${origin}/approve?quoteToken=${encodeURIComponent(quoteToken)}`
    : null;

  const goLink = origin
    ? `${origin}/go?domain=${encodeURIComponent(domain)}`
    : null;

  return {
    buildVersion: BUILD_VERSION,
    previewUsesCreate: false,
    allowed: true,
    domain,
    priceUsd: quote.priceUsd,
    cost: quote.cost,
    maxPerDomainUsd: maxPerDomain,
    autoRenew: false,
    checkedAt: checked.checkedAt,
    expiresAt: new Date(expiresAt).toISOString(),
    confirmationPhrase,
    quoteToken,
    approveLink,
    goLink,
    rule: "Opening the link does not purchase. Purchase requires PIN and pressing the approval button before expiry.",
  };
}

async function purchaseFromQuote(quote, env, idempotencyKey) {
  const freshPreview = await previewPurchase(quote.domain, env, "");

  if (!freshPreview.allowed) {
    throw new Error(
      `Fresh preview blocked purchase: ${(freshPreview.reasons || []).join(", ")}`
    );
  }

  if (freshPreview.priceUsd > quote.priceUsd) {
    throw new Error(
      `Price increased after approval. Approved: $${quote.priceUsd.toFixed(2)}, current: $${freshPreview.priceUsd.toFixed(2)}`
    );
  }

  const result = await fetch(
    `${PORKBUN_BASE}/domain/create/${encodeURIComponent(quote.domain)}`,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "X-API-Key": env.PORKBUN_API_KEY,
        "X-Secret-API-Key": env.PORKBUN_SECRET_KEY,
        "Idempotency-Key": idempotencyKey,
      },
      body: JSON.stringify({
        dryRun: false,
        cost: usdToPorkbunCost(freshPreview.priceUsd),
        agreeToTerms: "yes",
        autoRenew: false,
      }),
    }
  );

  const text = await result.text();

  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { status: "ERROR", message: text };
  }

  if (!result.ok || String(data.status).toUpperCase() === "ERROR") {
    throw new Error(data.message || "Porkbun purchase failed.");
  }

  return {
    buildVersion: BUILD_VERSION,
    success: true,
    domain: quote.domain,
    priceUsd: freshPreview.priceUsd,
    cost: usdToPorkbunCost(freshPreview.priceUsd),
    autoRenew: false,
    purchasedAt: new Date().toISOString(),
    porkbun: data,
  };
}

function renderApprovePage(quote, quoteToken, env) {
  const price = Number(quote.priceUsd).toFixed(2);
  const expectedConfirmation = `AL ${quote.domain} ${price}`;
  const purchaseEnabled = env.PURCHASE_ENABLED === "true";

  return `<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Domain Onayı</title>
  <style>
    body { font-family: system-ui, -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 24px; background: #f6f6f6; color: #111; }
    .card { max-width: 520px; margin: 0 auto; background: white; border-radius: 18px; padding: 22px; box-shadow: 0 8px 30px rgba(0,0,0,.08); }
    .badge { display: inline-block; padding: 6px 10px; border-radius: 999px; background: ${purchaseEnabled ? "#e7f8ed" : "#fff3cd"}; font-size: 13px; margin-bottom: 16px; }
    h1 { font-size: 24px; margin: 0 0 16px; }
    .domain { font-size: 22px; font-weight: 700; word-break: break-word; margin: 14px 0; }
    .price { font-size: 32px; font-weight: 800; margin: 14px 0; }
    .muted { color: #555; font-size: 14px; line-height: 1.5; }
    input { width: 100%; box-sizing: border-box; border: 1px solid #ddd; border-radius: 14px; padding: 16px; font-size: 18px; margin-top: 16px; }
    button { width: 100%; border: 0; border-radius: 14px; padding: 16px; font-size: 18px; font-weight: 800; background: #111; color: white; margin-top: 20px; }
    .warn { background: #fff3cd; padding: 12px; border-radius: 12px; margin-top: 14px; font-size: 14px; }
    .safe { background: #e7f8ed; padding: 12px; border-radius: 12px; margin-top: 14px; font-size: 14px; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">${purchaseEnabled ? "Satın alma açık" : "Test modu: satın alma kapalı"}</div>
    <h1>Domain Alım Onayı</h1>
    <div class="domain">${escapeHtml(quote.domain)}</div>
    <div class="price">$${escapeHtml(price)}</div>
    <p class="muted">Auto-renew kapalı. Token süresi sınırlı. Linki açmak satın alma yapmaz; PIN girip butona basınca işlem denenir.</p>
    ${purchaseEnabled ? `<div class="safe">PIN girip butona basarsan gerçek satın alma denenir.</div>` : `<div class="warn">PURCHASE_ENABLED=false. PIN doğru olsa bile para çekilmez; sadece güvenlik testi yapılır.</div>`}
    <form method="POST" action="/approve">
      <input type="hidden" name="quoteToken" value="${escapeHtml(quoteToken)}">
      <input type="hidden" name="confirmation" value="${escapeHtml(expectedConfirmation)}">
      <input
        name="pin"
        inputmode="numeric"
        pattern="[0-9]{4,8}"
        placeholder="PIN"
        required
      >
      <button type="submit">${purchaseEnabled ? "AL ve satın al" : "Test et"}</button>
    </form>
  </div>
</body>
</html>`;
}

function renderMessagePage(title, message, details = "") {
  return `<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    body { font-family: system-ui, -apple-system, BlinkMacSystemFont, sans-serif; margin: 0; padding: 24px; background: #f6f6f6; color: #111; }
    .card { max-width: 520px; margin: 0 auto; background: white; border-radius: 18px; padding: 22px; box-shadow: 0 8px 30px rgba(0,0,0,.08); }
    h1 { font-size: 24px; margin: 0 0 16px; }
    p { font-size: 16px; line-height: 1.5; }
    pre { white-space: pre-wrap; background: #f3f3f3; padding: 12px; border-radius: 12px; font-size: 13px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
    ${details ? `<pre>${escapeHtml(details)}</pre>` : ""}
  </div>
</body>
</html>`;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204 });
    }

    try {
      const url = new URL(request.url);

      if (
        !env.PORKBUN_API_KEY ||
        !env.PORKBUN_SECRET_KEY ||
        !env.PROXY_API_TOKEN ||
        !env.QUOTE_SIGNING_SECRET
      ) {
        return jsonResponse(
          {
            buildVersion: BUILD_VERSION,
            error: "Required Worker secrets are missing.",
          },
          500
        );
      }

      if (url.pathname === "/go" && request.method === "GET") {
        const domain = normalizeDomain(url.searchParams.get("domain"));
        const error = validateDomain(domain);

        if (error) {
          return htmlResponse(
            renderMessagePage("Geçersiz domain", error),
            400
          );
        }

        const preview = await previewPurchase(domain, env, url.origin);

        if (!preview.allowed) {
          return htmlResponse(
            renderMessagePage(
              "ALMA",
              "Bu domain satın alma filtresinden geçmedi.",
              JSON.stringify(preview, null, 2)
            ),
            409
          );
        }

        const quote = await verifyQuoteToken(preview.quoteToken, env);

        return htmlResponse(
          renderApprovePage(quote, preview.quoteToken, env)
        );
      }

      if (url.pathname === "/approve" && request.method === "GET") {
        const quoteToken = url.searchParams.get("quoteToken") || "";
        const quote = await verifyQuoteToken(quoteToken, env);
        return htmlResponse(renderApprovePage(quote, quoteToken, env));
      }

      if (url.pathname === "/approve" && request.method === "POST") {
        const form = await request.formData();
        const quoteToken = String(form.get("quoteToken") || "");
        const confirmation = String(form.get("confirmation") || "");
        const pin = String(form.get("pin") || "");

        const quote = await verifyQuoteToken(quoteToken, env);
        const expectedConfirmation = `AL ${quote.domain} ${Number(quote.priceUsd).toFixed(2)}`;

        if (confirmation !== expectedConfirmation) {
          return htmlResponse(
            renderMessagePage(
              "Onay reddedildi",
              "Exact AL confirmation eşleşmedi. Satın alma yapılmadı."
            ),
            409
          );
        }

        if (!env.APPROVAL_PIN) {
          return htmlResponse(
            renderMessagePage(
              "PIN ayarlı değil",
              "APPROVAL_PIN secret eksik. Satın alma yapılmadı."
            ),
            500
          );
        }

        if (pin !== env.APPROVAL_PIN) {
          return htmlResponse(
            renderMessagePage(
              "PIN hatalı",
              "PIN eşleşmedi. Satın alma yapılmadı."
            ),
            403
          );
        }

        if (env.PURCHASE_ENABLED !== "true") {
          return htmlResponse(
            renderMessagePage(
              "Test başarılı",
              "PIN doğru. Approve link çalışıyor. PURCHASE_ENABLED=false olduğu için satın alma yapılmadı.",
              `Domain: ${quote.domain}\nPrice: $${Number(quote.priceUsd).toFixed(2)}\nBuild: ${BUILD_VERSION}`
            )
          );
        }

        const idempotencyKey =
          "approve-" +
          (await hmacSign(
            `purchase:${quote.domain}:${quote.priceUsd}:${quote.issuedAt}`,
            env.QUOTE_SIGNING_SECRET
          ));

        const purchase = await purchaseFromQuote(quote, env, idempotencyKey);

        return htmlResponse(
          renderMessagePage(
            "Satın alma tamamlandı",
            `${purchase.domain} başarıyla satın alındı.`,
            `Price: $${Number(purchase.priceUsd).toFixed(2)}\nAuto-renew: false\nBuild: ${BUILD_VERSION}`
          ),
          201
        );
      }

      if (!requireAuth(request, env)) {
        return jsonResponse(
          {
            buildVersion: BUILD_VERSION,
            error: "Unauthorized",
          },
          401
        );
      }

      if (request.method === "GET" && url.pathname === "/health") {
        return jsonResponse({
          ok: true,
          buildVersion: BUILD_VERSION,
          service: "domain-hunter",
          purchaseEnabled: env.PURCHASE_ENABLED === "true",
          explicitApprovalRequired: true,
          quoteTtlMinutes: 30,
          previewUsesCreate: false,
          approveLinkEnabled: true,
          goLinkEnabled: true,
          pinRequired: true,
          pinConfigured: Boolean(env.APPROVAL_PIN),
        });
      }

      if (request.method === "GET" && url.pathname === "/check") {
        const domain = normalizeDomain(url.searchParams.get("domain"));
        const error = validateDomain(domain);

        if (error) {
          return jsonResponse(
            {
              buildVersion: BUILD_VERSION,
              error,
            },
            400
          );
        }

        return jsonResponse(await checkDomain(domain, env));
      }

      if (request.method === "POST" && url.pathname === "/preview") {
        const input = await request.json();
        const domain = normalizeDomain(input.domain);
        const error = validateDomain(domain);

        if (error) {
          return jsonResponse(
            {
              buildVersion: BUILD_VERSION,
              error,
            },
            400
          );
        }

        return jsonResponse(await previewPurchase(domain, env, url.origin));
      }

      if (request.method === "POST" && url.pathname === "/purchase") {
        if (env.PURCHASE_ENABLED !== "true") {
          return jsonResponse(
            {
              buildVersion: BUILD_VERSION,
              error: "Purchasing is disabled.",
            },
            403
          );
        }

        const input = await request.json();
        const quote = await verifyQuoteToken(input.quoteToken, env);
        const expectedConfirmation = `AL ${quote.domain} ${quote.priceUsd.toFixed(2)}`;

        if (input.confirmation !== expectedConfirmation) {
          return jsonResponse(
            {
              buildVersion: BUILD_VERSION,
              error: "Exact explicit approval is required.",
              requiredConfirmation: expectedConfirmation,
            },
            409
          );
        }

        const idempotencyKey = request.headers.get("idempotency-key");

        if (!idempotencyKey || idempotencyKey.length < 16) {
          return jsonResponse(
            {
              buildVersion: BUILD_VERSION,
              error: "A unique Idempotency-Key header is required.",
            },
            400
          );
        }

        const purchase = await purchaseFromQuote(quote, env, idempotencyKey);

        return jsonResponse(purchase, 201);
      }

      return jsonResponse(
        {
          buildVersion: BUILD_VERSION,
          error: "Not found",
          routes: [
            "GET /health",
            "GET /check?domain=example.com",
            "POST /preview",
            "GET /go?domain=example.com",
            "GET /approve?quoteToken=...",
            "POST /approve",
            "POST /purchase",
          ],
        },
        404
      );
    } catch (error) {
      return jsonResponse(
        {
          buildVersion: BUILD_VERSION,
          error: error instanceof Error ? error.message : String(error),
        },
        500
      );
    }
  },
};
