const PORKBUN_BASE = "https://api.porkbun.com/api/json/v3";
const QUOTE_TTL_SECONDS = 30 * 60;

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
    domain,
    available: isAvailable(data),
    priceUsd: getPrice(data),
    premium: isPremium(data),
    registrar: "Porkbun",
    checkedAt: new Date().toISOString(),
    rawStatus: result.status ?? null,
  };
}

async function previewPurchase(domain, env) {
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

  return {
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
    rule: "No response means no purchase. Purchase requires an explicit, exact AL confirmation before expiry.",
  };
}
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
      allowed: false,
      reasons,
      checked,
    };
  }

  const quotedCost = usdToPorkbunCost(checked.priceUsd);

  const dryRun = await porkbun(
    `/domain/create/${encodeURIComponent(domain)}`,
    env,
    {
      dryRun: true,
      cost: quotedCost,
      agreeToTerms: "yes",
      autoRenew: false,
    }
  );

  const dryPrice = getPrice(dryRun) ?? checked.priceUsd;

  if (dryPrice > maxPerDomain) {
    return {
      allowed: false,
      reasons: [`Dry-run price exceeds per-domain limit of $${maxPerDomain}.`],
      checked,
      dryRun,
    };
  }

  const issuedAt = Date.now();
  const expiresAt = issuedAt + QUOTE_TTL_SECONDS * 1000;
  const finalPrice = Number(dryPrice.toFixed(2));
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

  return {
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
    rule: "No response means no purchase. Purchase requires an explicit, exact AL confirmation before expiry.",
  };
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204 });
    }

    try {
      if (
        !env.PORKBUN_API_KEY ||
        !env.PORKBUN_SECRET_KEY ||
        !env.PROXY_API_TOKEN ||
        !env.QUOTE_SIGNING_SECRET
      ) {
        return jsonResponse(
          { error: "Required Worker secrets are missing." },
          500
        );
      }

      if (!requireAuth(request, env)) {
        return jsonResponse({ error: "Unauthorized" }, 401);
      }

      const url = new URL(request.url);

      if (request.method === "GET" && url.pathname === "/health") {
        return jsonResponse({
          ok: true,
          service: "domain-hunter",
          purchaseEnabled: env.PURCHASE_ENABLED === "true",
          explicitApprovalRequired: true,
          quoteTtlMinutes: 30,
        });
      }

      if (request.method === "GET" && url.pathname === "/check") {
        const domain = normalizeDomain(url.searchParams.get("domain"));
        const error = validateDomain(domain);

        if (error) return jsonResponse({ error }, 400);

        return jsonResponse(await checkDomain(domain, env));
      }

      if (request.method === "POST" && url.pathname === "/preview") {
        const input = await request.json();
        const domain = normalizeDomain(input.domain);
        const error = validateDomain(domain);

        if (error) return jsonResponse({ error }, 400);

        return jsonResponse(await previewPurchase(domain, env));
      }

      if (request.method === "POST" && url.pathname === "/purchase") {
        if (env.PURCHASE_ENABLED !== "true") {
          return jsonResponse({ error: "Purchasing is disabled." }, 403);
        }

        const input = await request.json();
        const quote = await verifyQuoteToken(input.quoteToken, env);

        const expectedConfirmation = `AL ${quote.domain} ${quote.priceUsd.toFixed(2)}`;

        if (input.confirmation !== expectedConfirmation) {
          return jsonResponse(
            {
              error: "Exact explicit approval is required.",
              requiredConfirmation: expectedConfirmation,
            },
            409
          );
        }

        const idempotencyKey = request.headers.get("idempotency-key");

        if (!idempotencyKey || idempotencyKey.length < 16) {
          return jsonResponse(
            { error: "A unique Idempotency-Key header is required." },
            400
          );
        }

        const freshPreview = await previewPurchase(quote.domain, env);

        if (!freshPreview.allowed) {
          return jsonResponse(freshPreview, 409);
        }

        if (freshPreview.priceUsd > quote.priceUsd) {
          return jsonResponse(
            {
              error: "Price increased after approval. A new approval is required.",
              approvedPriceUsd: quote.priceUsd,
              currentPriceUsd: freshPreview.priceUsd,
            },
            409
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
          return jsonResponse(
            {
              error: "Porkbun purchase failed.",
              porkbun: data,
            },
            502
          );
        }

        return jsonResponse(
          {
            success: true,
            domain: quote.domain,
            priceUsd: freshPreview.priceUsd,
            cost: usdToPorkbunCost(freshPreview.priceUsd),
            autoRenew: false,
            purchasedAt: new Date().toISOString(),
            porkbun: data,
          },
          201
        );
      }

      return jsonResponse(
        {
          error: "Not found",
          routes: [
            "GET /health",
            "GET /check?domain=example.com",
            "POST /preview",
            "POST /purchase",
          ],
        },
        404
      );
    } catch (error) {
      return jsonResponse(
        {
          error: error instanceof Error ? error.message : String(error),
        },
        500
      );
    }
  },
};
