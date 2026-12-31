const crypto = require("node:crypto");

function json(statusCode, body) {
  return {
    statusCode,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    },
    body: JSON.stringify(body)
  };
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return json(405, { ok: false, error: "فقط درخواست POST مجاز است." });
  }

  const botToken = process.env.EITAA_BOT_TOKEN;
  if (!botToken) {
    console.error("Missing EITAA_BOT_TOKEN environment variable");
    return json(503, { ok: false, error: "تنظیم امن سرور کامل نشده است." });
  }

  const raw = event.body || "";
  if (!raw || raw.length > 20000) {
    return json(400, { ok: false, error: "داده ورود خالی یا بیش از حد بزرگ است." });
  }

  try {
    const params = new URLSearchParams(raw);
    const receivedHash = params.get("hash");
    if (!receivedHash || !/^[a-f0-9]{64}$/i.test(receivedHash)) {
      return json(401, { ok: false, error: "هش ورود معتبر نیست." });
    }

    // Reject duplicate keys to avoid ambiguous parsing.
    const entries = [...params.entries()];
    const keys = entries.map(([key]) => key);
    if (new Set(keys).size !== keys.length) {
      return json(400, { ok: false, error: "پارامتر تکراری در داده ورود وجود دارد." });
    }

    params.delete("hash");
    const dataCheckString = [...params.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    // Eitaa documentation: HMAC-SHA256("WebAppData", bot_token)
    const secretKey = crypto
      .createHmac("sha256", "WebAppData")
      .update(botToken)
      .digest();

    const calculatedHash = crypto
      .createHmac("sha256", secretKey)
      .update(dataCheckString)
      .digest();

    const supplied = Buffer.from(receivedHash, "hex");
    if (supplied.length !== calculatedHash.length ||
        !crypto.timingSafeEqual(supplied, calculatedHash)) {
      return json(401, { ok: false, error: "اعتبارسنجی امنیتی ورود ناموفق بود." });
    }

    const authDateText = params.get("auth_date");
    const authDate = Number(authDateText);
    const now = Math.floor(Date.now() / 1000);
    const maxAgeSeconds = 24 * 60 * 60;
    if (!Number.isInteger(authDate) || authDate <= 0 ||
        authDate > now + 60 || now - authDate > maxAgeSeconds) {
      return json(401, { ok: false, error: "زمان داده ورود معتبر یا تازه نیست؛ اپلت را دوباره باز کن." });
    }

    let user = null;
    const userText = params.get("user");
    if (userText) {
      try { user = JSON.parse(userText); }
      catch { return json(400, { ok: false, error: "ساختار اطلاعات کاربر معتبر نیست." }); }
    }

    return json(200, {
      ok: true,
      user: user ? {
        id: user.id == null ? null : String(user.id),
        first_name: typeof user.first_name === "string" ? user.first_name : "",
        last_name: typeof user.last_name === "string" ? user.last_name : "",
        language_code: typeof user.language_code === "string" ? user.language_code : ""
      } : null,
      auth_date: authDate
    });
  } catch (error) {
    console.error("Eitaa initData validation error:", error);
    return json(400, { ok: false, error: "پردازش داده ورود با خطا روبه‌رو شد." });
  }
};
