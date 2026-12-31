function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

export async function onRequestPost({ request, env }) {
  const botToken = env.EITAA_BOT_TOKEN;
  if (!botToken) {
    return json(503, { ok: false, error: "تنظیم امن سرور کامل نشده است." });
  }

  const raw = await request.text();
  if (!raw || raw.length > 20000) {
    return json(400, { ok: false, error: "داده ورود خالی یا بیش از حد بزرگ است." });
  }

  try {
    const params = new URLSearchParams(raw);
    const entries = [...params.entries()];
    const keys = entries.map(([key]) => key);
    if (new Set(keys).size !== keys.length) {
      return json(400, { ok: false, error: "پارامتر تکراری در داده ورود وجود دارد." });
    }

    const receivedHash = params.get("hash");
    if (!receivedHash || !/^[a-f0-9]{64}$/i.test(receivedHash)) {
      return json(401, { ok: false, error: "هش ورود معتبر نیست." });
    }

    params.delete("hash");
    const dataCheckString = [...params.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    const encoder = new TextEncoder();
    const secretKey = await crypto.subtle.importKey(
      "raw", encoder.encode("WebAppData"),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
    );
    const secret = await crypto.subtle.sign(
      "HMAC", secretKey, encoder.encode(botToken)
    );
    const signingKey = await crypto.subtle.importKey(
      "raw", secret,
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
    );
    const calculated = new Uint8Array(await crypto.subtle.sign(
      "HMAC", signingKey, encoder.encode(dataCheckString)
    ));
    const supplied = new Uint8Array(
      receivedHash.match(/.{2}/g).map(x => parseInt(x, 16))
    );

    let diff = calculated.length ^ supplied.length;
    for (let i = 0; i < calculated.length; i++) {
      diff |= calculated[i] ^ (supplied[i] || 0);
    }
    if (diff !== 0) {
      return json(401, { ok: false, error: "اعتبارسنجی امنیتی ورود ناموفق بود." });
    }

    const authDate = Number(params.get("auth_date"));
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isInteger(authDate) || authDate <= 0 ||
        authDate > now + 60 || now - authDate > 86400) {
      return json(401, { ok: false, error: "زمان داده ورود معتبر نیست." });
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
}
