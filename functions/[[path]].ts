// ABOUTME: Cloudflare Pages Function for server-side TOTP code generation.
// ABOUTME: Handles /{secret} routes to return plain-text TOTP codes directly.

// 2026-04-08: Base32 decoder for TOTP secret keys
function base32Decode(str: string): Uint8Array {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  str = str.replace(/[\s=-]/g, "").toUpperCase();
  let bits = "";
  for (const c of str) {
    const v = alphabet.indexOf(c);
    if (v < 0) continue;
    bits += v.toString(2).padStart(5, "0");
  }
  const bytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  }
  return bytes;
}

// 2026-04-08: HMAC-SHA1 using Web Crypto API
async function hmacSha1(key: Uint8Array, msg: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", k, msg);
  return new Uint8Array(sig);
}

// 2026-04-08: Generate TOTP code from secret key
async function generateTOTP(
  secret: string,
  digits: number = 6,
  period: number = 30
): Promise<{ code: string; remaining: number }> {
  const key = base32Decode(secret);
  const time = Math.floor(Date.now() / 1000 / period);
  const msg = new Uint8Array(8);
  let t = time;
  for (let i = 7; i >= 0; i--) {
    msg[i] = t & 0xff;
    t >>= 8;
  }
  const hash = await hmacSha1(key, msg);
  const offset = hash[hash.length - 1] & 0x0f;
  const code =
    (((hash[offset] & 0x7f) << 24) |
      (hash[offset + 1] << 16) |
      (hash[offset + 2] << 8) |
      hash[offset + 3]) %
    Math.pow(10, digits);
  const elapsed = (Date.now() / 1000) % period;
  const remaining = Math.ceil(period - elapsed);
  return { code: code.toString().padStart(digits, "0"), remaining };
}

// 2026-04-08: Validate Base32 secret format
function isValidBase32(str: string): boolean {
  const cleaned = str.replace(/[\s=-]/g, "").toUpperCase();
  return /^[A-Z2-7]+$/.test(cleaned) && cleaned.length >= 16;
}

export const onRequest: PagesFunction = async (context) => {
  const url = new URL(context.request.url);
  const pathParts = url.pathname.split("/").filter(Boolean);

  // 2026-04-08: Only handle single-segment paths (/{secret})
  if (pathParts.length !== 1) {
    return context.next();
  }

  const secret = pathParts[0];

  // 2026-04-08: Skip non-Base32 paths (e.g. favicon.ico, robots.txt)
  if (!isValidBase32(secret)) {
    return context.next();
  }

  // 2026-04-08: Parse optional query params for digits and period
  const digits = parseInt(url.searchParams.get("digits") || "6");
  const period = parseInt(url.searchParams.get("period") || "30");

  try {
    const { code, remaining } = await generateTOTP(secret, digits, period);

    // 2026-04-08: Support JSON response via Accept header
    const accept = context.request.headers.get("Accept") || "";
    if (accept.includes("application/json")) {
      return new Response(JSON.stringify({ code, remaining, digits, period }), {
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
          "Access-Control-Allow-Origin": "*",
        },
      });
    }

    // 2026-04-08: Default to plain text for easy copy-paste
    return new Response(code, {
      headers: {
        "Content-Type": "text/plain",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": "*",
      },
    });
  } catch {
    return new Response("Invalid secret key", { status: 400 });
  }
};
