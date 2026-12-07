export async function sendCode(env, to, code, requestId) {
  try {
    const response = await env.SIGN_IN_MAIL.fetch("https://mail.internal/codes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to, code, requestId }),
      signal: AbortSignal.timeout(12000),
    });
    return response.status === 204;
  } catch {
    return false;
  }
}
