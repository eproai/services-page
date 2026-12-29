const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }

  try {
    const { token } = await req.json();
    const secret = Deno.env.get("TURNSTILE_SECRET_KEY");

    if (!token || !secret) {
      return new Response(
        JSON.stringify({ success: false, message: "Missing CAPTCHA token or server secret." }),
        { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } },
      );
    }

    const formData = new FormData();
    formData.append("secret", secret);
    formData.append("response", token);

    const ip = req.headers.get("CF-Connecting-IP");
    if (ip) formData.append("remoteip", ip);

    const verifyRes = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: formData,
    });
    const outcome = await verifyRes.json();

    return new Response(
      JSON.stringify({
        success: Boolean(outcome.success),
        message: outcome.success ? "Verified" : "CAPTCHA verification failed.",
      }),
      {
        status: outcome.success ? 200 : 400,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      },
    );
  } catch (_err) {
    return new Response(
      JSON.stringify({ success: false, message: "Invalid verification request." }),
      { status: 400, headers: { ...corsHeaders, "Content-Type": "application/json" } },
    );
  }
});
