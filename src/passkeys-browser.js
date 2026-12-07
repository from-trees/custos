export const passkeyScript = String.raw`
"use strict";
(() => {
  const available = () => typeof PublicKeyCredential === "function" && !!navigator.credentials;
  const decode = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const encode = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  function requestOptions(options) {
    return typeof PublicKeyCredential.parseRequestOptionsFromJSON === "function"
      ? PublicKeyCredential.parseRequestOptionsFromJSON(options)
      : { ...options, challenge: decode(options.challenge) };
  }
  function creationOptions(options) {
    return typeof PublicKeyCredential.parseCreationOptionsFromJSON === "function"
      ? PublicKeyCredential.parseCreationOptionsFromJSON(options)
      : { ...options, challenge: decode(options.challenge), user: { ...options.user, id: decode(options.user.id) },
          excludeCredentials: options.excludeCredentials.map(entry => ({ ...entry, id: decode(entry.id) })) };
  }
  function serialize(credential) {
    if (typeof credential.toJSON === "function") return credential.toJSON();
    const raw = credential.response;
    const response = { clientDataJSON: encode(raw.clientDataJSON) };
    if ("attestationObject" in raw) {
      response.attestationObject = encode(raw.attestationObject);
    } else {
      response.authenticatorData = encode(raw.authenticatorData);
      response.signature = encode(raw.signature);
      response.userHandle = raw.userHandle ? encode(raw.userHandle) : null;
    }
    return { id: credential.id, rawId: encode(credential.rawId), type: credential.type,
      clientExtensionResults: credential.getClientExtensionResults(), response };
  }
  async function post(path, body, signal) {
    const reply = await fetch(path, { method: "POST", body: new URLSearchParams(body), signal });
    if (!reply.ok) throw Error("Passkey request failed");
    return reply.json();
  }

  const login = document.querySelector("#passkey-login");
  if (login) {
    const fallback = document.querySelector("#email-login");
    const status = login.querySelector("[data-passkey-status]");
    const cancel = login.querySelector("[data-passkey-cancel]");
    const retry = login.querySelector("[data-passkey-retry]");
    const returnTo = login.querySelector("[name=return_to]").value;
    let active, options, optionsReceived;
    function showEmail() {
      fallback.hidden = false;
      cancel.hidden = true;
      status.textContent = "";
      retry.hidden = !available();
      login.hidden = retry.hidden;
    }
    async function signIn() {
      if (active) return;
      const controller = new AbortController();
      active = controller;
      const timeout = setTimeout(() => controller.abort(), 65000);
      login.hidden = false;
      fallback.hidden = true;
      retry.hidden = true;
      cancel.hidden = false;
      status.textContent = "Looking for a passkey…";
      try {
        // Reuse a recent unused challenge on a click so Safari can prompt
        // while the user activation is still present.
        if (!options || Date.now() - optionsReceived >= 110000) {
          options = await post("/passkeys/start", { return_to: returnTo }, controller.signal);
          optionsReceived = Date.now();
        }
        const credential = await navigator.credentials.get({
          publicKey: requestOptions(options), signal: controller.signal,
        });
        if (!credential) throw Error("No passkey");
        cancel.hidden = true;
        options = null;
        const result = await post("/passkeys/verify", { credential: JSON.stringify(serialize(credential)) }, controller.signal);
        location.assign(result.returnTo);
      } catch {
        showEmail();
      } finally {
        clearTimeout(timeout);
        active = null;
      }
    }
    cancel.addEventListener("click", () => active?.abort());
    retry.addEventListener("click", signIn);
    if (available()) signIn();
    else showEmail();
  }

  const enrollment = document.querySelector("#passkey-enrollment");
  if (enrollment) {
    const create = enrollment.querySelector("[data-passkey-create]");
    const forward = enrollment.querySelector("[data-passkey-continue]");
    const status = enrollment.querySelector("[data-passkey-status]");
    async function enroll() {
      create.disabled = true;
      status.textContent = "";
      let credential;
      try {
        credential = await navigator.credentials.create({
          publicKey: creationOptions(JSON.parse(enrollment.dataset.options)),
        });
        if (!credential) throw Error("No passkey");
      } catch {
        status.textContent = "Passkey creation was cancelled or unavailable. Try again or continue.";
        create.disabled = false;
        return;
      }
      try {
        await post("/passkeys/register", { credential: JSON.stringify(serialize(credential)) });
        location.assign(forward.href);
      } catch {
        status.textContent = "Custos couldn’t save the passkey. Continue to finish signing in.";
      }
    }
    create.addEventListener("click", enroll);
    if (available()) enroll();
    else {
      create.hidden = true;
      status.textContent = "Passkeys aren’t available in this browser.";
    }
  }
})();
`;
