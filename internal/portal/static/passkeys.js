"use strict";

const passkeyAPI = window.PublicKeyCredential;
if (window.isSecureContext && passkeyAPI?.parseCreationOptionsFromJSON &&
    passkeyAPI.parseRequestOptionsFromJSON && passkeyAPI.prototype.toJSON && navigator.credentials) {
  for (const form of document.querySelectorAll("[data-passkey]")) {
    form.hidden = false;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = form.querySelector("button[type=submit]");
      if (button.disabled) return;

      button.disabled = true;
      const error = form.querySelector("[role=alert]");
      error.hidden = true;
      const fields = new URLSearchParams(new FormData(form));
      const csrf = fields.get("csrf");
      const password = form.querySelector("[name=current_password]");
      const registering = form.dataset.passkey === "register";

      try {
        const {flow, options} = await passkeyJSON(form.action, {method: "POST", body: fields});
        if (password) password.value = "";

        const publicKey = registering
          ? passkeyAPI.parseCreationOptionsFromJSON(options.publicKey)
          : passkeyAPI.parseRequestOptionsFromJSON(options.publicKey);
        const credential = registering
          ? await navigator.credentials.create({publicKey})
          : await navigator.credentials.get({publicKey});
        if (!credential) throw new Error("No passkey was selected.");

        const result = await passkeyJSON(form.dataset.verify, {
          method: "POST",
          headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf, "X-Passkey-Flow": flow},
          body: JSON.stringify(credential.toJSON()),
        });
        window.location.assign(result.next);
      } catch (failure) {
        error.textContent = failure instanceof DOMException
          ? "The passkey request was cancelled or no compatible passkey was available."
          : failure.message;
        error.hidden = false;
        button.disabled = false;
      }
    });
  }
}

async function passkeyJSON(path, options) {
  const response = await fetch(path, {...options, credentials: "same-origin", redirect: "manual"});
  if (response.type === "opaqueredirect") {
    throw new Error("Your session expired. Reload this page and sign in again.");
  }
  if (!response.ok) {
    const message = await response.text();
    throw new Error(message.trim() || "Could not complete the passkey request.");
  }
  return response.json();
}
