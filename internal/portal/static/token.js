const tokenField = document.querySelector("#token");
const token = window.location.hash.slice(1);

if (tokenField && /^[A-Za-z0-9_-]{43}$/.test(token)) {
  tokenField.value = token;
  document.querySelector("#token-ready").hidden = false;
  window.history.replaceState(null, "", window.location.pathname);
}
