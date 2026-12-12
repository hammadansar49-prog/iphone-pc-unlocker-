// Shared helpers for the KeyLink web pages (link / remote unlock).
const KL = (() => {
  const $ = (id) => document.getElementById(id);
  const b64u = (buf) => {
    let s = ""; new Uint8Array(buf).forEach((c) => (s += String.fromCharCode(c)));
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const unb64u = (s) => {
    s = s.replace(/-/g, "+").replace(/_/g, "/"); while (s.length % 4) s += "=";
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  };
  const hex = (a) => Array.from(a, (x) => x.toString(16).padStart(2, "0")).join("");
  // Minimal CBOR decoder (attestation object / COSE key).
  const cbor = (buf) => {
    let p = 0; const d = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const len = (ai) => {
      if (ai < 24) return ai; if (ai === 24) return d.getUint8(p++);
      if (ai === 25) { const v = d.getUint16(p); p += 2; return v; }
      if (ai === 26) { const v = d.getUint32(p); p += 4; return v; }
      throw new Error("CBOR");
    };
    const item = () => {
      const b = d.getUint8(p++), mt = b >> 5, ai = b & 31;
      if (mt === 0) return len(ai);
      if (mt === 1) return -1 - len(ai);
      if (mt === 2) { const n = len(ai); const v = buf.slice(p, p + n); p += n; return v; }
      if (mt === 3) { const n = len(ai); const v = new TextDecoder().decode(buf.slice(p, p + n)); p += n; return v; }
      if (mt === 4) { const n = len(ai), a = []; for (let i = 0; i < n; i++) a.push(item()); return a; }
      if (mt === 5) { const n = len(ai), m = new Map(); for (let i = 0; i < n; i++) { const k = item(); m.set(k, item()); } return m; }
      if (mt === 7) return ai === 21;
      throw new Error("CBOR");
    };
    return item();
  };
  // "#<sid>~<pc name>"
  const parseHash = () => {
    const h = decodeURIComponent(location.hash.slice(1));
    const i = h.indexOf("~");
    return i < 0 ? [h, ""] : [h.slice(0, i), h.slice(i + 1).slice(0, 40)];
  };
  const validSid = (s) => /^[A-Za-z0-9_-]{22}$/.test(s || "");
  // Delivery to the PC through ntfy.sh (the PC verifies the signature itself).
  const send = async (sid, text) => {
    const r = await fetch("https://ntfy.sh/keylink-" + sid, { method: "POST", body: text });
    if (!r.ok) throw new Error("Could not reach the PC (" + r.status + "). Check your internet connection.");
  };
  const busy = (on, msg) => { $("b").disabled = on; if (msg) $("b").textContent = msg; $("lock").classList.toggle("spin", on); };
  const done = (title, msg) => {
    $("lock").classList.remove("spin"); $("lock").classList.add("open");
    $("t").textContent = title; $("m").textContent = msg; $("b").remove();
  };
  const fail = (msg, fatal) => {
    $("lock").classList.remove("spin");
    $("m").innerHTML = ""; const s = document.createElement("span"); s.className = "err"; s.textContent = msg; $("m").appendChild(s);
    const b = $("b"); if (b) { b.disabled = !!fatal; b.textContent = fatal ? "Unavailable" : "Try again"; }
  };
  return { b64u, unb64u, hex, cbor, parseHash, validSid, send, busy, done, fail };
})();
