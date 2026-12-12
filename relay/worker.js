// KeyLink relay — Cloudflare Worker + Durable Object.
// The relay only passes messages. It cannot unlock a PC: the PC itself verifies
// the Face ID passkey signature with the public key saved during pairing.

const SID_RE = /^[A-Za-z0-9_-]{16,64}$/;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (p === "/u" || p === "/p") {
      return new Response(page(p === "/p" ? "pair" : "unlock"), {
        headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
      });
    }
    if ((p === "/api/wait" || p === "/api/answer") && req.method === "POST") {
      const sid = url.searchParams.get("sid") || "";
      if (!SID_RE.test(sid)) return new Response("bad sid", { status: 400 });
      const stub = env.BOX.get(env.BOX.idFromName(sid));
      return stub.fetch(req);
    }
    return new Response("KeyLink relay", { status: 404 });
  },
};

export class Box {
  constructor(state) {
    this.state = state;
    this.waiters = [];
  }
  async fetch(req) {
    const path = new URL(req.url).pathname;
    if (path === "/api/answer") {
      const body = await req.text();
      if (body.length > 8000) return new Response("too big", { status: 413 });
      if (await this.state.storage.get("a")) return new Response("already used", { status: 409 });
      await this.state.storage.put("a", body);
      await this.state.storage.setAlarm(Date.now() + 10 * 60 * 1000);
      this.waiters.splice(0).forEach((r) => r(body));
      return new Response("ok");
    }
    // wait (PC long-poll, max ~25s)
    let a = await this.state.storage.get("a");
    if (!a) {
      a = await new Promise((res) => {
        this.waiters.push(res);
        setTimeout(() => res(null), 25000);
      });
    }
    if (!a) return new Response(null, { status: 204 });
    return new Response(a, { headers: { "content-type": "application/json" } });
  }
  async alarm() {
    await this.state.storage.deleteAll();
  }
}

function page(mode) {
  return `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>KeyLink</title>
<style>
body{font-family:-apple-system,system-ui,sans-serif;background:#0b0d12;color:#eef;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
.c{text-align:center;padding:24px;max-width:360px}
h1{font-size:22px;margin:0 0 8px}p{color:#aab;font-size:15px}
button{font-size:18px;padding:16px 28px;border-radius:14px;border:0;background:#3b82f6;color:#fff;width:100%;margin-top:18px}
button:disabled{opacity:.5}.ok{color:#4ade80}.err{color:#f87171}
</style></head><body><div class="c">
<h1 id="t">${mode === "pair" ? "iPhone ko PC se jodein" : "PC Unlock"}</h1>
<p id="m">${mode === "pair" ? "Neeche button dabayein. Face ID se passkey banegi." : "Neeche button dabayein aur Face ID se confirm karein."}</p>
<button id="b">${mode === "pair" ? "Passkey banayein (Face ID)" : "Face ID se Unlock"}</button>
</div><script>
const MODE=${JSON.stringify(mode)};
const sid=location.hash.slice(1);
const $=id=>document.getElementById(id);
function b64u(buf){let s="";new Uint8Array(buf).forEach(c=>s+=String.fromCharCode(c));return btoa(s).replace(/\\+/g,"-").replace(/\\//g,"_").replace(/=+$/,"");}
function unb64u(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
function hex(a){return Array.from(a,x=>x.toString(16).padStart(2,"0")).join("");}
function cbor(buf){let p=0;const d=new DataView(buf.buffer,buf.byteOffset,buf.byteLength);
 function len(ai){if(ai<24)return ai;if(ai==24)return d.getUint8(p++);if(ai==25){const v=d.getUint16(p);p+=2;return v}if(ai==26){const v=d.getUint32(p);p+=4;return v}throw"cbor"}
 function item(){const b=d.getUint8(p++),mt=b>>5,ai=b&31;
  if(mt==0)return len(ai); if(mt==1)return -1-len(ai);
  if(mt==2){const n=len(ai);const v=buf.slice(p,p+n);p+=n;return v}
  if(mt==3){const n=len(ai);const v=new TextDecoder().decode(buf.slice(p,p+n));p+=n;return v}
  if(mt==4){const n=len(ai),a=[];for(let i=0;i<n;i++)a.push(item());return a}
  if(mt==5){const n=len(ai),m=new Map();for(let i=0;i<n;i++){const k=item();m.set(k,item())}return m}
  if(mt==7)return ai==21; throw"cbor"}
 const v=item();return {v,end:p};}
async function send(obj){const r=await fetch("/api/answer?sid="+encodeURIComponent(sid),{method:"POST",body:JSON.stringify(obj)});if(!r.ok)throw new Error("Relay: "+r.status+" (QR purana ho gaya? naya scan karein)");}
function done(msg){$("t").textContent="✓";$("m").innerHTML='<span class="ok">'+msg+'</span>';$("b").remove();}
function fail(e){$("m").innerHTML='<span class="err">'+(e&&e.message||e)+'</span>';$("b").disabled=false;}
if(!sid){fail("QR code se link kholein.");$("b").disabled=true;}
$("b").onclick=async()=>{$("b").disabled=true;
 try{
  if(!window.PublicKeyCredential)throw new Error("Ye browser passkey support nahi karta. Safari use karein.");
  if(MODE==="pair"){
   const cred=await navigator.credentials.create({publicKey:{
     rp:{id:location.hostname,name:"KeyLink"},
     user:{id:crypto.getRandomValues(new Uint8Array(16)),name:"PC Unlock",displayName:"PC Unlock"},
     challenge:crypto.getRandomValues(new Uint8Array(32)),
     pubKeyCredParams:[{type:"public-key",alg:-7}],
     authenticatorSelection:{residentKey:"required",userVerification:"required"},
     attestation:"none",timeout:120000}});
   const att=cbor(new Uint8Array(cred.response.attestationObject)).v;
   const ad=att.get("authData");
   const credLen=(ad[53]<<8)|ad[54];
   const cose=cbor(ad.slice(55+credLen)).v;
   if(cose.get(3)!==-7)throw new Error("Unsupported key");
   await send({x:hex(cose.get(-2)),y:hex(cose.get(-3)),cid:b64u(cred.rawId)});
   try{localStorage.setItem("cid",b64u(cred.rawId));}catch(e){}
   done("Jud gaya! Ab PC ki lock screen par QR scan karke unlock karein.");
  }else{
   const opts={challenge:unb64u(sid),rpId:location.hostname,userVerification:"required",timeout:120000};
   const a=await navigator.credentials.get({publicKey:opts});
   await send({ad:b64u(a.response.authenticatorData),cd:b64u(a.response.clientDataJSON),sig:b64u(a.response.signature),cid:b64u(a.rawId)});
   done("Bhej diya. PC unlock ho raha hai...");
  }
 }catch(e){fail(e);}
};
</script></body></html>`;
}
