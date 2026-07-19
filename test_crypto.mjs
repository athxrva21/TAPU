// Verify the exact Shamir + hybrid-seal logic used in index.html, in Node's webcrypto
const crypto = globalThis.crypto;
const EXP=new Uint8Array(512), LOG=new Uint8Array(256);
(function(){let x=1;for(let i=0;i<255;i++){EXP[i]=x;LOG[x]=i;x=(x<<1)^x;if(x&0x100)x^=0x11b;x&=0xff;}
for(let i=255;i<512;i++)EXP[i]=EXP[i-255];})();
const gmul=(a,b)=>(a===0||b===0)?0:EXP[LOG[a]+LOG[b]];
const gdiv=(a,b)=>a===0?0:EXP[(LOG[a]-LOG[b]+255)%255];
const hex=u=>[...u].map(b=>b.toString(16).padStart(2,"0")).join("");
const unhex=h=>new Uint8Array(h.match(/../g).map(x=>parseInt(x,16)));
function shamirSplit(secret){
  const r=crypto.getRandomValues(new Uint8Array(secret.length));
  return [1,2,3].map(x=>{const s=new Uint8Array(secret.length);
    for(let i=0;i<secret.length;i++)s[i]=secret[i]^gmul(r[i],x);return x+"-"+hex(s);});
}
function parseShare(t){const m=/^\s*([123])-([0-9a-f]+)\s*$/i.exec(t||"");
  return (m&&m[2].length%2===0)?[+m[1],unhex(m[2].toLowerCase())]:null;}
function shamirJoin(a,b){
  const pa=parseShare(a),pb=parseShare(b);
  if(!pa||!pb||pa[0]===pb[0])return null;
  const [x1,s1]=pa,[x2,s2]=pb;
  const out=new Uint8Array(s1.length);
  const l1=gdiv(x2,x1^x2),l2=gdiv(x1,x1^x2);
  for(let i=0;i<s1.length;i++)out[i]=gmul(s1[i],l1)^gmul(s2[i],l2);
  return out;
}

// 1) Shamir on random secrets, all 6 ordered pairs
for(let t=0;t<20;t++){
  const sec=crypto.getRandomValues(new Uint8Array(64));
  const sh=shamirSplit(sec);
  for(const [i,j] of [[0,1],[1,0],[0,2],[2,0],[1,2],[2,1]]){
    const back=shamirJoin(sh[i],sh[j]);
    if(hex(back)!==hex(sec)) {console.error("SHAMIR FAIL",i,j);process.exit(1);}
  }
  if(shamirJoin(sh[0],sh[0])!==null){console.error("dup share should fail");process.exit(1);}
}
console.log("shamir: 120/120 reconstructions OK, dup rejected");

// 2) full pipeline: RSA keypair -> split pkcs8 -> join -> import -> hybrid seal/open
const kp=await crypto.subtle.generateKey({name:"RSA-OAEP",modulusLength:2048,
  publicExponent:new Uint8Array([1,0,1]),hash:"SHA-256"},true,["encrypt","decrypt"]);
const pk=new Uint8Array(await crypto.subtle.exportKey("pkcs8",kp.privateKey));
const shares=shamirSplit(pk);
const joined=shamirJoin(shares[2],shares[0]);
const priv=await crypto.subtle.importKey("pkcs8",joined,{name:"RSA-OAEP",hash:"SHA-256"},false,["decrypt"]);

async function seal(obj,pub){
  const dk=await crypto.subtle.generateKey({name:"AES-GCM",length:128},true,["encrypt"]);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ct=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv},dk,
    new TextEncoder().encode(JSON.stringify(obj))));
  const raw=new Uint8Array(await crypto.subtle.exportKey("raw",dk));
  const wrapped=new Uint8Array(await crypto.subtle.encrypt({name:"RSA-OAEP"},pub,raw));
  return hex(wrapped)+"."+hex(iv)+"."+hex(ct);
}
async function open_(sealed,priv){
  const [w,iv,ct]=sealed.split(".");
  const raw=await crypto.subtle.decrypt({name:"RSA-OAEP"},priv,unhex(w));
  const dk=await crypto.subtle.importKey("raw",raw,"AES-GCM",false,["decrypt"]);
  const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:unhex(iv)},dk,unhex(ct));
  return JSON.parse(new TextDecoder().decode(pt));
}
const rec={name:"Sela Tuilagi",village:"Namara, Kadavu",template:"ab".repeat(32)};
const sealed=await seal(rec,kp.publicKey);
const opened=await open_(sealed,priv);
if(JSON.stringify(opened)!==JSON.stringify(rec)){console.error("PIPELINE FAIL");process.exit(1);}
console.log("pipeline: seal with public key -> open with Shamir-reconstructed private key OK");
console.log("share length:",shares[0].length,"chars");
