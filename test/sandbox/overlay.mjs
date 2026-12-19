// ทำแบบเดียวกับ buildAgent() ใน public/app.js: ต่อท้าย exe ด้วยค่าตั้ง
//   node overlay.mjs <template.exe> <out.exe> <collectorUrl> <apiKey> <customer>
import fs from 'node:fs';
const [tpl, out, url, key, customer] = process.argv.slice(2);
const b64 = (v) => {
  let bin = '';
  for (const b of new TextEncoder().encode(String(v))) bin += String.fromCharCode(b);
  return btoa(bin);
};
const body = new TextEncoder().encode(`collector=${b64(url)}\napiKey=${b64(key)}\ncustomer=${b64(customer || '')}\n`);
const tail = new Uint8Array(12);
new DataView(tail.buffer).setInt32(0, body.length, true);
tail.set(new TextEncoder().encode('SNTAGCFG'), 4);
fs.writeFileSync(out, Buffer.concat([fs.readFileSync(tpl), body, tail]));
console.log('built', out);
