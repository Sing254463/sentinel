// รายงานผลตรวจความปลอดภัยเว็บ แบบพร้อมพิมพ์ (A4) / บันทึกเป็น PDF จากเบราว์เซอร์
import { KB } from './scans.js';
import { DEFENSE } from './defense.js';
import { kevLink, nvdLink } from './kev.js';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const SEV_TH = { high: 'สูง', medium: 'กลาง', low: 'ต่ำ', info: 'ข้อมูล', pass: 'ผ่าน' };
const KIND_TH = { check: 'ตรวจหน้าเว็บครั้งเดียว (Sentinel)', zap: 'นำเข้าจากรายงาน OWASP ZAP', session: 'เฝ้าขณะใช้งาน (Sentinel)', exploit: 'ยิงทดสอบช่องโหว่ active (nuclei)' };
const GRADE_NOTE = { A: 'ดีมาก', B: 'ดี มีจุดเล็กน้อยควรปรับ', C: 'พอใช้ ควรแก้ข้อระดับกลาง', D: 'ควรแก้โดยเร็ว', F: 'มีปัญหาร้ายแรง แก้ก่อนใช้งานจริง' };
const thTime = (ts) => new Date(ts).toLocaleString('th-TH', { dateStyle: 'long', timeStyle: 'short' });

// CVE ที่เกี่ยวข้อง + สถานะในรายการ CISA KEV (ช่องโหว่ที่ถูกโจมตีจริง)
function cveSection(f) {
  if (!f.cves?.length) return '';
  const listed = f.cves.filter((c) => c.kev).length;
  const row = (c) => {
    const k = c.kev;
    const links = `<a href="${esc(nvdLink(c.id))}">NVD</a>${k ? ` · <a href="${esc(kevLink(c.id))}">CISA KEV</a>` : ''}`;
    if (!k) return `<li><b>${esc(c.id)}</b> — ${f.kevLoaded ? 'ไม่อยู่ในรายการ KEV' : 'ยังไม่ได้โหลดรายการ KEV ตอนตรวจ'} · ${links}</li>`;
    return `<li><b>${esc(c.id)}</b> <span class="kev">CISA KEV</span>${k.ransomware ? ' <span class="kev ransom">ใช้ใน ransomware</span>' : ''} — ${esc([k.vendor, k.product].filter(Boolean).join(' '))}${k.name ? `: ${esc(k.name)}` : ''}
      <br><span class="muted">CISA ยืนยันว่าถูกโจมตีจริงตั้งแต่ ${esc(k.dateAdded)}${k.action ? ` · สิ่งที่ CISA ให้ทำ: ${esc(k.action)}` : ''}</span> · ${links}</li>`;
  };
  return `<h4>${listed ? `ช่องโหว่ที่ถูกโจมตีจริง (CISA KEV) ${listed} รายการ` : 'ช่องโหว่ (CVE) ที่เกี่ยวข้อง'}</h4>
    ${f.kevRaisedFrom ? `<p class="muted">ปรับจากระดับ${esc(SEV_TH[f.kevRaisedFrom] || f.kevRaisedFrom)}เป็นระดับสูง เพราะอยู่ในรายการ CISA KEV</p>` : ''}
    <ul class="refs">${f.cves.map(row).join('')}</ul>`;
}

function finding(f, i) {
  const kb = KB[f.id];
  const why = f.why || kb?.why || '';
  const fixes = f.defend?.length
    ? `<h4>วิธีป้องกัน</h4><ul>${f.defend.map((d) => `<li>${esc(d)}</li>`).join('')}</ul>`
    : kb && (kb.nextjs || kb.iis)
      ? `<h4>วิธีแก้</h4>
         ${kb.nextjs ? `<div class="fx"><span>Next.js</span><pre>${esc(kb.nextjs)}</pre></div>` : ''}
         ${kb.iis ? `<div class="fx"><span>IIS / ASP.NET</span><pre>${esc(kb.iis)}</pre></div>` : ''}`
      : f.fix
        ? `<h4>วิธีแก้${f.templateId ? ' (จาก nuclei)' : f.zapName ? ' (จาก ZAP)' : ''}</h4><p>${esc(f.fix)}</p>`
        : '';
  const refs = f.refs || kb?.refs || (f.attack && DEFENSE[f.attack]?.refs) || [];
  return `<section class="f">
    <h3><span class="n">${i}</span><span class="sev ${esc(f.severity)}">${esc(SEV_TH[f.severity] || f.severity)}</span> ${esc(f.title)}${f.cves?.some((c) => c.kev) ? ' <span class="kev">CISA KEV</span>' : ''}</h3>
    ${f.zapName && f.zapName !== f.title ? `<p class="muted">ZAP: ${esc(f.zapName)}</p>` : ''}
    ${f.detail ? `<p><b>รายละเอียด:</b> ${esc(f.detail)}</p>` : ''}
    ${why ? `<h4>ความเสี่ยง</h4><p>${esc(why)}</p>` : ''}
    ${f.urls?.length ? `<h4>พบที่</h4><ul class="mono">${f.urls.map((u) => `<li>${esc(u)}</li>`).join('')}${f.count > f.urls.length ? `<li>…และอีก ${f.count - f.urls.length} จุด</li>` : ''}</ul>` : ''}
    ${cveSection(f)}
    ${fixes}
    ${refs.length ? `<h4>อ้างอิง</h4><ul class="refs">${refs.map((r) => `<li><a href="${esc(r)}">${esc(r)}</a></li>`).join('')}</ul>` : ''}
  </section>`;
}

export function renderScanReport(s) {
  const issues = s.findings.filter((f) => f.severity !== 'pass');
  const passes = s.findings.filter((f) => f.severity === 'pass');
  const cmp = s.meta?.compare;
  const m = s.meta || {};
  const method =
    s.kind === 'session'
      ? `${KIND_TH.session} · ${Math.max(1, Math.round((m.durationMs || 0) / 60000))} นาที · ${(m.pages || []).filter((p) => p.kind === 'page').length} หน้า · ${m.requests ?? 0} คำขอ · ตรวจพบการโจมตี ${m.attacks ?? 0} ครั้ง`
      : s.kind === 'zap'
        ? `${KIND_TH.zap}${m.generated ? ` (สร้างเมื่อ ${esc(m.generated)})` : ''}`
        : `${KIND_TH.check} · HTTP ${esc(m.status)}${m.chain?.length > 1 ? ` · redirect ${m.chain.length - 1} ครั้ง` : ''}`;
  const real = issues.filter((f) => f.severity !== 'info');

  return `<!doctype html>
<html lang="th"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>รายงานความปลอดภัย ${esc(s.target)} — ${esc(new Date(s.ts).toISOString().slice(0, 10))}</title>
<style>
  @page { size: A4; margin: 16mm 14mm; }
  :root { --ink: #111; --ink2: #555; --line: #ddd; --soft: #f4f4f2; --high: #d03b3b; --medium: #e6a210; --low: #898781; --info: #2a78d6; --pass: #1a7f37; }
  * { box-sizing: border-box; }
  body { font-family: "Segoe UI", "Leelawadee UI", Tahoma, sans-serif; color: var(--ink); background: #e9e9e6; margin: 0; font-size: 13px; line-height: 1.55; }
  .page { max-width: 820px; margin: 24px auto; background: #fff; padding: 36px 40px; box-shadow: 0 2px 16px rgba(0,0,0,.12); }
  .bar { max-width: 820px; margin: 16px auto 0; display: flex; gap: 8px; justify-content: flex-end; }
  .bar button { font: inherit; padding: 8px 16px; border-radius: 8px; border: 0; background: #2a78d6; color: #fff; cursor: pointer; font-weight: 600; }
  .bar .hint { color: var(--ink2); align-self: center; font-size: 12px; margin-right: auto; }
  header.top { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid var(--ink); padding-bottom: 12px; margin-bottom: 18px; gap: 16px; }
  header.top h1 { margin: 0; font-size: 21px; }
  .brand { color: var(--ink2); font-size: 12px; text-align: right; white-space: nowrap; }
  .brand b { color: #d03b3b; font-size: 14px; }
  .meta { display: grid; grid-template-columns: 120px 1fr; gap: 3px 12px; margin: 0 0 18px; }
  .meta dt { color: var(--ink2); }
  .meta dd { margin: 0; word-break: break-all; }
  .summary { display: flex; gap: 18px; align-items: center; border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; }
  .grade { width: 64px; height: 64px; border-radius: 12px; display: grid; place-items: center; font-size: 34px; font-weight: 800; color: #fff; flex: none; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .grade.A, .grade.B { background: var(--pass); } .grade.C { background: var(--medium); } .grade.D { background: #ec835a; } .grade.F { background: var(--high); }
  .counts { display: flex; gap: 14px; flex-wrap: wrap; margin-top: 6px; }
  .sev { display: inline-block; font-size: 11px; font-weight: 700; padding: 1px 8px; border-radius: 99px; color: #fff; vertical-align: 2px; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .sev.high { background: var(--high); } .sev.medium { background: var(--medium); color: #111; } .sev.low { background: var(--low); } .sev.info { background: var(--info); } .sev.pass { background: var(--pass); }
  .cmp { background: var(--soft); border-radius: 8px; padding: 8px 12px; margin-bottom: 14px; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  h2 { font-size: 15px; margin: 22px 0 8px; padding-bottom: 4px; border-bottom: 1px solid var(--line); }
  table { width: 100%; border-collapse: collapse; }
  th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { font-size: 12px; color: var(--ink2); font-weight: 600; }
  td.c { white-space: nowrap; }
  .f { border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; margin: 10px 0; break-inside: avoid; page-break-inside: avoid; }
  .f h3 { font-size: 14px; margin: 0 0 6px; display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .f h4 { font-size: 12px; margin: 10px 0 2px; color: var(--ink2); }
  .f p { margin: 2px 0; }
  .f ul { margin: 2px 0; padding-left: 20px; }
  .n { width: 22px; height: 22px; border-radius: 50%; background: var(--ink); color: #fff; display: inline-grid; place-items: center; font-size: 11px; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .fx { margin-top: 4px; }
  .fx span { font-size: 11px; font-weight: 700; color: var(--ink2); }
  pre { margin: 2px 0 0; padding: 8px 10px; background: var(--soft); border-radius: 6px; font: 11.5px/1.45 Consolas, "Cascadia Mono", monospace; white-space: pre-wrap; word-break: break-all; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .mono { font-family: Consolas, "Cascadia Mono", monospace; font-size: 12px; word-break: break-all; }
  .muted { color: var(--ink2); }
  .refs { font-size: 11px; word-break: break-all; }
  .refs a { color: #2a78d6; }
  .kev { display: inline-block; font-size: 10.5px; font-weight: 700; padding: 0 6px; border-radius: 999px; color: #fff; background: var(--high); vertical-align: 1px; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  .kev.ransom { background: var(--ink); }
  .passes li::marker { content: '✓  '; color: var(--pass); }
  .sign { display: grid; grid-template-columns: 1fr 1fr; gap: 40px; margin-top: 40px; break-inside: avoid; }
  .sign div { border-top: 1px solid var(--ink); padding-top: 4px; text-align: center; color: var(--ink2); font-size: 12px; }
  footer { margin-top: 24px; color: var(--ink2); font-size: 11px; border-top: 1px solid var(--line); padding-top: 8px; }
  @media print {
    body { background: #fff; }
    .bar { display: none; }
    .page { box-shadow: none; margin: 0; padding: 0; max-width: none; }
    h2 { break-after: avoid; }
  }
</style></head>
<body>
<div class="bar"><span class="hint">ในหน้าต่างพิมพ์ เลือกเครื่องพิมพ์ หรือเลือก "Save as PDF / Microsoft Print to PDF" เพื่อบันทึกเป็นไฟล์</span><button onclick="window.print()">🖨 พิมพ์ / บันทึกเป็น PDF</button></div>
<div class="page">
  <header class="top">
    <div><h1>รายงานผลตรวจความปลอดภัยเว็บ</h1><div class="muted">Web Security Check Report</div></div>
    <div class="brand"><b>Sentinel</b><br>รายงานเลขที่ ${esc(s.id)}</div>
  </header>

  <dl class="meta">
    <dt>เว็บที่ตรวจ</dt><dd class="mono">${esc(s.target)}</dd>
    <dt>วันที่ตรวจ</dt><dd>${esc(thTime(s.ts))}</dd>
    <dt>วิธีตรวจ</dt><dd>${method}</dd>
    ${s.kind === 'session' && m.via ? `<dt>ตรวจผ่าน</dt><dd class="mono">${esc(m.via)}</dd>` : ''}
  </dl>

  <div class="summary">
    <div class="grade ${esc(s.grade)}">${esc(s.grade)}</div>
    <div>
      <div><b>คะแนน ${esc(s.score)}/100</b> — ${esc(GRADE_NOTE[s.grade] || '')}</div>
      <div class="counts">${['high', 'medium', 'low', 'info'].map((k) => `<span><span class="sev ${k}">${SEV_TH[k]}</span> ${s.counts[k] || 0} ข้อ</span>`).join('')}${s.counts.pass ? `<span><span class="sev pass">ผ่าน</span> ${s.counts.pass} ข้อ</span>` : ''}</div>
      <div class="muted" style="margin-top:6px">${real.length ? `ควรแก้ไข ${real.length} ข้อ (ระดับสูง/กลาง/ต่ำ) — เรียงจากสำคัญมากไปน้อยด้านล่าง` : 'ไม่พบข้อที่ต้องแก้ไข'}</div>
    </div>
  </div>

  ${
    cmp
      ? `<div class="cmp"><b>เทียบกับการตรวจครั้งก่อน:</b> แก้แล้ว ${cmp.fixed.length} ข้อ${cmp.fixed.length ? ` (${cmp.fixed.map(esc).join(', ')})` : ''} · พบใหม่ ${cmp.added.length} ข้อ${cmp.added.length ? ` (${cmp.added.map(esc).join(', ')})` : ''} · ยังเหลือ ${cmp.remaining} ข้อ</div>`
      : ''
  }

  <h2>สรุปรายการที่พบ</h2>
  ${
    issues.length
      ? `<table><thead><tr><th>#</th><th>ระดับ</th><th>รายการ</th><th>รายละเอียด</th></tr></thead><tbody>
      ${issues.map((f, i) => `<tr><td>${i + 1}</td><td class="c"><span class="sev ${esc(f.severity)}">${esc(SEV_TH[f.severity])}</span></td><td>${esc(f.title)}</td><td class="muted">${esc(f.detail || '')}</td></tr>`).join('')}
      </tbody></table>`
      : '<p>ไม่พบปัญหา</p>'
  }

  ${issues.length ? `<h2>รายละเอียดและวิธีแก้</h2>${issues.map((f, i) => finding(f, i + 1)).join('')}` : ''}

  ${passes.length ? `<h2>รายการที่ผ่านแล้ว</h2><ul class="passes">${passes.map((f) => `<li>${esc(f.title)}</li>`).join('')}</ul>` : ''}

  ${
    s.kind === 'session' && m.pages?.length
      ? `<h2>หน้าที่เปิดระหว่างเฝ้า (${m.pages.length})</h2><table><thead><tr><th>คำขอ</th><th>ผล</th><th>จำนวนครั้ง</th></tr></thead><tbody>
        ${m.pages.map((p) => `<tr><td class="mono">${esc(p.method)} ${esc(p.path)}</td><td class="c">${esc(p.status)}</td><td>${esc(p.count)}</td></tr>`).join('')}</tbody></table>`
      : ''
  }

  <h2>ขอบเขตของการตรวจ</h2>
  <p class="muted">${
    s.kind === 'zap'
      ? 'ผลมาจากเครื่องมือ OWASP ZAP นำมาแสดงและอธิบายโดย Sentinel — ครอบคลุมเฉพาะหน้าที่ ZAP เข้าถึงได้ในการตรวจครั้งนั้น'
      : 'Sentinel ตรวจจากคำตอบของเว็บ (header, cookie, สถานะ) และรูปแบบคำขอระหว่างใช้งาน โดยไม่ส่งข้อมูลโจมตี — ไม่ได้ตรวจโค้ดฝั่ง server จึงไม่ยืนยันว่าไม่มีช่องโหว่อื่น เช่น SQL Injection ในส่วนที่ไม่ได้ใช้งานระหว่างตรวจ'
  }</p>

  <div class="sign"><div>ผู้ตรวจ</div><div>ผู้รับทราบ / ผู้อนุมัติ</div></div>
  <footer>สร้างโดย Sentinel · ${esc(thTime(Date.now()))}</footer>
</div>
</body></html>`;
}
