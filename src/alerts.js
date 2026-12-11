import { config } from './config.js';
import { runtime } from './bus.js';
import { SEV_RANK, cvesForRules } from './detector.js';
import { kevEntry } from './kev.js';
import { labelOf } from './defense.js';

const SEV_TH = { low: 'ต่ำ', medium: 'กลาง', high: 'สูง', critical: 'วิกฤต' };
const SEV_ICON = { low: 'ℹ️', medium: '⚠️', high: '🔶', critical: '🚨' };
const ACTION_TH = { blocked: 'บล็อกแล้ว', logged: 'บันทึกไว้ (ไม่ได้บล็อก)', honeypot: 'ติดกับดัก', allowed: 'ปล่อยผ่าน' };

const cooldown = new Map(); // `${ip}|${type}` -> last sent

function channels() {
  const a = config.alerts;
  const list = [];
  if (a.discord?.webhookUrl) list.push(['discord', (text) => post(a.discord.webhookUrl, { content: text.slice(0, 1900) })]);
  if (a.telegram?.botToken && a.telegram?.chatId)
    list.push(['telegram', (text) => post(`https://api.telegram.org/bot${a.telegram.botToken}/sendMessage`, { chat_id: a.telegram.chatId, text })]);
  if (a.line?.channelAccessToken && a.line?.to)
    list.push([
      'line',
      (text) =>
        post('https://api.line.me/v2/bot/message/push', { to: a.line.to, messages: [{ type: 'text', text: text.slice(0, 4900) }] }, {
          Authorization: `Bearer ${a.line.channelAccessToken}`,
        }),
    ]);
  return list;
}

export function configuredChannels() {
  const names = channels().map(([n]) => n);
  if (config.alerts.webhook?.url) names.push('webhook');
  return names;
}

async function post(url, payload, headers = {}) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

// การโจมตีที่เล็งช่องโหว่ในรายการ CISA KEV (มีคนใช้โจมตีจริงแล้ว) -> บอกในข้อความแจ้งเตือนด้วย
function kevLine(ev) {
  const listed = cvesForRules(ev.rules).filter((c) => kevEntry(c));
  if (!listed.length) return [];
  const ransom = listed.some((c) => kevEntry(c).ransomware);
  return [`🚨 เล็งช่องโหว่ที่ถูกโจมตีจริง (CISA KEV): ${listed.join(', ')}${ransom ? ' · เคยใช้ใน ransomware' : ''}`];
}

function formatEvent(ev) {
  const req = ev.path ? `${ev.method || ''} ${ev.path}${ev.query ? '?' + ev.query : ''}`.trim().slice(0, 200) : '-';
  return [
    `${SEV_ICON[ev.severity] || '⚠️'} Sentinel: ตรวจพบ ${labelOf(ev.type)} (ระดับ${SEV_TH[ev.severity] || ev.severity})`,
    ...kevLine(ev),
    `IP: ${ev.ip}`,
    `คำขอ: ${req}`,
    `การตอบสนอง: ${ACTION_TH[ev.action] || ev.action || '-'}`,
    `แหล่งข้อมูล: ${ev.source || '-'}`,
    `เวลา: ${new Date(ev.ts).toLocaleString('th-TH')}`,
  ].join('\n');
}

function dispatch(text, payload) {
  for (const [name, send] of channels()) {
    send(text)
      .then(() => runtime.alertsSent++)
      .catch((err) => {
        runtime.alertErrors++;
        console.warn(`[alert] ส่งแจ้งเตือนทาง ${name} ไม่สำเร็จ: ${err.message}`);
      });
  }
  if (config.alerts.webhook?.url) {
    post(config.alerts.webhook.url, payload)
      .then(() => runtime.alertsSent++)
      .catch((err) => {
        runtime.alertErrors++;
        console.warn(`[alert] ส่ง webhook ไม่สำเร็จ: ${err.message}`);
      });
  }
}

export function alertEvent(ev) {
  if (SEV_RANK[ev.severity] < SEV_RANK[config.alerts.minSeverity]) return;
  const key = `${ev.ip}|${ev.type}`;
  const now = Date.now();
  if (now - (cooldown.get(key) || 0) < config.alerts.cooldownSec * 1000) return;
  cooldown.set(key, now);
  if (cooldown.size > 5000) for (const [k, t] of cooldown) if (now - t > config.alerts.cooldownSec * 1000) cooldown.delete(k);
  dispatch(formatEvent(ev), { kind: 'event', event: ev });
}

export function alertBlock(block) {
  const until = block.expires ? new Date(block.expires).toLocaleString('th-TH') : 'ถาวร';
  dispatch(`⛔ Sentinel: บล็อก IP ${block.ip} อัตโนมัติ\nเหตุผล: ${block.reason}\nถึง: ${until}`, { kind: 'block', block });
}

// ข่าวช่องโหว่ใหม่ที่ตรงกับซอฟต์แวร์ที่เฝ้าไว้ (จาก vulnfeed.js) — ส่งรวมเป็นข้อความเดียวต่อรอบอัปเดต
export function alertVulns(text, items) {
  dispatch(text, { kind: 'vulns', items });
}

export async function testAlert() {
  const text = '✅ Sentinel: ทดสอบการแจ้งเตือน — ถ้าเห็นข้อความนี้แสดงว่าตั้งค่าถูกต้อง';
  const results = {};
  for (const [name, send] of channels()) {
    try {
      await send(text);
      results[name] = 'ok';
    } catch (err) {
      results[name] = err.message;
    }
  }
  if (config.alerts.webhook?.url) {
    try {
      await post(config.alerts.webhook.url, { kind: 'test', text });
      results.webhook = 'ok';
    } catch (err) {
      results.webhook = err.message;
    }
  }
  return results;
}
