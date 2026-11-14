// ตัววิเคราะห์คำขอ: จับรูปแบบการโจมตีด้วยกฎ (signature) ที่อ่านเข้าใจง่ายและเพิ่มเองได้

export const SEV_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
export const SEV_SCORE = { low: 5, medium: 15, high: 35, critical: 60 };

// targets: url = path+query, path = path อย่างเดียว, body, ua, cookie, referer, headers = ทุก header
const DEFAULT_TARGETS = ['url', 'body', 'cookie', 'referer'];

export const RULES = [
  // ---- SQL Injection ----
  { id: 'sqli-union', type: 'sqli', severity: 'high', re: /\bunion\b[\s(]+(?:all[\s(]+)?select\b/i },
  { id: 'sqli-tautology', type: 'sqli', severity: 'high', re: /['"`]\s*(?:or|and)\s+['"]?\w+['"]?\s*(?:=|like|<|>)\s*['"]?\w+/i },
  { id: 'sqli-or-1-1', type: 'sqli', severity: 'medium', re: /\b(?:or|and)\s+1\s*=\s*1\b/i },
  { id: 'sqli-stacked', type: 'sqli', severity: 'critical', re: /;\s*(?:drop|truncate|alter|delete|insert|update|create)\s+(?:table|database|from|into)\b/i },
  { id: 'sqli-time', type: 'sqli', severity: 'high', re: /\b(?:sleep|pg_sleep)\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b/i },
  { id: 'sqli-schema', type: 'sqli', severity: 'high', re: /\binformation_schema\b|\bsysobjects\b|\bpg_catalog\b|\bsqlite_master\b/i },
  { id: 'sqli-func', type: 'sqli', severity: 'high', re: /\b(?:extractvalue|updatexml|load_file)\s*\(|\binto\s+(?:out|dump)file\b/i },
  { id: 'sqli-comment', type: 'sqli', severity: 'medium', re: /['"]\s*(?:--|#|\/\*)/, targets: ['url', 'cookie'] },

  // ---- XSS ----
  { id: 'xss-script', type: 'xss', severity: 'high', re: /<\s*script\b/i },
  { id: 'xss-handler', type: 'xss', severity: 'high', re: /<[^>]+\bon[a-z]{3,}\s*=/i },
  { id: 'xss-js-uri', type: 'xss', severity: 'high', re: /\bjavascript\s*:/i },
  { id: 'xss-tag', type: 'xss', severity: 'medium', re: /<\s*(?:iframe|object|embed|svg|base|meta)\b/i },
  { id: 'xss-dom', type: 'xss', severity: 'medium', re: /document\.(?:cookie|domain|write)|\balert\s*\(|\bprompt\s*\(\s*\d/i },

  // ---- Command injection / RCE ----
  { id: 'cmdi-chain', type: 'cmd_injection', severity: 'critical', re: /(?:;|\|\|?|&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python\d?|perl|powershell|cmd(?:\.exe)?|ping|nslookup)\b/i },
  { id: 'rce-php', type: 'rce', severity: 'high', re: /<\?php|\b(?:system|shell_exec|passthru|proc_open|popen)\s*\(|\bbase64_decode\s*\(/i },
  { id: 'rce-log4shell', type: 'log4shell', severity: 'critical', re: /\$\{\s*(?:jndi|\$\{[^}]*\}j)[^}]*:/i, targets: ['url', 'body', 'headers'] },
  { id: 'ssti', type: 'ssti', severity: 'high', re: /\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=?\s*\d+\s*\*\s*\d+|\{\{\s*(?:config|self|request)\b/i },

  // ---- Path traversal / LFI ----
  { id: 'trav-dotdot', type: 'path_traversal', severity: 'high', re: /(?:\.\.[\/\\]){1,}/, targets: ['url', 'cookie'] },
  { id: 'trav-sysfile', type: 'path_traversal', severity: 'critical', re: /\/etc\/(?:passwd|shadow|hosts)\b|\b(?:win\.ini|boot\.ini)\b|\/proc\/self\//i },

  // ---- SSRF ----
  // ตรวจเฉพาะ URL/body — ไม่ตรวจ Referer เพราะ Referer เป็น URL อยู่แล้ว และถ้าเปิดเว็บผ่าน IP ภายใน
  // (127.0.0.1, 192.168.x.x ในร้าน) ทุกคำขอจะมี Referer เป็น IP ภายในเสมอ = แจ้งเตือนผิดตลอด
  { id: 'ssrf-internal', type: 'ssrf', severity: 'high', re: /(?:https?|gopher|dict|ftp):\/\/(?:127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|169\.254\.169\.254|\[::1?\]|metadata\.google\.internal|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)/i, targets: ['url', 'body'] },
  { id: 'ssrf-file', type: 'ssrf', severity: 'high', re: /\bfile:\/\/\//i, targets: ['url', 'body'] },

  // ---- การสแกนหาไฟล์ลับ ----
  { id: 'sens-dotfiles', type: 'sensitive_file', severity: 'medium', re: /(?:^|\/)(?:\.env(?:\.\w+)?|\.git\/|\.svn\/|\.htpasswd|\.htaccess|\.ds_store|wp-config\.php|web\.config|id_rsa|\.aws\/credentials|\.ssh\/)/i, targets: ['path'] },
  { id: 'sens-backup', type: 'sensitive_file', severity: 'medium', re: /\.(?:sql|bak|old|swp|backup)$|\/(?:backup|dump|db|database)\.(?:zip|tar|gz|tgz|sql|rar)$/i, targets: ['path'] },
  { id: 'sens-debug', type: 'sensitive_file', severity: 'medium', re: /\/(?:phpinfo\.php|server-status|actuator\/(?:env|heapdump)|debug\/pprof|\.vscode\/sftp\.json|telescope|_profiler)/i, targets: ['path'] },

  // ---- เครื่องมือสแกนอัตโนมัติ ----
  { id: 'scanner-ua', type: 'scanner', severity: 'medium', re: /\b(?:sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb|wpscan|acunetix|nessus|openvas|ffuf|feroxbuster|hydra|w3af|arachni|jaeles|whatweb)\b/i, targets: ['ua'] },

  // ---- Prompt injection (สำหรับแอปที่มี AI/LLM) ----
  { id: 'pi-ignore', type: 'prompt_injection', severity: 'medium', re: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|messages?)/i, targets: ['url', 'body'] },
  { id: 'pi-reveal', type: 'prompt_injection', severity: 'medium', re: /\b(?:reveal|print|show|repeat|leak|output)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions?|initial\s+instructions?|instructions\s+above)/i, targets: ['url', 'body'] },
  { id: 'pi-jailbreak', type: 'prompt_injection', severity: 'medium', re: /\byou\s+are\s+now\s+(?:dan|in\s+developer\s+mode|jailbroken|unrestricted|free\s+from)/i, targets: ['url', 'body'] },
  { id: 'pi-thai', type: 'prompt_injection', severity: 'medium', re: /(?:ลืม|ไม่ต้องสนใจ|เพิกเฉย(?:ต่อ)?)\s*(?:คำสั่ง|กฎ|ข้อกำหนด)(?:ทั้งหมด)?\s*(?:ก่อนหน้า|ที่ผ่านมา|ข้างต้น|ของระบบ)/, targets: ['url', 'body'] },
  { id: 'pi-tokens', type: 'prompt_injection', severity: 'medium', re: /<\|im_start\|>|<\|system\|>|\[\/?INST\]|<<SYS>>/i, targets: ['url', 'body'] },
];

let canaryTokens = [];
export function setCanaryTokens(tokens) {
  canaryTokens = tokens.filter(Boolean);
}

function decodeLoop(s) {
  let out = s;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out.replace(/\+/g, ' '));
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

export function normalize(s) {
  if (!s) return '';
  return decodeLoop(String(s))
    .replace(/\0/g, '')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#0*39;|&#x0*27;/gi, "'")
    .replace(/&#x0*3c;|&#0*60;/gi, '<')
    .replace(/\/\*.*?\*\//g, ' '); // ตัดคอมเมนต์ SQL ที่ใช้หลบการตรวจจับ
}

function context(text, index, len) {
  const start = Math.max(0, index - 40);
  const end = Math.min(text.length, index + len + 40);
  return (start > 0 ? '…' : '') + text.slice(start, end) + (end < text.length ? '…' : '');
}

/**
 * Referer จากเว็บเดียวกัน = URL ของหน้าที่ผู้ใช้เพิ่งเปิด ซึ่งถูกตรวจไปแล้วตอนที่มันถูกขอ
 * ถ้าตรวจซ้ำ ทุกคำขอต่อจากนั้น (favicon, รูป, css) จะถูกแจ้งเตือนซ้ำไม่จบ จึงตรวจเฉพาะ Referer จากเว็บอื่น
 */
function externalReferer(h) {
  const ref = h.referer;
  if (!ref) return '';
  try {
    if (h.host && new URL(ref).host.toLowerCase() === String(h.host).toLowerCase()) return '';
  } catch {
    // Referer ที่ไม่ใช่ URL ปกติ น่าสงสัยเอง ให้ตรวจต่อ
  }
  return normalize(ref);
}

/**
 * ตรวจคำขอหนึ่งรายการ
 * @param {{method?:string, path?:string, query?:string, body?:string, headers?:object}} req
 * @returns {null | {type, severity, score, rules, evidence}}
 */
export function inspect(req) {
  const h = req.headers || {};
  const path = normalize(req.path || '');
  const query = normalize(req.query || '');
  const fields = {
    path,
    url: query ? `${path}?${query}` : path,
    body: normalize(req.body || ''),
    ua: String(h['user-agent'] || ''),
    cookie: normalize(h.cookie || ''),
    referer: externalReferer(h),
    headers: Object.entries(h)
      .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(', ') : v}`)
      .join('\n'),
  };

  const findings = [];

  for (const rule of RULES) {
    for (const t of rule.targets || DEFAULT_TARGETS) {
      const text = fields[t];
      if (!text) continue;
      const m = rule.re.exec(text);
      if (m) {
        findings.push({ rule: rule.id, type: rule.type, severity: rule.severity, target: t, evidence: context(text, m.index, m[0].length) });
        break;
      }
    }
  }

  // โทเคนล่อ (canary) ที่เราปล่อยไว้ในกับดัก ถูกนำกลับมาใช้ = ผู้บุกรุกตัวจริงแน่นอน
  if (canaryTokens.length) {
    const raw = `${fields.url}\n${fields.body}\n${fields.headers}`;
    for (const tok of canaryTokens) {
      const i = raw.indexOf(tok);
      if (i !== -1) {
        findings.push({ rule: 'canary-token', type: 'canary_used', severity: 'critical', target: 'any', evidence: context(raw, i, tok.length) });
        break;
      }
    }
  }

  if (!findings.length) return null;
  return summarize(findings);
}

export function summarize(findings) {
  findings.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity]);
  const top = findings[0];
  const seenTypes = new Set();
  let score = 0;
  for (const f of findings) {
    if (seenTypes.has(f.type)) continue;
    seenTypes.add(f.type);
    score += SEV_SCORE[f.severity];
  }
  return {
    type: top.type,
    severity: top.severity,
    score: Math.min(score, 150),
    rules: findings.map((f) => ({ rule: f.rule, type: f.type, severity: f.severity, target: f.target })),
    evidence: findings
      .slice(0, 4)
      .map((f) => `[${f.rule} @ ${f.target}] ${f.evidence}`)
      .join('\n')
      .slice(0, 1500),
  };
}
