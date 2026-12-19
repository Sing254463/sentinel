// ตัววิเคราะห์คำขอ: จับรูปแบบการโจมตีด้วยกฎ (signature) ที่อ่านเข้าใจง่ายและเพิ่มเองได้

import { config } from './config.js';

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
  { id: 'rce-log4shell', type: 'log4shell', severity: 'critical', re: /\$\{\s*(?:jndi|\$\{[^}]*\}j)[^}]*:/i, targets: ['url', 'body', 'headers'], cves: ['CVE-2021-44228', 'CVE-2021-45046'] },
  { id: 'ssti', type: 'ssti', severity: 'high', re: /\{\{\s*\d+\s*[*+]\s*\d+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=?\s*\d+\s*\*\s*\d+|\{\{\s*(?:config|self|request)\b/i },

  // ---- PowerShell / คำสั่งฝังตัว (fileless) — ที่ผู้โจมตีมักส่งตามหลัง RCE เช่น NemesIIS เพื่อยึดเครื่อง/ปิดแอนตี้ไวรัส ----
  // ตรวจทุกช่องทาง (url/body/cookie/headers) เพราะคำสั่งอาจฝังมาในส่วนไหนก็ได้
  { id: 'ps-encoded', type: 'powershell', severity: 'critical', re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,60}?[-\/]e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/]{16,}={0,2}/i, targets: ['url', 'body', 'cookie', 'headers'] },
  { id: 'ps-exec-flags', type: 'powershell', severity: 'high', re: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}?[-\/](?:nop|noprofile|noni|noninteractive|w(?:indowstyle)?\s+hidden|ep\s+bypass|exec(?:utionpolicy)?\s+bypass)\b/i, targets: ['url', 'body', 'cookie', 'headers'] },
  { id: 'ps-download', type: 'powershell', severity: 'critical', re: /New-Object\s+Net\.WebClient|\.Download(?:String|File|Data)\s*\(|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\biwr\s+[^\n]{0,80}?\|\s*iex/i, targets: ['url', 'body', 'cookie', 'headers'] },
  { id: 'ps-iex', type: 'powershell', severity: 'high', re: /\b(?:iex|invoke-expression)\b\s*[("'$]/i, targets: ['url', 'body', 'cookie', 'headers'] },
  { id: 'ps-obfus', type: 'powershell', severity: 'high', re: /FromBase64String\s*\(|\[Reflection\.Assembly\]|\bAmsiScanBuffer\b|\[System\.Convert\]|\bInvoke-(?:Mimikatz|Obfuscation|Shellcode|DllInjection)\b/i, targets: ['url', 'body', 'cookie', 'headers'] },
  // LOLBins: โปรแกรมปกติของ Windows ที่ถูกใช้ดาวน์โหลด/รันโค้ดจากภายนอก
  { id: 'lolbin', type: 'cmd_injection', severity: 'high', re: /\bcertutil(?:\.exe)?\b[^\n]{0,40}?-urlcache|\bbitsadmin(?:\.exe)?\b[^\n]{0,40}?\/transfer|\bmshta(?:\.exe)?\b[^\n]{0,10}?(?:https?:|vbscript:|javascript:)|\bregsvr32(?:\.exe)?\b[^\n]{0,20}?\/i:|\bwmic\b[^\n]{0,30}?process\s+call\s+create/i, targets: ['url', 'body', 'cookie', 'headers'] },

  // ---- Path traversal / LFI ----
  { id: 'trav-dotdot', type: 'path_traversal', severity: 'high', re: /(?:\.\.[\/\\]){1,}/, targets: ['url', 'cookie'] },
  { id: 'trav-sysfile', type: 'path_traversal', severity: 'critical', re: /\/etc\/(?:passwd|shadow|hosts)\b|\b(?:win\.ini|boot\.ini)\b|\/proc\/self\//i },

  // ---- SSRF ----
  // ตรวจเฉพาะ URL/body — ไม่ตรวจ Referer เพราะ Referer เป็น URL อยู่แล้ว และถ้าเปิดเว็บผ่าน IP ภายใน
  // (127.0.0.1, 192.168.x.x ในร้าน) ทุกคำขอจะมี Referer เป็น IP ภายในเสมอ = แจ้งเตือนผิดตลอด
  { id: 'ssrf-internal', type: 'ssrf', severity: 'high', re: /(?:https?|gopher|dict|ftp):\/\/(?:127\.\d+\.\d+\.\d+|localhost|0\.0\.0\.0|169\.254\.169\.254|\[::1?\]|metadata\.google\.internal|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)/i, targets: ['url', 'body'] },
  { id: 'ssrf-file', type: 'ssrf', severity: 'high', re: /\bfile:\/\/\//i, targets: ['url', 'body'] },

  // ---- Next.js / React (การโจมตีที่ระบาดปี 2025) ----
  // CVE-2025-29927: ใส่ header ภายในของ Next.js มาเองเพื่อข้าม middleware (เช่น ข้ามหน้าล็อกอิน) — ผู้ใช้จริงไม่มีวันส่ง header นี้
  { id: 'next-mw-bypass', type: 'nextjs_bypass', severity: 'critical', re: /^x-middleware-subrequest\s*:/im, targets: ['headers'], cves: ['CVE-2025-29927'] },
  // Prototype pollution / ช่องโหว่ deserialization ของ React Server Components (React2Shell, CVE-2025-55182)
  { id: 'proto-pollution', type: 'deserialization', severity: 'high', re: /__proto__|\bconstructor\s*(?:\.|\[\s*["']?|:)\s*["']?prototype\b|:constructor:constructor\b/i, targets: ['url', 'body'], cves: ['CVE-2025-55182'] },

  // ---- IIS / ASP.NET (ช่องโหว่ธันวาคม 2026) ----
  // NemesIIS (CVE-2026-142748): ยิง HTTP ครั้งเดียวได้ RCE บน IIS/ASP.NET — อาศัย cookieless session token /(X(...))/
  // ปลอม ๆ ประกอบกับโค้ด VB (HttpContext/AppendHeader/End Sub) และ path traversal ไป WinSxS\default.aspx
  // แยกจาก session token ปกติ /(S(...))/ ด้วยการต้องเจอโค้ด/traversal ตามหลัง จึงไม่เตือนผู้ใช้ทั่วไป
  { id: 'nemesiis', type: 'exploit_probe', severity: 'critical', re: /\/\([A-Za-z]\([^)]*\)\)\/[\s\S]{0,400}?(?:HttpContext|AppendHeader|End[\s+]Sub|Shared\s+Sub|WinSxS|(?:\.\.\.\/){2,})/i, targets: ['url'], cves: ['CVE-2026-142748'] },
  // iis2bleed (CVE-2026-145705): ขอ WinSxS/default.aspx ผ่าน path traversal เพื่อให้ HTTP.sys อ่านเลยขอบ -> เลขหลุด
  { id: 'iis2bleed', type: 'exploit_probe', severity: 'high', re: /(?:\.\.\.?[\/\\]){3,}[\s\S]{0,200}?(?:WinSxS|aspnet_|default\.aspx)/i, targets: ['url'], cves: ['CVE-2026-145705'] },

  // ---- Deserialization ของ .NET / Java (เว็บ ASP.NET รุ่นเก่าโดนบ่อย) ----
  { id: 'deser-gadget', type: 'deserialization', severity: 'critical', re: /\bAAEAAAD\/{5}|\brO0AB[A-Za-z0-9+/]{4}|ObjectDataProvider|TypeConfuseDelegate|ActivitySurrogateSelector|TextFormattingRunProperties|System\.Diagnostics\.Process\b|"\$type"\s*:\s*"System\.(?:Windows|Diagnostics|Management|Configuration\.Install)/, targets: ['url', 'body', 'cookie'] },

  // ---- Injection รูปแบบอื่น ----
  { id: 'xxe', type: 'xxe', severity: 'high', re: /<!ENTITY\s+[^>]*\b(?:SYSTEM|PUBLIC)\b|<!DOCTYPE\s+[^>]*\[\s*<!ENTITY/i, targets: ['url', 'body'] },
  { id: 'nosqli', type: 'nosqli', severity: 'high', re: /\[\$(?:ne|gt|gte|lt|lte|nin|regex|where|exists|expr)\]|"\$(?:ne|gt|gte|lt|lte|nin|regex|where|expr)"\s*:/i, targets: ['url', 'body', 'cookie'] },
  { id: 'crlf', type: 'crlf', severity: 'high', re: /[\r\n]\s*(?:set-cookie|location|content-type|content-length|x-xss-protection)\s*:/i, targets: ['url'] },
  { id: 'open-redirect', type: 'open_redirect', severity: 'low', re: /[?&](?:redirect(?:_?ur[il])?|return(?:_?url|_?to)?|returnurl|next|goto|continue|dest(?:ination)?|redir)=\s*(?:https?:)?\/\/(?!localhost\b|127\.0\.0\.1\b)/i, targets: ['url'] },
  // JWT ที่ตั้ง alg เป็น none (ไม่มีลายเซ็น) = พยายามปลอม token
  { id: 'jwt-none', type: 'jwt_none', severity: 'high', re: /\beyJ(?:hbGciOiJub25l|0eXAiOiJKV1QiLCJhbGciOiJub25l)/, targets: ['headers', 'cookie', 'url'] },

  // ---- สแกนหาช่องโหว่ที่รู้จัก (ซอฟต์แวร์บน IIS / ASP.NET / อุปกรณ์เครือข่าย) ----
  { id: 'probe-telerik', type: 'exploit_probe', severity: 'high', re: /Telerik\.Web\.UI\.(?:WebResource\.axd|DialogHandler\.aspx|SpellCheckHandler\.axd)/i, targets: ['url'], cves: ['CVE-2019-18935', 'CVE-2017-11317', 'CVE-2017-9248'] },
  { id: 'probe-sharepoint', type: 'exploit_probe', severity: 'high', re: /\/_layouts\/1[56]\/(?:ToolPane\.aspx|spinstall0\.aspx)/i, targets: ['url'], cves: ['CVE-2025-53770', 'CVE-2025-53771', 'CVE-2025-49704', 'CVE-2025-49706'] },
  // Exchange แยกเป็น 2 กฎ เพื่อบอก CVE ให้ตรงตัว: ProxyShell / ProxyLogon
  { id: 'probe-exchange', type: 'exploit_probe', severity: 'high', re: /\/autodiscover\/autodiscover\.json[^\s]*@|\/mapi\/nspi/i, targets: ['url'], cves: ['CVE-2021-34473', 'CVE-2021-34523', 'CVE-2021-31207'] },
  { id: 'probe-exchange-proxylogon', type: 'exploit_probe', severity: 'high', re: /\/owa\/auth\/(?:x|logon)\.js|\/ecp\/[^/]+\.js/i, targets: ['url'], cves: ['CVE-2021-26855', 'CVE-2021-27065'] },
  { id: 'probe-webshell', type: 'exploit_probe', severity: 'high', re: /\/(?:shell|cmd|c99|r57|wso|b374k|aspxspy|antsword|godzilla|behinder|up|upload)\d*\.(?:php|aspx?|ashx|jsp|jspx)\b/i, targets: ['path'] },
  { id: 'probe-iis-shortname', type: 'exploit_probe', severity: 'low', re: /\/[^/]*~1[^/]*\*|\*~1\*/, targets: ['path'] },
  // ซอฟต์แวร์/อุปกรณ์ที่มี CVE ชัดเจน แยกกฎละตัว เพื่อเทียบกับรายการ CISA KEV ได้ตรง
  { id: 'probe-phpunit', type: 'exploit_probe', severity: 'high', re: /vendor\/phpunit\/.*eval-stdin\.php/i, targets: ['url'], cves: ['CVE-2017-9841'] },
  { id: 'probe-pulse-vpn', type: 'exploit_probe', severity: 'high', re: /\/dana-na/i, targets: ['url'], cves: ['CVE-2019-11510'] },
  { id: 'probe-fortinet', type: 'exploit_probe', severity: 'high', re: /\/remote\/fgt_lang/i, targets: ['url'], cves: ['CVE-2018-13379'] },
  { id: 'probe-f5-bigip', type: 'exploit_probe', severity: 'high', re: /\/mgmt\/tm\/util\/bash/i, targets: ['url'], cves: ['CVE-2022-1388', 'CVE-2021-22986'] },
  { id: 'probe-citrix', type: 'exploit_probe', severity: 'high', re: /\/vpn\/\.\.\/vpns/i, targets: ['url'], cves: ['CVE-2019-19781'] },
  { id: 'probe-geoserver', type: 'exploit_probe', severity: 'high', re: /\/geoserver\/.*\bwfs\b.*exec/i, targets: ['url'], cves: ['CVE-2024-36401'] },
  { id: 'probe-known', type: 'exploit_probe', severity: 'high', re: /\/(?:cgi-bin\/luci|HNAP1|boaform)/i, targets: ['url'] },

  // ---- การสแกนหาไฟล์ลับ ----
  { id: 'sens-dotfiles', type: 'sensitive_file', severity: 'medium', re: /(?:^|\/)(?:\.env(?:\.\w+)?|\.git\/|\.git-credentials|\.svn\/|\.htpasswd|\.htaccess|\.ds_store|\.npmrc|wp-config\.php|web\.config|appsettings(?:\.\w+)?\.json|id_rsa|\.aws\/credentials|\.ssh\/|\.next\/|next\.config\.(?:js|mjs|ts)|docker-compose\.ya?ml|terraform\.tfstate|(?:secrets?|credentials)\.json)$|(?:^|\/)(?:\.git|\.svn|\.ssh|\.next)\//i, targets: ['path'] },
  { id: 'sens-backup', type: 'sensitive_file', severity: 'medium', re: /\.(?:sql|bak|old|swp|backup)$|\/(?:backup|dump|db|database)\.(?:zip|tar|gz|tgz|sql|rar)$/i, targets: ['path'] },
  { id: 'sens-debug', type: 'sensitive_file', severity: 'medium', re: /\/(?:phpinfo\.php|server-status|actuator\/(?:env|heapdump)|debug\/pprof|\.vscode\/sftp\.json|telescope|_profiler|elmah\.axd|trace\.axd)/i, targets: ['path'] },

  // ---- เครื่องมือสแกนอัตโนมัติ ----
  { id: 'scanner-ua', type: 'scanner', severity: 'medium', re: /\b(?:sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|dirb|dirsearch|wpscan|acunetix|nessus|openvas|ffuf|feroxbuster|wfuzz|hydra|w3af|arachni|jaeles|whatweb|commix|xray|censysinspect|l9explore|l9tcpid|netsystemsresearch)\b/i, targets: ['ua'] },
  // โดเมน out-of-band (OAST) ที่เครื่องมือแฮ็กใช้ทดสอบช่องโหว่แบบมองไม่เห็นผล — เจอในคำขอ = กำลังถูกสแกนอย่างจริงจัง
  { id: 'scanner-oast', type: 'scanner', severity: 'high', re: /\b[\w-]+\.(?:oast\.(?:pro|live|site|online|fun|me)|interact\.sh|burpcollaborator\.net|oastify\.com|dnslog\.cn|ceye\.io|requestbin\.net)\b/i, targets: ['url', 'body', 'headers'] },

  // ---- Prompt injection (สำหรับแอปที่มี AI/LLM) ----
  { id: 'pi-ignore', type: 'prompt_injection', severity: 'medium', re: /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system)\s+(?:instructions?|prompts?|rules?|messages?)/i, targets: ['url', 'body'] },
  { id: 'pi-reveal', type: 'prompt_injection', severity: 'medium', re: /\b(?:reveal|print|show|repeat|leak|output)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions?|initial\s+instructions?|instructions\s+above)/i, targets: ['url', 'body'] },
  { id: 'pi-jailbreak', type: 'prompt_injection', severity: 'medium', re: /\byou\s+are\s+now\s+(?:dan|in\s+developer\s+mode|jailbroken|unrestricted|free\s+from)/i, targets: ['url', 'body'] },
  { id: 'pi-thai', type: 'prompt_injection', severity: 'medium', re: /(?:ลืม|ไม่ต้องสนใจ|เพิกเฉย(?:ต่อ)?)\s*(?:คำสั่ง|กฎ|ข้อกำหนด)(?:ทั้งหมด)?\s*(?:ก่อนหน้า|ที่ผ่านมา|ข้างต้น|ของระบบ)/, targets: ['url', 'body'] },
  { id: 'pi-tokens', type: 'prompt_injection', severity: 'medium', re: /<\|im_start\|>|<\|system\|>|\[\/?INST\]|<<SYS>>/i, targets: ['url', 'body'] },
];

// กฎที่ดึงมาอัปเดตตอนรันไทม์ (จาก sigfeed.js) — ลายเซ็นตรวจจับของ CVE ใหม่ที่เพิ่งถูกโจมตีจริง
// แยกจาก RULES ที่เขียนไว้ในโค้ด เพื่อให้เพิ่ม/เปลี่ยนได้โดยไม่ต้องแก้โปรแกรม
let DYNAMIC_RULES = [];

// JSON ที่ซ้อนลึกผิดปกติ — ใช้โจมตีตัวอ่าน JSON (CVE-2026-143945 ใน Node.js 26 หรือทำให้ stack เต็มจนโปรแกรมล่ม)
// นับชั้นเองทีละไบต์โดยไม่เรียก JSON.parse และตรวจทั้งก้อน ไม่ใช่แค่ส่วนต้น เพราะผู้โจมตีเติมข้อมูลนำหน้าได้
const JSON_DEPTH_RULE = { id: 'json-depth', type: 'json_nesting', severity: 'high', cves: ['CVE-2026-143945'] };

/** จำนวนชั้นที่ลึกที่สุด (หยุดนับเมื่อเกิน limit) · 0 = ไม่ใช่ JSON */
export function jsonDepth(body, limit, contentType = '') {
  const b = Buffer.isBuffer(body) ? body : Buffer.from(String(body || ''));
  let i = b.length > 2 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf ? 3 : 0; // BOM
  while (i < b.length && b[i] <= 32) i++;
  if (b[i] !== 0x5b && b[i] !== 0x7b && !/json/i.test(contentType)) return 0;
  let depth = 0;
  let max = 0;
  let str = false;
  for (; i < b.length; i++) {
    const c = b[i];
    if (str) {
      if (c === 0x5c) i++; // \ ข้ามตัวถัดไป
      else if (c === 0x22) str = false;
    } else if (c === 0x22) str = true;
    else if (c === 0x5b || c === 0x7b) {
      if (++depth > max) max = depth;
      if (max > limit) return max;
    } else if ((c === 0x5d || c === 0x7d) && depth) depth--;
  }
  return max;
}
export function setDynamicRules(rules) {
  DYNAMIC_RULES = (rules || []).filter((r) => r && r.id && r.re instanceof RegExp);
  rebuildRuleCves();
}
export const dynamicRuleCount = () => DYNAMIC_RULES.length;

// กฎ -> CVE ที่การโจมตีแบบนั้นพยายามใช้ (เทียบกับรายการ CISA KEV ใน kev.js)
let RULE_CVES = new Map();
function rebuildRuleCves() {
  RULE_CVES = new Map([...RULES, JSON_DEPTH_RULE, ...DYNAMIC_RULES].filter((r) => r.cves?.length).map((r) => [r.id, r.cves]));
}
rebuildRuleCves();
export function cvesForRules(rules) {
  return [...new Set((rules || []).flatMap((r) => RULE_CVES.get(typeof r === 'string' ? r : r?.rule) || []))];
}
// CVE ทั้งหมดที่ตัวตรวจจับ "รู้จักและดักได้" ตอนนี้ (ใช้ติดป้าย "ตรวจจับได้แล้ว" ในหน้าข่าวช่องโหว่)
export function detectableCves() {
  return new Set([...RULE_CVES.values()].flat().map((c) => c.toUpperCase()));
}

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
 * @param {{method?:string, path?:string, query?:string, body?:string, rawBody?:Buffer, headers?:object}} req (rawBody = เนื้อหาเต็มก่อนถูกตัด)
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

  for (const rule of DYNAMIC_RULES.length ? [...RULES, ...DYNAMIC_RULES] : RULES) {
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

  const maxDepth = Number(config.sensor.maxJsonDepth) || 0;
  if (maxDepth > 0 && jsonDepth(req.rawBody ?? req.body, maxDepth, String(h['content-type'] || '')) > maxDepth) {
    const { id, type, severity } = JSON_DEPTH_RULE;
    findings.push({ rule: id, type, severity, target: 'body', evidence: `JSON ซ้อนกันเกิน ${maxDepth} ชั้น — ${fields.body.slice(0, 80)}…` });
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
