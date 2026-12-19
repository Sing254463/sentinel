// จับคู่เหตุการณ์กับ MITRE ATT&CK (https://attack.mitre.org) — ภาษากลางที่ทีม Security/SOC/ผู้ตรวจสอบใช้คุยกัน
// คำนวณตอนแสดงผลจาก type + rules ของเหตุการณ์ (ไม่ได้เก็บลงฐานข้อมูล) ปรับตารางนี้แล้วมีผลกับเหตุการณ์เก่าด้วย

const TACTIC_TH = {
  reconnaissance: 'สำรวจเป้าหมาย',
  'initial-access': 'เจาะเข้าระบบ',
  execution: 'รันคำสั่ง',
  persistence: 'ฝังตัว',
  'privilege-escalation': 'ยกระดับสิทธิ์',
  'defense-evasion': 'หลบการตรวจจับ',
  'credential-access': 'ขโมยรหัสผ่าน/กุญแจ',
  discovery: 'สำรวจภายใน',
  collection: 'เก็บข้อมูล',
  'command-and-control': 'ควบคุมจากภายนอก',
  impact: 'สร้างความเสียหาย',
  'ml-attack': 'โจมตีระบบ AI',
};

// [ชื่อ technique, tactic]
const T = {
  T1190: ['Exploit Public-Facing Application', 'initial-access'],
  T1189: ['Drive-by Compromise', 'initial-access'],
  T1078: ['Valid Accounts', 'initial-access'],
  'T1059.001': ['Command and Scripting Interpreter: PowerShell', 'execution'],
  'T1059.003': ['Command and Scripting Interpreter: Windows Command Shell', 'execution'],
  'T1059.004': ['Command and Scripting Interpreter: Unix Shell', 'execution'],
  'T1059.007': ['Command and Scripting Interpreter: JavaScript', 'execution'],
  T1047: ['Windows Management Instrumentation', 'execution'],
  'T1505.003': ['Server Software Component: Web Shell', 'persistence'],
  'T1505.004': ['Server Software Component: IIS Components', 'persistence'],
  'T1136.001': ['Create Account: Local Account', 'persistence'],
  T1098: ['Account Manipulation', 'persistence'],
  'T1543.003': ['Create or Modify System Process: Windows Service', 'persistence'],
  'T1053.005': ['Scheduled Task/Job: Scheduled Task', 'persistence'],
  T1027: ['Obfuscated Files or Information', 'defense-evasion'],
  T1140: ['Deobfuscate/Decode Files or Information', 'defense-evasion'],
  T1218: ['System Binary Proxy Execution', 'defense-evasion'],
  'T1562.001': ['Impair Defenses: Disable or Modify Tools', 'defense-evasion'],
  'T1070.001': ['Indicator Removal: Clear Windows Event Logs', 'defense-evasion'],
  T1606: ['Forge Web Credentials', 'credential-access'],
  T1110: ['Brute Force', 'credential-access'],
  'T1552.001': ['Unsecured Credentials: Credentials In Files', 'credential-access'],
  'T1552.005': ['Unsecured Credentials: Cloud Instance Metadata API', 'credential-access'],
  T1083: ['File and Directory Discovery', 'discovery'],
  T1005: ['Data from Local System', 'collection'],
  T1105: ['Ingress Tool Transfer', 'command-and-control'],
  'T1595.002': ['Active Scanning: Vulnerability Scanning', 'reconnaissance'],
  'T1595.003': ['Active Scanning: Wordlist Scanning', 'reconnaissance'],
  T1490: ['Inhibit System Recovery', 'impact'],
  T1486: ['Data Encrypted for Impact', 'impact'],
  T1499: ['Endpoint Denial of Service', 'impact'],
  // MITRE ATLAS — ภาคต่อของ ATT&CK สำหรับระบบ AI/ML
  'AML.T0051': ['LLM Prompt Injection', 'ml-attack'],
};

// ประเภทเหตุการณ์ -> technique
const BY_TYPE = {
  sqli: ['T1190'],
  nosqli: ['T1190'],
  xss: ['T1190', 'T1059.007'],
  cmd_injection: ['T1190', 'T1059.003'],
  rce: ['T1190'],
  log4shell: ['T1190'],
  ssti: ['T1190'],
  ssrf: ['T1190'],
  xxe: ['T1190'],
  crlf: ['T1190'],
  deserialization: ['T1190'],
  json_nesting: ['T1190', 'T1499.004'],
  nextjs_bypass: ['T1190'],
  exploit_probe: ['T1190'],
  open_redirect: ['T1189'],
  path_traversal: ['T1190', 'T1083'],
  powershell: ['T1059.001'],
  jwt_none: ['T1606'],
  sensitive_file: ['T1552.001', 'T1083'],
  scanner: ['T1595.002'],
  recon_scan: ['T1595.003'],
  honeypot: ['T1595.003'],
  canary_used: ['T1078', 'T1552.001'],
  brute_force: ['T1110'],
  flood: ['T1499'],
  prompt_injection: ['AML.T0051'],
  // จาก agent: ไฟล์บนเว็บ server (FIM)
  webshell_file: ['T1505.003'],
  web_config_change: ['T1505.004'],
  web_file_change: ['T1505.003'],
  compromise_chain: ['T1190', 'T1505.003'],
  // จาก agent: Windows Event Log
  win_logon_fail: ['T1110'],
  win_user_created: ['T1136.001'],
  win_admin_added: ['T1098'],
  win_service_installed: ['T1543.003'],
  win_task_created: ['T1053.005'],
  win_log_cleared: ['T1070.001'],
  win_defender_off: ['T1562.001'],
  win_ps_suspicious: ['T1059.001'],
  win_malware: [],
  // สัญญาณเรียกค่าไถ่ (agent 1.7+) และตัวเฝ้าระวังหายไป
  ransom_shadow: ['T1490'],
  ransom_files: ['T1486'],
  ransom_note: ['T1486'],
  agent_silent: ['T1562.001'],
  agent_removed: ['T1562.001'],
  login_2fa_fail: ['T1078'],
};

// กฎที่ละเอียดกว่าประเภท -> technique เพิ่ม
const BY_RULE = {
  'cmdi-chain': ['T1059.004'],
  'ps-encoded': ['T1027'],
  'ps-obfus': ['T1027', 'T1140', 'T1562.001'],
  'ps-download': ['T1105'],
  lolbin: ['T1218', 'T1105', 'T1047'],
  'probe-webshell': ['T1505.003'],
  'sens-backup': ['T1005'],
  'ssrf-internal': ['T1552.005'],
  'trav-sysfile': ['T1005'],
  'scanner-oast': ['T1190'],
};

const urlOf = (id) =>
  id.startsWith('AML.') ? `https://atlas.mitre.org/techniques/${id}` : `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`;

/** technique ของเหตุการณ์ — [{ id, name, tactic, tacticTh, url }] */
export function mitreFor(ev) {
  const ids = new Set(BY_TYPE[ev?.type] || []);
  for (const r of ev?.rules || []) {
    for (const id of BY_TYPE[r.type] || []) ids.add(id);
    for (const id of BY_RULE[r.rule] || []) ids.add(id);
  }
  return [...ids]
    .filter((id) => T[id])
    .map((id) => ({ id, name: T[id][0], tactic: T[id][1], tacticTh: TACTIC_TH[T[id][1]], url: urlOf(id) }));
}

/** บรรทัดสั้น ๆ สำหรับข้อความแจ้งเตือน */
export function mitreLine(ev) {
  const list = mitreFor(ev);
  return list.length ? `MITRE ATT&CK: ${list.map((t) => `${t.id} ${t.name}`).join(' · ')}` : '';
}
