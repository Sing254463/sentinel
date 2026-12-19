// Sentinel Agent (.exe) — ตัวติดตั้ง agent แบบดับเบิลคลิก
//
// ข้างในฝัง sentinel-agent.ps1 ไว้เป็น resource (ตัวทำงานจริงยังเป็นสคริปต์เดิมที่ทดสอบแล้ว)
// แดชบอร์ดต่อท้ายไฟล์ exe นี้ด้วยค่าตั้ง (ที่อยู่ Sentinel + API key + ชื่อลูกค้า) ตอนกดดาวน์โหลด:
//   [ค่าตั้ง UTF-8 บรรทัดละ key=base64(value)] [ความยาว 4 ไบต์ little-endian] ["SNTAGCFG"]
// Windows ไม่สนข้อมูลที่ต่อท้าย PE จึงยังรันได้ปกติ
//
//   ดับเบิลคลิก              ทดสอบการเชื่อมต่อ แล้วติดตั้ง (เริ่มเองทุกครั้งที่ server เปิดเครื่อง)
//   sentinel-agent.exe -Test       ทดสอบอย่างเดียว
//   sentinel-agent.exe -Install    ติดตั้งอย่างเดียว
//   sentinel-agent.exe -Uninstall  ถอนการติดตั้ง
//   ตัวเลือกอื่นส่งต่อให้สคริปต์: -Site "ชื่อเว็บ" -WebRoot "D:\sites\x" -LogDir ... -Name ... -NoFim -NoEventLog -NoRansom -NoInventory -Collector ... -ApiKey ...
//
// build: npm run build:agent (ใช้ csc.exe ของ .NET Framework 4 ที่มีในตัว Windows)
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

[assembly: AssemblyTitle("Sentinel Agent")]
[assembly: AssemblyProduct("Sentinel")]
[assembly: AssemblyDescription("Sends IIS logs, file changes, Windows events and software versions to Sentinel")]
[assembly: AssemblyVersion("1.7.0.0")]
[assembly: AssemblyFileVersion("1.7.0.0")]

static class SentinelAgent
{
    const string Magic = "SNTAGCFG";
    // รหัสออกจากสคริปต์: 3 = มีหลายเว็บ ต้องระบุ -Site · 4 = มีหลายโฟลเดอร์ log ต้องระบุ -LogDir
    const int NeedSite = 3, NeedLogDir = 4;

    [DllImport("kernel32.dll")]
    static extern uint GetConsoleProcessList(uint[] list, uint count);

    // หน้าต่าง console ของ Windows วาดภาษาไทยไม่ถูก (สระ/วรรณยุกต์แยกช่อง) — สรุปผลเป็นภาษาไทยในกล่องข้อความแทน
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int MessageBoxW(IntPtr hwnd, string text, string caption, uint type);
    const uint MB_ICONINFO = 0x40, MB_ICONERROR = 0x10, MB_TOPMOST = 0x40000, MB_SETFOREGROUND = 0x10000;

    // ข้อมูลสำหรับกล่องสรุปผล
    static string s_mode = "", s_customer = "", s_collector = "", s_self = "";

    static int Main(string[] argv)
    {
        try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }
        bool ownConsole = OwnsConsole();
        int code;
        try { code = Run(new List<string>(argv), ownConsole); }
        catch (Exception e)
        {
            Line("ERROR: " + e.Message, ConsoleColor.Red);
            code = 1;
        }
        if (ownConsole)
        {
            // สำเร็จ: กล่องสรุปผลแทนการรอ Enter · ไม่สำเร็จ: กล่องบอก แล้วยังเปิดหน้าต่างไว้ให้อ่านรายละเอียด
            // stdin ถูกส่งต่อมา (สคริปต์/ระบบอัตโนมัติ) = ไม่มีคนกดปุ่มในกล่อง -> ใช้ "Press Enter" แบบเดิม
            bool shown = !Console.IsInputRedirected && ShowSummary(code);
            if (code != 0 || !shown)
            {
                Console.WriteLine();
                Console.Write("Press Enter to close...");
                try { Console.ReadLine(); } catch { }
            }
        }
        return code;
    }

    static int Run(List<string> args, bool interactive)
    {
        string self = Process.GetCurrentProcess().MainModule.FileName;
        Dictionary<string, string> cfg = ReadEmbeddedConfig(self);
        string collector = Get(cfg, "collector"), apiKey = Get(cfg, "apiKey"), customer = Get(cfg, "customer");
        s_self = self;
        s_customer = customer;
        s_collector = ArgValue(args, "-Collector") ?? collector;
        s_mode = HasArg(args, "-Uninstall") ? "uninstall" : HasArg(args, "-Install") ? "install" : HasArg(args, "-Test") ? "test" : "install";
        s_hasKey = apiKey != "";

        Line("Sentinel Agent 1.7.0", ConsoleColor.Cyan);
        if (collector != "") Line("Sentinel: " + collector + (customer != "" ? "   (customer: " + customer + ")" : ""));
        Console.WriteLine();

        bool hasMode = HasArg(args, "-Test") || HasArg(args, "-Install") || HasArg(args, "-Uninstall");
        string script = ExtractScript(collector, apiKey, customer);
        try
        {
            if (hasMode) return RunScript(script, args, interactive);

            // ดับเบิลคลิก: ทดสอบก่อน ผ่านแล้วค่อยติดตั้ง
            Line("Step 1/2 - testing the connection to Sentinel...", ConsoleColor.Cyan);
            List<string> testArgs = new List<string>(args);
            testArgs.Add("-Test");
            int code = RunScript(script, testArgs, interactive);
            if (code != 0) return code;
            // ใช้ -Site / -LogDir ที่ผู้ใช้เพิ่งพิมพ์ตอนทดสอบด้วย
            args = testArgs;
            args.Remove("-Test");

            Console.WriteLine();
            Line("Step 2/2 - installing (starts automatically every time this server boots)...", ConsoleColor.Cyan);
            List<string> installArgs = new List<string>(args);
            installArgs.Add("-Install");
            code = RunScript(script, installArgs, interactive);
            if (code == 0 && apiKey != "")
            {
                Console.WriteLine();
                Line("Done. You can now delete " + self, ConsoleColor.Yellow);
                Line("(it contains the API key - the installed copy in C:\\ProgramData\\SentinelAgent is readable only by Administrators and SYSTEM)");
            }
            return code;
        }
        finally
        {
            try { Directory.Delete(Path.GetDirectoryName(script), true); } catch { }
        }
    }

    // รันสคริปต์ — ถ้าสคริปต์ขอ -Site / -LogDir และมีคนนั่งอยู่ ให้พิมพ์แล้วลองใหม่
    static int RunScript(string script, List<string> args, bool interactive)
    {
        for (int attempt = 0; ; attempt++)
        {
            int code = RunPowerShell(script, args);
            if (!interactive || attempt >= 3 || (code != NeedSite && code != NeedLogDir)) return code;
            string flag = code == NeedSite ? "-Site" : "-LogDir";
            Console.WriteLine();
            Console.Write(code == NeedSite ? "Type the IIS site name to monitor (from the list above): " : "Type the log folder to monitor (from the list above): ");
            string v = (Console.ReadLine() ?? "").Trim().Trim('"');
            if (v == "") return code;
            int i = args.FindIndex(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));
            if (i >= 0 && i + 1 < args.Count) args[i + 1] = v;
            else { args.Insert(0, v); args.Insert(0, flag); }
        }
    }

    static int RunPowerShell(string script, List<string> args)
    {
        string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
        StringBuilder cmd = new StringBuilder("-NoProfile -ExecutionPolicy Bypass -File ");
        cmd.Append(Quote(script));
        foreach (string a in args) cmd.Append(' ').Append(Quote(a));
        ProcessStartInfo psi = new ProcessStartInfo(ps, cmd.ToString());
        psi.UseShellExecute = false; // ใช้หน้าต่าง console เดียวกัน (เห็นสีและข้อความของสคริปต์)
        psi.EnvironmentVariables["SENTINEL_AGENT_LAUNCHER"] = "1";
        using (Process p = Process.Start(psi))
        {
            p.WaitForExit();
            return p.ExitCode;
        }
    }

    // แตกสคริปต์ไปไว้ในโฟลเดอร์ชั่วคราว (ของผู้ใช้ที่รัน) พร้อมฝังค่าตั้ง — ลบทิ้งเมื่อจบ
    static string ExtractScript(string collector, string apiKey, string customer)
    {
        string text;
        using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("sentinel-agent.ps1"))
        using (StreamReader r = new StreamReader(s, Encoding.UTF8, true))
            text = r.ReadToEnd();
        text = SetEmbedded(text, "EmbeddedCollector", collector);
        text = SetEmbedded(text, "EmbeddedApiKey", apiKey);
        text = SetEmbedded(text, "EmbeddedFor", customer);
        string dir = Path.Combine(Path.GetTempPath(), "sentinel-agent-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        string file = Path.Combine(dir, "sentinel-agent.ps1");
        File.WriteAllText(file, text, new UTF8Encoding(true)); // BOM: PowerShell 5.1 อ่านเป็น UTF-8
        return file;
    }

    static string SetEmbedded(string text, string name, string value)
    {
        string blank = "$" + name + " = ''";
        int i = text.IndexOf(blank, StringComparison.Ordinal);
        if (i < 0) throw new Exception("embedded agent script is missing " + name);
        return text.Substring(0, i) + "$" + name + " = '" + value.Replace("'", "''") + "'" + text.Substring(i + blank.Length);
    }

    static Dictionary<string, string> ReadEmbeddedConfig(string exe)
    {
        Dictionary<string, string> cfg = new Dictionary<string, string>();
        byte[] all = File.ReadAllBytes(exe);
        int n = all.Length;
        if (n < 12 || Encoding.ASCII.GetString(all, n - 8, 8) != Magic) return cfg;
        int len = BitConverter.ToInt32(all, n - 12);
        if (len <= 0 || len > 64 * 1024 || len > n - 12) return cfg;
        string body = Encoding.UTF8.GetString(all, n - 12 - len, len);
        foreach (string line in body.Split('\n'))
        {
            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            try { cfg[line.Substring(0, eq).Trim()] = Encoding.UTF8.GetString(Convert.FromBase64String(line.Substring(eq + 1).Trim())); }
            catch { }
        }
        // กันค่าแปลก ๆ หลุดเข้าไปในสคริปต์
        foreach (string k in new List<string>(cfg.Keys))
            if (cfg[k].IndexOf('\n') >= 0 || cfg[k].IndexOf('\r') >= 0) cfg.Remove(k);
        return cfg;
    }

    static bool s_hasKey;

    static bool ShowSummary(int code)
    {
        string title = "Sentinel Agent";
        string who = (s_customer != "" ? "ลูกค้า: " + s_customer + "\n" : "") + (s_collector != "" ? "ส่งข้อมูลไปที่: " + s_collector + "\n" : "");
        string text;
        uint icon = MB_ICONINFO;
        if (code != 0)
        {
            icon = MB_ICONERROR;
            text = (s_mode == "uninstall" ? "ถอนการติดตั้งไม่สำเร็จ" : s_mode == "test" ? "เชื่อมต่อ Sentinel ไม่ได้" : "ติดตั้งไม่สำเร็จ")
                + "\n\n" + who + "\nดูรายละเอียดในหน้าต่างสีดำ (ข้อความสีแดง / สีเหลือง)";
        }
        else if (s_mode == "uninstall") text = "ถอนการติดตั้ง Sentinel Agent แล้ว\n\nลบ task และไฟล์ใน C:\\ProgramData\\SentinelAgent แล้ว";
        else if (s_mode == "test") text = "เชื่อมต่อ Sentinel ได้ ✓\n\n" + who + "\nดับเบิลคลิกไฟล์นี้ (ไม่ใส่ -Test) เพื่อติดตั้ง";
        else
        {
            text = "ติดตั้ง Sentinel Agent เรียบร้อยแล้ว ✓\n\n" + who + "ทำงานเบื้องหลัง และเริ่มเองทุกครั้งที่เปิดเครื่อง";
            if (s_hasKey) text += "\n\nลบไฟล์นี้ได้แล้ว (มี API key อยู่ข้างใน):\n" + s_self;
        }
        try { return MessageBoxW(IntPtr.Zero, text, title, icon | MB_TOPMOST | MB_SETFOREGROUND) != 0; }
        catch { return false; }
    }

    static string ArgValue(List<string> args, string flag)
    {
        int i = args.FindIndex(a => a.Equals(flag, StringComparison.OrdinalIgnoreCase));
        return i >= 0 && i + 1 < args.Count ? args[i + 1] : null;
    }

    static string Get(Dictionary<string, string> d, string k) { string v; return d.TryGetValue(k, out v) ? v : ""; }

    static bool HasArg(List<string> args, string a) { return args.Exists(x => x.Equals(a, StringComparison.OrdinalIgnoreCase)); }

    // หน้าต่าง console นี้เปิดมาเพื่อเราคนเดียว = ดับเบิลคลิก -> รอให้กด Enter ก่อนปิด จะได้อ่านผลทัน
    static bool OwnsConsole()
    {
        try { return GetConsoleProcessList(new uint[2], 2) <= 1; } catch { return false; }
    }

    // quoting ตามกติกาของ CommandLineToArgvW
    static string Quote(string a)
    {
        if (a.Length > 0 && a.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return a;
        StringBuilder sb = new StringBuilder("\"");
        int bs = 0;
        foreach (char c in a)
        {
            if (c == '\\') { bs++; continue; }
            if (c == '"') { sb.Append('\\', bs * 2 + 1).Append('"'); bs = 0; continue; }
            sb.Append('\\', bs).Append(c);
            bs = 0;
        }
        sb.Append('\\', bs * 2).Append('"');
        return sb.ToString();
    }

    static void Line(string s, ConsoleColor? color = null)
    {
        if (color.HasValue) Console.ForegroundColor = color.Value;
        Console.WriteLine(s);
        Console.ResetColor();
    }
}
