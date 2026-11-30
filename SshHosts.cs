using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public class KeyItem { public string Name; public string KeyPath; public string Pass; }
public class HostItem { public string Name; public string Command; public string Key; }
public class Config { public List<KeyItem> Keys = new List<KeyItem>(); public List<HostItem> Hosts = new List<HostItem>(); }

static class Store
{
    static string Dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SshHosts");
    static string ConfigFile = Path.Combine(Dir, "config.json");

    public static Config Load()
    {
        try
        {
            if (File.Exists(ConfigFile))
            {
                var c = new JavaScriptSerializer().Deserialize<Config>(File.ReadAllText(ConfigFile, Encoding.UTF8));
                if (c != null)
                {
                    if (c.Keys == null) c.Keys = new List<KeyItem>();
                    if (c.Hosts == null) c.Hosts = new List<HostItem>();
                    return c;
                }
            }
        }
        catch { }
        return new Config();
    }

    public static void Save(Config c)
    {
        Directory.CreateDirectory(Dir);
        File.WriteAllText(ConfigFile, new JavaScriptSerializer().Serialize(c), new UTF8Encoding(false));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern uint GetShortPathName(string longPath, StringBuilder shortPath, uint bufSize);

    // ssh не умеет работать с пробелами и кириллицей в пути к askpass
    static bool Safe(string p)
    {
        foreach (char c in p) if (c == ' ' || c > 127) return false;
        return true;
    }

    public static string AskpassPath()
    {
        string self = Application.ExecutablePath;
        string[] dirs = new string[] {
            Dir,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SshHosts") };
        foreach (string d in dirs)
        {
            try
            {
                Directory.CreateDirectory(d);
                string dst = Path.Combine(d, "askpass.exe");
                var a = new FileInfo(self);
                var b = new FileInfo(dst);
                if (!b.Exists || b.Length != a.Length || b.LastWriteTimeUtc != a.LastWriteTimeUtc)
                    File.Copy(self, dst, true);
                if (Safe(dst)) return dst;
                var sb = new StringBuilder(520);
                if (GetShortPathName(dst, sb, 520) > 0 && Safe(sb.ToString())) return sb.ToString();
            }
            catch { }
        }
        return self;
    }

    public static string Protect(string s)
    {
        return Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(s), null, DataProtectionScope.CurrentUser));
    }

    public static string Unprotect(string s)
    {
        return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(s), null, DataProtectionScope.CurrentUser));
    }
}

static class Ssh
{
    public static string Strip(string command)
    {
        string s = (command ?? "").Replace('\r', ' ').Replace('\n', ' ').Trim();
        return Regex.Replace(s, @"^ssh(\.exe)?(\s+|$)", "", RegexOptions.IgnoreCase).Trim();
    }

    public static List<string> Tokenize(string s)
    {
        var r = new List<string>();
        var sb = new StringBuilder();
        bool q = false, has = false;
        foreach (char c in s)
        {
            if (c == '"') { q = !q; has = true; }
            else if (char.IsWhiteSpace(c) && !q)
            {
                if (has || sb.Length > 0) { r.Add(sb.ToString()); sb.Length = 0; has = false; }
            }
            else sb.Append(c);
        }
        if (has || sb.Length > 0) r.Add(sb.ToString());
        return r;
    }

    public static void Summary(string command, out string line1, out string line2)
    {
        var t = Tokenize(Strip(command));
        string port = "", user = "", target = "";
        var fw = new List<string>();
        const string withArg = "bcDEeFIiJLlmOopQRSWw";
        for (int i = 0; i < t.Count; i++)
        {
            string a = t[i];
            if (a.Length > 1 && a[0] == '-')
            {
                char o = a[1];
                if (withArg.IndexOf(o) < 0) continue;
                string val = null;
                if (a.Length > 2) val = a.Substring(2);
                else if (i + 1 < t.Count) val = t[++i];
                if (val == null) continue;
                if (o == 'p') port = val;
                else if (o == 'l') user = val;
                else if (o == 'L' || o == 'R' || o == 'D') fw.Add("-" + o + " " + val);
            }
            else if (target.Length == 0) target = a;
        }
        if (target.Length == 0) line1 = "(адрес не указан)";
        else
        {
            if (user.Length > 0 && target.IndexOf('@') < 0) target = user + "@" + target;
            line1 = target + (port.Length > 0 ? ":" + port : "");
        }
        line2 = string.Join("   ", fw);
    }

    // 0 - пароль подошёл, 1 - ssh-keygen отказал (текст в err), 2 - не удалось запустить, 3 - не ответил вовремя
    // Вызывать только из фонового потока.
    public static int CheckKey(string keyPath, string pass, out string err)
    {
        err = "";
        try
        {
            var psi = new ProcessStartInfo();
            psi.FileName = Env.KeygenPath();
            psi.Arguments = "-y -f \"" + keyPath + "\"";
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardInput = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            psi.EnvironmentVariables["SSH_ASKPASS"] = Store.AskpassPath();
            psi.EnvironmentVariables["SSH_ASKPASS_REQUIRE"] = "force";
            psi.EnvironmentVariables["DISPLAY"] = "sshhosts:0";
            psi.EnvironmentVariables["SSHGUI_KEY"] = "?";
            psi.EnvironmentVariables["SSHGUI_PASS"] = pass;
            var sb = new StringBuilder();
            using (var p = Process.Start(psi))
            {
                p.OutputDataReceived += delegate { };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                try { p.StandardInput.Close(); } catch { }
                if (!p.WaitForExit(15000))
                {
                    try { p.Kill(); } catch { }
                    err = "timeout";
                    return 3;
                }
                p.WaitForExit();
                lock (sb) err = sb.ToString().Trim();
                return p.ExitCode == 0 ? 0 : 1;
            }
        }
        catch (Exception ex)
        {
            err = ex.Message;
            return 2;
        }
    }

    static bool RunHidden(string exe, string args)
    {
        var psi = new ProcessStartInfo(exe, args);
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        using (var p = Process.Start(psi))
        {
            p.OutputDataReceived += delegate { };
            p.ErrorDataReceived += delegate { };
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            if (!p.WaitForExit(10000)) { try { p.Kill(); } catch { } return false; }
            return p.ExitCode == 0;
        }
    }

    // Оставляет доступ к файлу ключа только текущей учётной записи (как требует OpenSSH)
    public static bool FixPerms(string path)
    {
        try
        {
            string me = Environment.UserDomainName + "\\" + Environment.UserName;
            return RunHidden("icacls", "\"" + path + "\" /inheritance:r") && RunHidden("icacls", "\"" + path + "\" /grant:r \"" + me + ":R\"");
        }
        catch { return false; }
    }

    public static Process Connect(HostItem h, Config cfg)
    {
        var key = cfg.Keys.FirstOrDefault(k => k.Name == h.Key);
        var psi = new ProcessStartInfo();
        psi.FileName = "cmd.exe";
        psi.UseShellExecute = false;
        psi.WorkingDirectory = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string extra = "";
        if (key != null)
        {
            if (!File.Exists(key.KeyPath))
            {
                Dlg.Box(null, "Файл ключа не найден:\n" + key.KeyPath, "SSH Hosts", false);
                return null;
            }
            extra = "-i \"" + key.KeyPath + "\" -o IdentitiesOnly=yes ";
            psi.EnvironmentVariables["SSH_ASKPASS"] = Store.AskpassPath();
            psi.EnvironmentVariables["SSH_ASKPASS_REQUIRE"] = "force";
            psi.EnvironmentVariables["SSHGUI_KEY"] = key.Name;
            psi.EnvironmentVariables["DISPLAY"] = "sshhosts:0";
        }
        string title = Regex.Replace(h.Name ?? "ssh", "[&|<>^%\"]", " ");
        psi.Arguments = "/c title " + title + " & \"" + (Env.FindSsh() ?? "ssh") + "\" " + extra + Strip(h.Command) + " & if errorlevel 1 pause";
        try { return Process.Start(psi); }
        catch (Exception ex) { Dlg.Box(null, ex.Message, "SSH Hosts", false); return null; }
    }
}

static class Ui
{
    public static float Scale = 1f;
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();

    public static int D(int v) { return (int)Math.Round(v * Scale); }
    public static Font F(float size, FontStyle st) { return new Font("Segoe UI", size, st); }

    public static void Init()
    {
        try { SetProcessDPIAware(); } catch { }
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using (var g = Graphics.FromHwnd(IntPtr.Zero)) Scale = g.DpiX / 96f;
    }

    public static Button Btn(string text, int w)
    {
        var b = new Button();
        b.Text = text;
        b.Size = new Size(D(w), D(32));
        b.FlatStyle = FlatStyle.System;
        b.Margin = new Padding(D(4));
        return b;
    }

    public static void Setup(Form f, string title)
    {
        f.Text = title;
        f.Font = F(10f, FontStyle.Regular);
        f.FormBorderStyle = FormBorderStyle.FixedDialog;
        f.MaximizeBox = false; f.MinimizeBox = false; f.ShowInTaskbar = false;
        f.StartPosition = FormStartPosition.CenterParent;
        f.AutoScaleMode = AutoScaleMode.None;
        f.AutoSize = true;
        f.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        f.Padding = new Padding(D(14));
    }

    public static TableLayoutPanel Table(int cols)
    {
        var t = new TableLayoutPanel();
        t.AutoSize = true;
        t.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        t.ColumnCount = cols;
        return t;
    }

    public static void Row(TableLayoutPanel t, string label, Control c)
    {
        var l = new Label();
        l.Text = label; l.AutoSize = true;
        l.Margin = new Padding(0, D(9), D(12), 0);
        c.Margin = new Padding(0, D(4), 0, D(4));
        t.Controls.Add(l);
        t.Controls.Add(c);
    }

    public static void Buttons(Form f, TableLayoutPanel t, Button ok, Button cancel)
    {
        var p = new FlowLayoutPanel();
        p.FlowDirection = FlowDirection.RightToLeft;
        p.AutoSize = true;
        p.Margin = new Padding(0, D(10), 0, 0);
        p.Anchor = AnchorStyles.Right;
        p.Controls.Add(cancel);
        p.Controls.Add(ok);
        t.Controls.Add(p);
        t.SetColumnSpan(p, t.ColumnCount);
        f.AcceptButton = ok;
        f.CancelButton = cancel;
        cancel.DialogResult = DialogResult.Cancel;
    }

    public static Label Note(string text, int w)
    {
        var l = new Label();
        l.Text = text; l.AutoSize = true;
        l.MaximumSize = new Size(D(w), 0);
        l.ForeColor = Color.FromArgb(50, 50, 50);
        return l;
    }
}

interface IStep { void Step(float dt); }

class DarkColors : ProfessionalColorTable
{
    public override Color ToolStripDropDownBackground { get { return Color.FromArgb(21, 12, 58); } }
    public override Color ImageMarginGradientBegin { get { return Color.FromArgb(21, 12, 58); } }
    public override Color ImageMarginGradientMiddle { get { return Color.FromArgb(21, 12, 58); } }
    public override Color ImageMarginGradientEnd { get { return Color.FromArgb(21, 12, 58); } }
    public override Color MenuItemSelected { get { return Color.FromArgb(90, 60, 190); } }
    public override Color MenuItemSelectedGradientBegin { get { return Color.FromArgb(120, 90, 230); } }
    public override Color MenuItemSelectedGradientEnd { get { return Color.FromArgb(70, 45, 160); } }
    public override Color MenuItemBorder { get { return Color.FromArgb(183, 156, 255); } }
    public override Color MenuBorder { get { return Color.FromArgb(133, 144, 176); } }
}

static class Skin
{
    public static Font fTitle = new Font("Tahoma", 9.75f, FontStyle.Bold);

    public static TextureBrush Carbon()
    {
        using (var tile = new Bitmap(4, 4, PixelFormat.Format32bppArgb))
        {
            for (int y = 0; y < 4; y++)
                for (int x = 0; x < 4; x++)
                {
                    Color c = Color.Transparent;
                    if (((x - y) & 3) < 2) c = Color.FromArgb(70, 0, 0, 0);
                    else if (((x + y) & 3) < 2) c = Color.FromArgb(10, 255, 255, 255);
                    tile.SetPixel(x, y, c);
                }
            return new TextureBrush(tile);
        }
    }

    public static ContextMenuStrip Menu()
    {
        var cm = new ContextMenuStrip();
        cm.Font = Ui.F(10f, FontStyle.Regular);
        cm.ForeColor = Color.FromArgb(239, 232, 255);
        cm.ShowImageMargin = false;
        cm.ShowCheckMargin = false;
        cm.Renderer = new ToolStripProfessionalRenderer(new DarkColors());
        return cm;
    }

    public static void Well(Graphics g, Rectangle r)
    {
        float S = Ui.Scale;
        var rf = new RectangleF(r.X, r.Y, r.Width, r.Height);
        using (var p = Gfx.Round(rf, 12 * S))
        {
            using (var br = new LinearGradientBrush(rf, Color.FromArgb(12, 7, 40), Color.FromArgb(21, 12, 64), 90f)) g.FillPath(br, p);
            g.SetClip(p);
            using (var lb = new LinearGradientBrush(new RectangleF(rf.X, rf.Y, rf.Width, 12 * S), Color.FromArgb(210, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 90f)) g.FillRectangle(lb, rf.X, rf.Y, rf.Width, 12 * S);
            g.ResetClip();
        }
        var low = rf; low.Offset(0, 1f * S);
        using (var p = Gfx.Round(low, 12 * S)) using (var pen = new Pen(Color.FromArgb(70, 255, 255, 255), 1f))
        { g.SetClip(new RectangleF(rf.X, rf.Bottom - 3 * S, rf.Width, 6 * S)); g.DrawPath(pen, p); g.ResetClip(); }
    }

    public static void Close(Graphics g, Rectangle rc, bool hot, bool down)
    {
        float S = Ui.Scale;
        var r = new RectangleF(rc.X, rc.Y, rc.Width, rc.Height);
        if (down && hot) r.Offset(0, 1);
        using (var p = Gfx.Round(r, 4 * S))
        {
            using (var br = hot ? Gfx.Gel(r, 0f, 0xffe0e6, 0xff9aa8, 0xe0506a, 0xffb0bc) : Gfx.Gel(r, 0f, 0xffffff, 0xb9c6da, 0x8d9db6, 0xdbe5f4)) g.FillPath(br, p);
            using (var pen = new Pen(Gfx.Rgb(0x4a4f80), 1f)) g.DrawPath(pen, p);
        }
        float cx = r.X + r.Width / 2f, cy = r.Y + r.Height / 2f;
        using (var pen = new Pen(Gfx.Rgb(0x1a1050), 1.6f * S))
        { g.DrawLine(pen, cx - 4 * S, cy - 4 * S, cx + 4 * S, cy + 4 * S); g.DrawLine(pen, cx - 4 * S, cy + 4 * S, cx + 4 * S, cy - 4 * S); }
    }

    public static void Frame(Graphics g, int W, int H, string title, bool maxed, TextureBrush carbon, bool tg)
    {
        float S = Ui.Scale;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        var rc = new Rectangle(0, 0, W, H);
        using (var lb = new LinearGradientBrush(rc, Color.FromArgb(52, 32, 122), Color.FromArgb(21, 11, 58), 90f)) g.FillRectangle(lb, rc);
        g.FillRectangle(carbon, rc);
        float b = 3 * S;
        using (var p = Gfx.Round(new RectangleF(b / 2f, b / 2f, W - b, H - b), maxed ? 1f : 13 * S))
        using (var cb = Gfx.Chrome(new RectangleF(0, 0, W, H)))
        using (var pen = new Pen(cb, b)) g.DrawPath(pen, p);
        float[] sx = new float[] { b + 8 * S, W - b - 18 * S, b + 8 * S, W - b - 18 * S };
        float[] sy = new float[] { b + 8 * S, b + 8 * S, H - b - 18 * S, H - b - 18 * S };
        for (int i = 0; i < 4; i++)
        {
            float d = 10 * S;
            using (var sh = new SolidBrush(Color.FromArgb(150, 0, 0, 0))) g.FillEllipse(sh, sx[i], sy[i] + 1 * S, d, d);
            using (var path = new GraphicsPath())
            {
                path.AddEllipse(sx[i], sy[i], d, d);
                using (var pg = new PathGradientBrush(path))
                {
                    pg.CenterPoint = new PointF(sx[i] + d * .35f, sy[i] + d * .3f);
                    pg.CenterColor = Color.White;
                    pg.SurroundColors = new Color[] { Gfx.Rgb(0x3a4062) };
                    g.FillPath(pg, path);
                }
            }
            var st = g.Save();
            g.TranslateTransform(sx[i] + d / 2f, sy[i] + d / 2f); g.RotateTransform(35f);
            using (var pen = new Pen(Gfx.Rgb(0x2a2f4e), 1.6f * S)) g.DrawLine(pen, -d * .38f, 0, d * .38f, 0);
            g.Restore(st);
        }
        float tw = Gfx.SpacedWidth(g, title, fTitle, 4f * S);
        float tx = (W - tw) / 2f, ty = b + (40 * S - fTitle.GetHeight(g)) / 2f;
        Gfx.Spaced(g, title, fTitle, Color.FromArgb(90, 169, 140, 255), tx - 1, ty, 4f * S);
        Gfx.Spaced(g, title, fTitle, Color.Black, tx, ty + 1, 4f * S);
        Gfx.Spaced(g, title, fTitle, Gfx.Rgb(0xefe8ff), tx, ty, 4f * S);
        float[] gy = tg ? new float[] { b + 40 * S, b + 96 * S } : new float[] { b + 40 * S };
        foreach (float y in gy)
        {
            using (var pen = new Pen(Color.FromArgb(150, 0, 0, 0), 1f)) g.DrawLine(pen, b, y, W - b, y);
            using (var pen = new Pen(Color.FromArgb(36, 255, 255, 255), 1f)) g.DrawLine(pen, b, y + 1, W - b, y + 1);
        }
    }
}

class PopupMenu : Form
{
    public static DateTime LastClosed = DateTime.MinValue;
    float S = Ui.Scale, scroll, scrollT, maxScroll, grab;
    string[] items;
    int cur, hot = -1, ih, visN;
    bool drag;
    Action<int> pick;
    Timer tm = new Timer();
    Stopwatch sw = Stopwatch.StartNew();
    double last;
    TextureBrush carbon = Skin.Carbon();
    Font f = new Font("Tahoma", 10f);
    StringFormat sf = new StringFormat(StringFormatFlags.NoWrap) { Trimming = StringTrimming.EllipsisCharacter, LineAlignment = StringAlignment.Center };

    PopupMenu(string[] items, int cur, int width, Action<int> pick)
    {
        this.items = items; this.cur = cur; this.pick = pick;
        ih = Ui.D(30);
        visN = Math.Min(items.Length, 7);
        FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; StartPosition = FormStartPosition.Manual; TopMost = true; KeyPreview = true;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer, true);
        BackColor = Color.FromArgb(14, 9, 44);
        ClientSize = new Size(width, visN * ih + Ui.D(8));
        maxScroll = Math.Max(0, (items.Length - visN) * ih);
        if (cur >= 0) { scrollT = Gfx.Clamp((cur - visN / 2) * ih, 0f, maxScroll); scroll = scrollT; }
        tm.Interval = 16;
        tm.Tick += delegate
        {
            double now = sw.Elapsed.TotalSeconds;
            float dt = (float)Math.Min(0.1, now - last);
            last = now;
            if (Math.Abs(scroll - scrollT) > 0.2f) { scroll = Gfx.Ease(scroll, scrollT, dt, 18f); UpdateHot(); Invalidate(); }
        };
        Deactivate += delegate { Close(); };
    }

    public static void Open(Form owner, Rectangle anchor, string[] items, int cur, Action<int> pick)
    {
        if (items.Length == 0) return;
        var f = new PopupMenu(items, cur, Math.Max(anchor.Width, Ui.D(190)), pick);
        var wa = Screen.FromPoint(new Point(anchor.X, anchor.Bottom)).WorkingArea;
        int x = anchor.X, y = anchor.Bottom + Ui.D(2);
        if (x + f.Width > wa.Right) x = wa.Right - f.Width;
        if (y + f.Height > wa.Bottom) y = anchor.Top - f.Height - Ui.D(2);
        if (y < wa.Top) y = wa.Top;
        f.Location = new Point(x, y);
        if (owner != null) f.Show(owner); else f.Show();
    }

    protected override void OnLoad(EventArgs e)
    {
        base.OnLoad(e);
        using (var p = Gfx.Round(new RectangleF(0, 0, Width, Height), 10 * S)) Region = new Region(p);
        tm.Start();
    }
    protected override void OnFormClosed(FormClosedEventArgs e) { tm.Stop(); LastClosed = DateTime.Now; base.OnFormClosed(e); }

    float Inner { get { return 4 * S; } }
    bool HasBar { get { return maxScroll > 0.5f; } }
    RectangleF Track() { return new RectangleF(Width - Inner - 9 * S, Inner + 2 * S, 8 * S, Height - 2 * Inner - 4 * S); }
    RectangleF Thumb()
    {
        var tr = Track();
        float th = Math.Max(24 * S, tr.Height * visN / (float)items.Length);
        return new RectangleF(tr.X, tr.Y + (maxScroll > 0 ? scroll / maxScroll : 0f) * (tr.Height - th), tr.Width, th);
    }

    int IndexAt(Point p)
    {
        float iw = Width - 2 * Inner - (HasBar ? 12 * S : 0);
        if (p.X < Inner || p.X > Inner + iw) return -1;
        int i = (int)Math.Floor((p.Y - Inner + scroll) / ih);
        return (i >= 0 && i < items.Length && p.Y >= Inner && p.Y <= Height - Inner) ? i : -1;
    }
    void UpdateHot()
    {
        if (drag) return;
        Point p = PointToClient(Cursor.Position);
        if (ClientRectangle.Contains(p)) hot = IndexAt(p);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (drag)
        {
            var tr = Track(); var th = Thumb();
            float range = tr.Height - th.Height;
            if (range > 1f) { scrollT = Gfx.Clamp((e.Y - grab - tr.Y) / range * maxScroll, 0f, maxScroll); scroll = scrollT; }
            Invalidate(); return;
        }
        hot = IndexAt(e.Location);
        Invalidate();
    }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); if (!drag) { hot = -1; Invalidate(); } }
    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button != MouseButtons.Left || !HasBar) return;
        var tr = Track(); var th = Thumb();
        if (Gfx.Inf(th, 3 * S).Contains(e.Location)) { drag = true; grab = e.Y - th.Y; }
        else if (Gfx.Inf(tr, 3 * S).Contains(e.Location)) scrollT = Gfx.Clamp(scrollT + (e.Y < th.Y ? -1 : 1) * visN * ih * 0.9f, 0f, maxScroll);
    }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        if (drag) { drag = false; return; }
        if (e.Button == MouseButtons.Left && hot >= 0) Choose(hot);
    }
    protected override void OnMouseWheel(MouseEventArgs e)
    {
        base.OnMouseWheel(e);
        scrollT = Gfx.Clamp(scrollT - e.Delta / 120f * ih, 0f, maxScroll);
    }
    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.KeyCode == Keys.Escape) Close();
        else if (e.KeyCode == Keys.Enter) { if (hot >= 0) Choose(hot); }
        else if (e.KeyCode == Keys.Down || e.KeyCode == Keys.Up)
        {
            int i = hot >= 0 ? hot : cur;
            i = Math.Max(0, Math.Min(items.Length - 1, i + (e.KeyCode == Keys.Down ? 1 : -1)));
            hot = i;
            if (i * ih < scrollT) scrollT = i * ih;
            else if ((i + 1) * ih > scrollT + visN * ih) scrollT = (i + 1) * ih - visN * ih;
            Invalidate();
        }
    }
    void Choose(int i) { Close(); pick(i); }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        var rc = ClientRectangle;
        using (var br = new LinearGradientBrush(rc, Color.FromArgb(26, 15, 74), Color.FromArgb(10, 6, 34), 90f)) g.FillRectangle(br, rc);
        g.FillRectangle(carbon, rc);
        float iw = Width - 2 * Inner - (HasBar ? 12 * S : 0);
        g.SetClip(new RectangleF(Inner, Inner, Width - 2 * Inner, Height - 2 * Inner));
        for (int i = 0; i < items.Length; i++)
        {
            float y = Inner + i * ih - scroll;
            if (y + ih < 0 || y > Height) continue;
            var r = new RectangleF(Inner, y + 1 * S, iw, ih - 2 * S);
            if (i == hot)
                using (var p = Gfx.Round(r, 6 * S))
                {
                    using (var br = new LinearGradientBrush(r, Color.FromArgb(130, 98, 238), Color.FromArgb(76, 48, 170), 90f)) g.FillPath(br, p);
                    using (var pen = new Pen(Color.FromArgb(170, 183, 156, 255), 1f)) g.DrawPath(pen, p);
                }
            if (i == cur) Gfx.Led(g, r.X + 8 * S, r.Y + r.Height / 2f - 3 * S, 6 * S, Color.FromArgb(61, 255, 90));
            Gfx.GlowText(g, items[i], f, new RectangleF(r.X + 22 * S, r.Y, r.Width - 28 * S, r.Height), i == hot ? Color.White : Gfx.Rgb(0xe4dcff), Color.Empty, 1f, sf);
        }
        g.ResetClip();
        if (HasBar)
        {
            var tr = Track(); var th = Thumb();
            using (var p = Gfx.Round(new RectangleF(tr.X + 1.5f * S, tr.Y, tr.Width - 3 * S, tr.Height), 2.5f * S))
            {
                using (var b = new SolidBrush(Color.FromArgb(160, 0, 0, 0))) g.FillPath(b, p);
                using (var pen = new Pen(Color.FromArgb(40, 255, 255, 255), 1f)) g.DrawPath(pen, p);
            }
            bool act = drag || Gfx.Inf(th, 3 * S).Contains(PointToClient(Cursor.Position));
            using (var p = Gfx.Round(th, th.Width / 2f))
            {
                if (act) using (var pen = new Pen(Color.FromArgb(90, 120, 220, 255), 3 * S)) g.DrawPath(pen, p);
                using (var br = new LinearGradientBrush(th, act ? Gfx.Rgb(0xffffff) : Gfx.Rgb(0xe6ecfb), act ? Gfx.Rgb(0x9aa6d0) : Gfx.Rgb(0x7882a8), 0f)) g.FillPath(br, p);
                using (var pen = new Pen(Color.FromArgb(180, 40, 40, 90), 1f)) g.DrawPath(pen, p);
            }
        }
        using (var p = Gfx.Round(new RectangleF(1 * S, 1 * S, Width - 2 * S, Height - 2 * S), 9 * S))
        using (var cb = Gfx.Chrome(new RectangleF(0, 0, Width, Height)))
        using (var pen = new Pen(cb, 2 * S)) g.DrawPath(pen, p);
    }
}

class Lbl : Control
{
    public Color Tint = Color.Empty;
    bool muted;
    Font f;
    StringFormat sf = new StringFormat { Trimming = StringTrimming.EllipsisCharacter };
    public Lbl(string text, bool muted, bool wrap)
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        this.muted = muted;
        f = muted ? new Font("Tahoma", 9f) : new Font("Tahoma", 9f, FontStyle.Bold);
        if (!wrap) sf.FormatFlags = StringFormatFlags.NoWrap;
        Text = text;
    }
    protected override void OnTextChanged(EventArgs e) { base.OnTextChanged(e); Invalidate(); }
    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        Color fore = Tint != Color.Empty ? Tint : (muted ? Gfx.Rgb(0xd6c8ff) : Gfx.Rgb(0xefe8ff));
        Gfx.GlowText(g, Text, f, new RectangleF(0, 0, Width, Height), fore, Color.Empty, 1f, sf);
    }
}

class FieldBox : Control, IStep
{
    float S = Ui.Scale, foc, focD = -1f, pad;
    TextBox tb = new TextBox();
    bool multi;
    public event EventHandler Changed;

    public FieldBox(bool multiline, bool password)
    {
        multi = multiline;
        pad = 6 * S;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        tb.BorderStyle = BorderStyle.None;
        tb.BackColor = Color.FromArgb(5, 3, 26);
        tb.ForeColor = Color.FromArgb(159, 240, 255);
        tb.Font = new Font("Consolas", 10f);
        tb.Multiline = multiline;
        if (multiline) { tb.ScrollBars = ScrollBars.None; tb.WordWrap = true; }
        tb.UseSystemPasswordChar = password;
        tb.TextChanged += delegate { var h = Changed; if (h != null) h(this, EventArgs.Empty); };
        Controls.Add(tb);
    }
    public string Value { get { return tb.Text; } set { tb.Text = value ?? ""; } }
    public bool InputFocused { get { return tb.Focused; } }
    public bool IsMultiline { get { return multi; } }
    public void FocusInput() { tb.Focus(); }
    public void Place(int x, int y, int w, int h) { SetBounds(x - (int)pad, y - (int)pad, w + 2 * (int)pad, h + 2 * (int)pad); }
    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        int ph = Height - 2 * (int)pad;
        tb.Width = Width - 2 * (int)pad - (int)(28 * S);
        if (multi) { tb.Height = ph - (int)(16 * S); tb.Location = new Point((int)pad + (int)(14 * S), (int)pad + (int)(8 * S)); }
        else tb.Location = new Point((int)pad + (int)(14 * S), (int)pad + (ph - tb.Height) / 2);
    }
    public void Step(float dt)
    {
        foc = Gfx.Ease(foc, tb.Focused ? 1f : 0f, dt, 12f);
        if (Math.Abs(foc - focD) > 0.004f) Invalidate();
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        focD = foc;
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var pill = new RectangleF(pad, pad, Width - 2 * pad, Height - 2 * pad);
        float rad = multi ? 12 * S : pill.Height / 2f;
        for (int k = 3; k >= 1; k--)
            using (var p = Gfx.Round(Gfx.Inf(pill, k * 1.5f * S), rad + k * 1.5f * S))
            using (var pen = new Pen(Color.FromArgb((int)(60 * foc) / k, 61, 232, 255), 2 * S)) g.DrawPath(pen, p);
        using (var p = Gfx.Round(pill, rad))
        {
            using (var b = new SolidBrush(Color.FromArgb(5, 3, 26))) g.FillPath(b, p);
            g.SetClip(p);
            using (var lb = new LinearGradientBrush(new RectangleF(pill.X, pill.Y, pill.Width, 8 * S), Color.FromArgb(200, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 90f)) g.FillRectangle(lb, pill.X, pill.Y, pill.Width, 8 * S);
            g.ResetClip();
            using (var pen = new Pen(Color.FromArgb((int)(70 + 150 * foc), foc > 0.5f ? Color.FromArgb(61, 232, 255) : Color.FromArgb(26, 15, 74)), 1.2f * S)) g.DrawPath(pen, p);
        }
        var low = pill; low.Offset(0, 1f * S);
        using (var p = Gfx.Round(low, rad)) using (var pen = new Pen(Color.FromArgb(60, 255, 255, 255), 1f))
        { g.SetClip(new RectangleF(pill.X, pill.Bottom - 2 * S, pill.Width, 4 * S)); g.DrawPath(pen, p); g.ResetClip(); }
    }
}

class PickBox : Control, IStep
{
    float S = Ui.Scale, hov, hovD = -1f, pad;
    bool isHot;
    int idx;
    Font f = new Font("Consolas", 10f);
    StringFormat sf = new StringFormat(StringFormatFlags.NoWrap) { Trimming = StringTrimming.EllipsisCharacter, LineAlignment = StringAlignment.Center };
    public List<string> Items = new List<string>();
    public event EventHandler Changed;

    public PickBox()
    {
        pad = 6 * S;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        Cursor = Cursors.Hand;
    }
    public int Index { get { return idx; } set { idx = value; Invalidate(); } }
    public void Place(int x, int y, int w, int h) { SetBounds(x - (int)pad, y - (int)pad, w + 2 * (int)pad, h + 2 * (int)pad); }
    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); isHot = true; }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); isHot = false; }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        if (e.Button != MouseButtons.Left) return;
        if ((DateTime.Now - PopupMenu.LastClosed).TotalMilliseconds < 250) return;
        var scr = RectangleToScreen(new Rectangle((int)pad, (int)pad, Width - 2 * (int)pad, Height - 2 * (int)pad));
        PopupMenu.Open(FindForm(), scr, Items.ToArray(), idx, delegate(int n) { idx = n; Invalidate(); var h = Changed; if (h != null) h(this, EventArgs.Empty); });
    }
    public void Step(float dt)
    {
        hov = Gfx.Ease(hov, isHot ? 1f : 0f, dt, 14f);
        if (Math.Abs(hov - hovD) > 0.004f) Invalidate();
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        hovD = hov;
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        var pill = new RectangleF(pad, pad, Width - 2 * pad, Height - 2 * pad);
        for (int k = 3; k >= 1; k--)
            using (var p = Gfx.Round(Gfx.Inf(pill, k * 1.5f * S), pill.Height / 2f + k * 1.5f * S))
            using (var pen = new Pen(Color.FromArgb((int)(50 * hov) / k, 160, 110, 255), 2 * S)) g.DrawPath(pen, p);
        using (var p = Gfx.Round(pill, pill.Height / 2f))
        {
            using (var br = Gfx.Gel(pill, hov * 0.2f - 0.55f, 0xf4eeff, 0xc4aaff, 0x8f6af0, 0xd2bcff)) g.FillPath(br, p);
            using (var pen = new Pen(Gfx.Rgb(0x6a4fc0), 1f)) g.DrawPath(pen, p);
        }
        string t = idx >= 0 && idx < Items.Count ? Items[idx] : "";
        Gfx.GlowText(g, t, f, new RectangleF(pill.X + 16 * S, pill.Y, pill.Width - 48 * S, pill.Height), Gfx.Rgb(0xefe8ff), Color.Empty, 1f, sf);
        float cx = pill.Right - 20 * S, cy = pill.Y + pill.Height / 2f;
        using (var b = new SolidBrush(Gfx.Rgb(0xefe8ff)))
            g.FillPolygon(b, new PointF[] { new PointF(cx - 5 * S, cy - 2 * S), new PointF(cx + 5 * S, cy - 2 * S), new PointF(cx, cy + 4 * S) });
    }
}

class SkinForm : Form
{
    protected float S = Ui.Scale;
    Timer tm = new Timer();
    Stopwatch sw = Stopwatch.StartNew();
    double last;
    TextureBrush carbon = Skin.Carbon();
    Rectangle closeR;
    bool closeHot, closeDown;
    protected List<Rectangle> Wells = new List<Rectangle>();
    string title;

    public SkinForm(string title, int w, int h)
    {
        this.title = title.ToUpper();
        Text = title;
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.CenterParent;
        ShowInTaskbar = false; MaximizeBox = false; MinimizeBox = false; KeyPreview = true;
        BackColor = Color.FromArgb(21, 11, 58);
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        ClientSize = new Size(Ui.D(w), Ui.D(h));
        tm.Interval = 33;
        tm.Tick += delegate
        {
            double now = sw.Elapsed.TotalSeconds;
            float dt = (float)Math.Min(0.1, now - last);
            last = now;
            foreach (Control c in Controls) { var st = c as IStep; if (st != null) st.Step(dt); }
            OnStep(dt);
        };
    }

    protected virtual void OnStep(float dt) { }
    protected virtual void OnAccept() { }

    protected override void OnLoad(EventArgs e) { base.OnLoad(e); tm.Start(); }
    protected override void OnFormClosed(FormClosedEventArgs e) { tm.Stop(); base.OnFormClosed(e); }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        closeR = new Rectangle(ClientSize.Width - Ui.D(3 + 24 + 24), Ui.D(3 + 12), Ui.D(24), Ui.D(16));
        if (Region != null) { Region.Dispose(); Region = null; }
        if (Width > 10 && Height > 10) using (var p = Gfx.Round(new RectangleF(0, 0, Width, Height), 14 * S)) Region = new Region(p);
    }

    protected Lbl AddLabel(string text, int x, int y, int w, int h, bool muted)
    {
        var l = new Lbl(text, muted, h > 20);
        l.SetBounds(Ui.D(x), Ui.D(y), Ui.D(w), Ui.D(h));
        Controls.Add(l);
        return l;
    }
    protected GelButton AddButton(string text, int x, int y, int w)
    {
        var b = new GelButton(text);
        b.Place(Ui.D(x), Ui.D(y), Ui.D(w), Ui.D(32));
        Controls.Add(b);
        return b;
    }
    protected FieldBox AddField(int x, int y, int w, int h, bool multi, bool pass)
    {
        var f = new FieldBox(multi, pass);
        f.Place(Ui.D(x), Ui.D(y), Ui.D(w), Ui.D(h));
        Controls.Add(f);
        return f;
    }
    protected PickBox AddPick(int x, int y, int w)
    {
        var p = new PickBox();
        p.Place(Ui.D(x), Ui.D(y), Ui.D(w), Ui.D(32));
        Controls.Add(p);
        return p;
    }
    protected void AddWell(int x, int y, int w, int h) { Wells.Add(new Rectangle(Ui.D(x), Ui.D(y), Ui.D(w), Ui.D(h))); }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.KeyCode == Keys.Escape) { DialogResult = DialogResult.Cancel; e.Handled = true; }
        else if (e.KeyCode == Keys.Enter)
        {
            foreach (Control c in Controls) { var fb = c as FieldBox; if (fb != null && fb.IsMultiline && fb.InputFocused) return; }
            OnAccept(); e.Handled = true;
        }
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == 0x84)
        {
            long lp = m.LParam.ToInt64();
            Point p = PointToClient(new Point((short)(lp & 0xFFFF), (short)((lp >> 16) & 0xFFFF)));
            m.Result = (IntPtr)((p.Y < Ui.D(43) && !closeR.Contains(p)) ? 2 : 1);
            return;
        }
        base.WndProc(ref m);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        bool h = closeR.Contains(e.Location);
        if (h != closeHot) { closeHot = h; Invalidate(closeR); }
    }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); if (closeHot) { closeHot = false; Invalidate(closeR); } }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); if (e.Button == MouseButtons.Left && closeHot) { closeDown = true; Invalidate(closeR); } }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        bool d = closeDown; closeDown = false; Invalidate(closeR);
        if (d && closeHot) DialogResult = DialogResult.Cancel;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        Skin.Frame(g, Width, Height, title, false, carbon, false);
        foreach (var w in Wells) Skin.Well(g, w);
        Skin.Close(g, closeR, closeHot, closeDown);
    }
}

class MsgDialog : SkinForm
{
    public MsgDialog(string text, string title, bool yesNo) : base(title, 480, 200)
    {
        float f9 = 9f;
        int th;
        using (var g = CreateGraphics())
        using (var f = new Font("Tahoma", f9))
            th = (int)Math.Ceiling(g.MeasureString(text, f, Ui.D(426)).Height / S) + 4;
        int h = 59 + th + 24 + 51;
        ClientSize = new Size(Ui.D(480), Ui.D(h));
        var l = AddLabel(text, 27, 59, 426, th, true);
        l.Tint = Gfx.Rgb(0xefe8ff);
        int by = h - 51;
        if (yesNo)
        {
            var yes = AddButton("Да", 480 - 27 - 112 - 12 - 112, by, 112);
            var no = AddButton("Нет", 480 - 27 - 112, by, 112);
            yes.Click += delegate { DialogResult = DialogResult.Yes; };
            no.Click += delegate { DialogResult = DialogResult.No; };
            accept = DialogResult.Yes;
        }
        else
        {
            var ok = AddButton("OK", 480 - 27 - 112, by, 112);
            ok.Click += delegate { DialogResult = DialogResult.OK; };
            accept = DialogResult.OK;
        }
    }
    DialogResult accept;
    protected override void OnAccept() { DialogResult = accept; }
}

static class Dlg
{
    public static DialogResult Box(IWin32Window owner, string text, string title, bool yesNo)
    {
        using (var d = new MsgDialog(text, title, yesNo))
        {
            if (owner == null) { d.StartPosition = FormStartPosition.CenterScreen; return d.ShowDialog(); }
            return d.ShowDialog(owner);
        }
    }
}

class PromptDialog : SkinForm
{
    FieldBox box;
    public string Value { get { return box.Value; } }
    public PromptDialog(string prompt) : base("SSH", 520, 220)
    {
        TopMost = true; ShowInTaskbar = true;
        StartPosition = FormStartPosition.CenterScreen;
        bool secret = prompt.IndexOf("assword", StringComparison.OrdinalIgnoreCase) >= 0 || prompt.IndexOf("assphrase", StringComparison.OrdinalIgnoreCase) >= 0;
        var l = AddLabel(prompt, 27, 59, 466, 56, true);
        l.Tint = Gfx.Rgb(0xefe8ff);
        box = AddField(27, 124, 466, 32, false, secret);
        var ok = AddButton("OK", 520 - 27 - 112 - 12 - 112, 169, 112);
        var cancel = AddButton("Отмена", 520 - 27 - 112, 169, 112);
        ok.Click += delegate { DialogResult = DialogResult.OK; };
        cancel.Click += delegate { DialogResult = DialogResult.Cancel; };
        Shown += delegate { box.FocusInput(); };
    }
    protected override void OnAccept() { DialogResult = DialogResult.OK; }
}

class KeyDialog : SkinForm
{
    Config cfg;
    KeyItem k;
    bool isNew, busy;
    FieldBox name, path, pass;
    GelButton ok, cancel, browse;
    Lbl status;
    float anim;

    public KeyDialog(Config c, KeyItem key, bool isNewKey) : base(isNewKey ? "Новый ключ" : "Ключ: " + key.Name, 600, 360)
    {
        cfg = c; k = key; isNew = isNewKey;
        AddLabel("Название", 27, 72, 110, 20, false);
        name = AddField(143, 64, 430, 32, false, false);
        name.Value = k.Name ?? "";
        if (!isNew) name.Enabled = false;
        AddLabel("Файл ключа", 27, 120, 110, 20, false);
        path = AddField(143, 112, 330, 32, false, false);
        path.Value = k.KeyPath ?? "";
        browse = AddButton("Обзор…", 481, 112, 92);
        AddLabel("Пароль ключа", 27, 168, 110, 20, false);
        pass = AddField(143, 160, 430, 32, false, true);
        AddLabel((isNew ? "Оставьте пустым, если у ключа нет пароля. " : "Пусто — оставить сохранённый пароль. ") +
            "Пароль хранится в зашифрованном виде (Windows DPAPI) и доступен только вашей учётной записи Windows.", 143, 208, 430, 52, true);
        status = AddLabel("", 27, 317, 290, 20, false);
        status.Tint = Color.FromArgb(255, 210, 90);
        ok = AddButton("Сохранить", 600 - 27 - 112 - 12 - 120, 309, 120);
        cancel = AddButton("Отмена", 600 - 27 - 112, 309, 112);
        cancel.Click += delegate { DialogResult = DialogResult.Cancel; };
        ok.Click += delegate { Save(); };
        browse.Click += delegate
        {
            using (var ofd = new OpenFileDialog())
            {
                string ssh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh");
                if (Directory.Exists(ssh)) ofd.InitialDirectory = ssh;
                ofd.Filter = "Все файлы|*.*";
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    path.Value = ofd.FileName;
                    if (name.Value.Trim().Length == 0) name.Value = Path.GetFileName(ofd.FileName);
                }
            }
        };
        Shown += delegate { (isNew ? name : pass).FocusInput(); };
    }

    protected override void OnAccept() { Save(); }
    protected override void OnStep(float dt)
    {
        if (!busy) return;
        anim += dt;
        status.Text = "Проверка пароля ключа" + new string('.', 1 + ((int)(anim * 3f) % 3));
    }

    void SetBusy(bool b)
    {
        busy = b; ok.Enabled = !b; browse.Enabled = !b;
        if (!b) status.Text = "";
    }

    void Save()
    {
        if (busy) return;
        string n = name.Value.Trim(), pth = path.Value.Trim();
        if (n.Length == 0 || pth.Length == 0) { Dlg.Box(this, "Укажите название и файл ключа.", "SSH Hosts", false); return; }
        if (!File.Exists(pth)) { Dlg.Box(this, "Файл ключа не найден.", "SSH Hosts", false); return; }
        if (isNew && cfg.Keys.Any(x => x.Name == n)) { Dlg.Box(this, "Ключ с таким названием уже есть.", "SSH Hosts", false); return; }
        string pw = pass.Value;
        if (pw.Length == 0 && !string.IsNullOrEmpty(k.Pass))
        {
            try { pw = Store.Unprotect(k.Pass); } catch { }
        }
        SetBusy(true);
        anim = 0f;
        System.Threading.ThreadPool.QueueUserWorkItem(delegate
        {
            string err;
            int r = Ssh.CheckKey(pth, pw, out err);
            try { BeginInvoke(new Action(delegate { Finish(r, err, n, pth); })); } catch { }
        });
    }

    void Finish(int r, string err, string n, string pth)
    {
        if (IsDisposed) return;
        SetBusy(false);
        if (r != 0)
        {
            string low = (err ?? "").ToLower();
            if (r == 1 && (low.IndexOf("too open") >= 0 || low.IndexOf("unprotected") >= 0 || low.IndexOf("bad permissions") >= 0 || low.IndexOf("bad owner") >= 0))
            {
                if (Dlg.Box(this, "У файла ключа слишком широкие права доступа, поэтому ssh отвергает его (в консоли это выглядит как «Permission denied»).\n\nИсправить права: оставить доступ только вашей учётной записи?", "SSH Hosts", true) == DialogResult.Yes)
                {
                    if (Ssh.FixPerms(pth)) Save();
                    else Dlg.Box(this, "Не удалось изменить права. Попробуйте вручную: свойства файла → Безопасность → оставить только свою учётную запись.", "SSH Hosts", false);
                }
                return;
            }
            if (r == 1 && low.IndexOf("passphrase") >= 0)
            {
                Dlg.Box(this, "Неверный пароль ключа (или ключ защищён паролем, а поле пустое). Проверьте пароль и попробуйте снова.", "SSH Hosts", false);
                return;
            }
            string why = r == 2 ? "Не удалось запустить ssh-keygen (установлен ли клиент OpenSSH?)\n" + err
                : r == 3 ? "ssh-keygen не ответил за 15 секунд. Проверьте версию OpenSSH командой ssh -V (нужна 8.4 или новее)."
                : err;
            if (Dlg.Box(this, "Не удалось проверить ключ:\n" + why + "\n\nСохранить всё равно?", "SSH Hosts", true) != DialogResult.Yes) return;
        }
        k.Name = n;
        k.KeyPath = pth;
        if (pass.Value.Length > 0) k.Pass = Store.Protect(pass.Value);
        DialogResult = DialogResult.OK;
    }
}

class KeysDialog : SkinForm
{
    Config cfg;
    ListBox list;
    Lbl empty;
    Font fN = new Font("Tahoma", 10f, FontStyle.Bold), fP = new Font("Consolas", 8.5f);
    StringFormat sf = new StringFormat(StringFormatFlags.NoWrap) { Trimming = StringTrimming.EllipsisCharacter };

    public KeysDialog(Config c) : base("Ключи", 640, 420)
    {
        cfg = c;
        AddWell(27, 59, 440, 300);
        list = new ListBox();
        list.BorderStyle = BorderStyle.None;
        list.DrawMode = DrawMode.OwnerDrawFixed;
        list.ItemHeight = Ui.D(48);
        list.IntegralHeight = false;
        list.BackColor = Color.FromArgb(14, 9, 44);
        list.Bounds = new Rectangle(Ui.D(27 + 8), Ui.D(59 + 8), Ui.D(440 - 16), Ui.D(300 - 16));
        list.DrawItem += DrawKey;
        Controls.Add(list);
        empty = AddLabel("Ключей пока нет. Нажмите «Добавить».", 27 + 20, 59 + 130, 400, 20, true);
        var add = AddButton("Добавить", 479, 63, 134);
        var edit = AddButton("Изменить", 479, 107, 134);
        var del = AddButton("Удалить", 479, 151, 134);
        var close = AddButton("Закрыть", 479, 369, 134);
        close.Click += delegate { DialogResult = DialogResult.OK; };
        add.Click += delegate
        {
            var k = new KeyItem();
            using (var d = new KeyDialog(cfg, k, true))
                if (d.ShowDialog(this) == DialogResult.OK) { cfg.Keys.Add(k); Store.Save(cfg); Reload(); }
        };
        edit.Click += delegate
        {
            if (list.SelectedIndex < 0) return;
            var k = cfg.Keys[list.SelectedIndex];
            using (var d = new KeyDialog(cfg, k, false))
                if (d.ShowDialog(this) == DialogResult.OK) { Store.Save(cfg); Reload(); }
        };
        del.Click += delegate
        {
            if (list.SelectedIndex < 0) return;
            var k = cfg.Keys[list.SelectedIndex];
            if (Dlg.Box(this, "Удалить ключ «" + k.Name + "» из программы?\n(Сам файл ключа не удаляется.)", "SSH Hosts", true) != DialogResult.Yes) return;
            foreach (var h in cfg.Hosts) if (h.Key == k.Name) h.Key = "";
            cfg.Keys.Remove(k);
            Store.Save(cfg); Reload();
        };
        Reload();
    }

    void Reload()
    {
        list.Items.Clear();
        foreach (var k in cfg.Keys) list.Items.Add(k.Name);
        if (list.Items.Count > 0) list.SelectedIndex = 0;
        empty.Visible = cfg.Keys.Count == 0;
    }

    void DrawKey(object sender, DrawItemEventArgs e)
    {
        if (e.Index < 0 || e.Index >= cfg.Keys.Count) return;
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        var k = cfg.Keys[e.Index];
        bool sel = (e.State & DrawItemState.Selected) != 0;
        var r = new RectangleF(e.Bounds.X + 2 * S, e.Bounds.Y + 2 * S, e.Bounds.Width - 4 * S, e.Bounds.Height - 4 * S);
        using (var bg = new SolidBrush(Color.FromArgb(14, 9, 44))) g.FillRectangle(bg, e.Bounds);
        using (var p = Gfx.Round(r, 8 * S))
        {
            if (sel)
            {
                using (var br = new LinearGradientBrush(r, Color.FromArgb(120, 90, 230), Color.FromArgb(70, 45, 160), 90f)) g.FillPath(br, p);
                using (var pen = new Pen(Gfx.Rgb(0xb79cff), 1f)) g.DrawPath(pen, p);
            }
            else using (var br = new SolidBrush(Color.FromArgb(40, 255, 255, 255))) g.FillPath(br, p);
        }
        Gfx.GlowText(g, k.Name ?? "", fN, new RectangleF(r.X + 12 * S, r.Y + 5 * S, r.Width - 150 * S, 18 * S), Color.White, Color.Empty, 1f, sf);
        Gfx.GlowText(g, k.KeyPath ?? "", fP, new RectangleF(r.X + 12 * S, r.Y + 24 * S, r.Width - 24 * S, 14 * S), Gfx.Rgb(0x9ff0ff), Color.Empty, 1f, sf);
        bool has = !string.IsNullOrEmpty(k.Pass);
        using (var sr = new StringFormat(StringFormatFlags.NoWrap) { Alignment = StringAlignment.Far })
            Gfx.GlowText(g, has ? "пароль сохранён" : "без пароля", fP, new RectangleF(r.Right - 150 * S, r.Y + 7 * S, 138 * S, 14 * S), has ? Gfx.Rgb(0x8dff9a) : Gfx.Rgb(0x8a7fb5), Color.Empty, 1f, sr);
    }
}

class HostDialog : SkinForm
{
    Config cfg;
    HostItem h;
    FieldBox name, cmd;
    PickBox key;
    Lbl prev;

    public HostDialog(Config c, HostItem item, bool isNew) : base(isNew ? "Новый хост" : "Хост", 600, 380)
    {
        cfg = c; h = item;
        AddLabel("Название", 27, 72, 110, 20, false);
        name = AddField(143, 64, 430, 32, false, false);
        name.Value = h.Name ?? "";
        AddLabel("Команда ssh", 27, 120, 110, 20, false);
        cmd = AddField(143, 112, 430, 84, true, false);
        cmd.Value = h.Command ?? "";
        AddLabel("Ключ", 27, 216, 110, 20, false);
        key = AddPick(143, 208, 430);
        key.Items.Add("(без ключа)");
        foreach (var k in cfg.Keys) key.Items.Add(k.Name);
        int idx = key.Items.IndexOf(h.Key ?? "");
        key.Index = idx > 0 ? idx : 0;
        AddLabel("Разбор", 27, 264, 110, 20, false);
        prev = AddLabel("", 143, 264, 430, 40, true);
        cmd.Changed += delegate { UpdatePrev(); };
        UpdatePrev();
        var ok = AddButton("Сохранить", 600 - 27 - 112 - 12 - 120, 329, 120);
        var cancel = AddButton("Отмена", 600 - 27 - 112, 329, 112);
        ok.Click += delegate { Save(); };
        cancel.Click += delegate { DialogResult = DialogResult.Cancel; };
        Shown += delegate { name.FocusInput(); };
    }

    protected override void OnAccept() { Save(); }

    void Save()
    {
        if (name.Value.Trim().Length == 0 || Ssh.Strip(cmd.Value).Length == 0)
        { Dlg.Box(this, "Укажите название и команду.", "SSH Hosts", false); return; }
        h.Name = name.Value.Trim();
        h.Command = cmd.Value.Replace("\r", " ").Replace("\n", " ").Trim();
        h.Key = key.Index > 0 ? key.Items[key.Index] : "";
        DialogResult = DialogResult.OK;
    }

    void UpdatePrev()
    {
        if (Ssh.Strip(cmd.Value).Length == 0)
        {
            prev.Text = "Вставьте команду, например:\nssh -p 22 -L 127.0.0.2:3389:192.168.0.10:3389 root@1.2.3.4";
            return;
        }
        string a, b;
        Ssh.Summary(cmd.Value, out a, out b);
        prev.Text = a + (b.Length > 0 ? "\n" + b : "");
    }
}

static class Gfx
{
    public static float Clamp(float v, float a, float b) { return v < a ? a : (v > b ? b : v); }
    public static float Ease(float cur, float target, float dt, float rate) { return cur + (target - cur) * (1f - (float)Math.Exp(-rate * dt)); }
    public static RectangleF Inf(RectangleF r, float d) { return new RectangleF(r.X - d, r.Y - d, r.Width + 2 * d, r.Height + 2 * d); }
    public static Color A(Color c, float k) { return Color.FromArgb((int)Clamp(c.A * k, 0f, 255f), c); }
    public static Color Lerp(Color a, Color b, float t)
    {
        t = Clamp(t, 0f, 1f);
        return Color.FromArgb(a.A + (int)((b.A - a.A) * t), a.R + (int)((b.R - a.R) * t), a.G + (int)((b.G - a.G) * t), a.B + (int)((b.B - a.B) * t));
    }
    public static Color Rgb(int rgb) { return Color.FromArgb(255, (rgb >> 16) & 255, (rgb >> 8) & 255, rgb & 255); }

    public static GraphicsPath Round(RectangleF r, float rad)
    {
        var p = new GraphicsPath();
        float d = Math.Min(rad * 2f, Math.Min(r.Width, r.Height));
        if (d < 1f) { p.AddRectangle(r); return p; }
        p.AddArc(r.X, r.Y, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }

    public static LinearGradientBrush Chrome(RectangleF r)
    {
        if (r.Width < 2f) r.Width = 2f;
        if (r.Height < 2f) r.Height = 2f;
        var b = new LinearGradientBrush(r, Color.White, Color.White, 45f);
        var cb = new ColorBlend(4);
        cb.Colors = new Color[] { Rgb(0xffffff), Rgb(0x8590b0), Rgb(0xe6ecfb), Rgb(0x5a6288) };
        cb.Positions = new float[] { 0f, .3f, .6f, 1f };
        b.InterpolationColors = cb;
        return b;
    }

    // k > 0 осветляет, k < 0 затемняет
    public static LinearGradientBrush Gel(RectangleF r, float k, int top, int mid1, int mid2, int bot)
    {
        if (r.Height < 2f) r.Height = 2f;
        var b = new LinearGradientBrush(r, Color.White, Color.White, 90f);
        var cb = new ColorBlend(4);
        int[] c = new int[] { top, mid1, mid2, bot };
        Color[] cols = new Color[4];
        for (int i = 0; i < 4; i++)
            cols[i] = k >= 0 ? Lerp(Rgb(c[i]), Color.White, k) : Lerp(Rgb(c[i]), Color.Black, -k);
        cb.Colors = cols;
        cb.Positions = new float[] { 0f, .49f, .51f, 1f };
        b.InterpolationColors = cb;
        return b;
    }

    public static float SpacedWidth(Graphics g, string s, Font f, float sp)
    {
        float w = 0;
        foreach (char ch in s)
        {
            if (ch == ' ') w += f.SizeInPoints * g.DpiX / 72f * 0.32f;
            else w += g.MeasureString(ch.ToString(), f, 10000, StringFormat.GenericTypographic).Width;
            w += sp;
        }
        return w - sp;
    }

    public static void Spaced(Graphics g, string s, Font f, Color c, float x, float y, float sp)
    {
        using (var b = new SolidBrush(c))
            foreach (char ch in s)
            {
                if (ch == ' ') { x += f.SizeInPoints * g.DpiX / 72f * 0.32f + sp; continue; }
                g.DrawString(ch.ToString(), f, b, x, y, StringFormat.GenericTypographic);
                x += g.MeasureString(ch.ToString(), f, 10000, StringFormat.GenericTypographic).Width + sp;
            }
    }

    public static void Led(Graphics g, float x, float y, float d, Color c)
    {
        using (var glow = new SolidBrush(Color.FromArgb(46, c))) g.FillEllipse(glow, x - d * .5f, y - d * .5f, d * 2f, d * 2f);
        using (var path = new GraphicsPath())
        {
            path.AddEllipse(x, y, d, d);
            using (var pg = new PathGradientBrush(path))
            {
                pg.CenterPoint = new PointF(x + d * .38f, y + d * .32f);
                pg.CenterColor = Color.White;
                pg.SurroundColors = new Color[] { c };
                g.FillPath(pg, path);
            }
        }
    }

    public static void GlowText(Graphics g, string s, Font f, RectangleF r, Color fore, Color glow, float k, StringFormat sf)
    {
        RectangleF rr = r;
        rr.Offset(0, 1);
        using (var b = new SolidBrush(A(Color.Black, k * 0.8f))) g.DrawString(s, f, b, rr, sf);
        if (glow.A > 0)
            using (var b = new SolidBrush(A(glow, k)))
            {
                rr = r; rr.Offset(-1, 0); g.DrawString(s, f, b, rr, sf);
                rr = r; rr.Offset(1, 0); g.DrawString(s, f, b, rr, sf);
            }
        using (var b = new SolidBrush(A(fore, k))) g.DrawString(s, f, b, r, sf);
    }
}

// Анимация «Месиво»: поле считается попиксельно, затем освещается как рельеф
class Orb
{
    const int N = 80;
    static float[] ST;
    static Orb()
    {
        ST = new float[4096];
        for (int i = 0; i < 4096; i++) ST[i] = (float)Math.Sin(i * 2.0 * Math.PI / 4096.0);
    }
    static float Sn(float x) { return ST[(int)(x * 651.8986f) & 4095]; }

    int kind;
    float p1, p2, p3, p4;
    float[] px = new float[N * N], py = new float[N * N], rad = new float[N * N], ang = new float[N * N];
    float[] hv = new float[N * N], vv = new float[N * N], lv = new float[N * N];
    int[] buf = new int[N * N];
    int[] pal = new int[256];
    public Bitmap Bmp = new Bitmap(N, N, PixelFormat.Format32bppArgb);
    public float T;

    public Orb(int kind, Color[] c3, int seed)
    {
        this.kind = kind;
        var rnd = new Random(seed);
        p1 = (float)rnd.NextDouble() * 6.28f; p2 = (float)rnd.NextDouble() * 6.28f;
        p3 = (float)rnd.NextDouble() * 6.28f; p4 = (float)rnd.NextDouble() * 6.28f;
        T = (float)rnd.NextDouble() * 20f;
        for (int y = 0; y < N; y++)
            for (int x = 0; x < N; x++)
            {
                int i = y * N + x;
                px[i] = (x + .5f) / N * 2f - 1f;
                py[i] = (y + .5f) / N * 2f - 1f;
                rad[i] = (float)Math.Sqrt(px[i] * px[i] + py[i] * py[i]);
                ang[i] = (float)Math.Atan2(py[i], px[i]);
            }
        Color[] cs = new Color[] { c3[0], c3[1], c3[2], c3[0] };
        for (int k = 0; k < 256; k++)
        {
            float u = k / 256f * 3f;
            int s = (int)u;
            float f = u - s;
            Color a = cs[s], b = cs[s + 1];
            pal[k] = (255 << 24) | ((a.R + (int)((b.R - a.R) * f)) << 16) | ((a.G + (int)((b.G - a.G) * f)) << 8) | (a.B + (int)((b.B - a.B) * f));
        }
    }

    public void Render(float energy)
    {
        float t = T;
        float lg = 0.55f + 0.75f * energy;
        for (int i = 0; i < N * N; i++)
        {
            float r0 = rad[i];
            if (r0 > 1.06f) { hv[i] = 0f; vv[i] = 0f; lv[i] = 0f; continue; }
            float x = px[i], y = py[i];
            float wx = x + 0.20f * Sn(3.1f * y + 1.1f * t + p1) + 0.10f * Sn(5.3f * x - 0.7f * t + p2);
            float wy = y + 0.20f * Sn(2.9f * x - 0.9f * t + p3) + 0.10f * Sn(5.1f * y + 1.3f * t + p4);
            float wr = (float)Math.Sqrt(wx * wx + wy * wy);
            float v = Sn(5f * wx + 1.2f * t + p1) + Sn(4f * wy - 0.9f * t + p2) + Sn(3f * (wx + wy) + 0.7f * t + p3) + Sn(6f * wr - 1.5f * t);
            float c;
            if (kind == 0) c = Sn(wr * 16f - t * 1.4f + 1.5708f);
            else if (kind == 1) c = Sn((ang[i] + 0.5f * Sn(wr * 4f + t * 0.6f) + t * 0.15f) * 8f + 1.5708f);
            else c = Sn(ang[i] * 3f + wr * 14f - t * 1.6f + 0.4f * v + 1.5708f);
            float L = 0f;
            if (c > 0f) { float c2 = c * c; float c4 = c2 * c2; L = c4 * c4; if (kind != 0) L *= c2; }
            vv[i] = v; lv[i] = L;
            hv[i] = v * 0.22f + L * 1.2f * lg;
        }
        int ts = (int)(t * 6f);
        for (int y = 0; y < N; y++)
            for (int x = 0; x < N; x++)
            {
                int i = y * N + x;
                float r0 = rad[i];
                if (r0 > 1.06f) { buf[i] = 0; continue; }
                float u = Gfx.Clamp(vv[i] * 0.125f + 0.5f, 0f, 1f);
                int pc = pal[((int)(u * 255f) + ts) & 255];
                float br = (0.30f + 0.70f * u) * (0.80f + 0.40f * energy);
                int il = x > 0 ? i - 1 : i, ir = x < N - 1 ? i + 1 : i, iu = y > 0 ? i - N : i, id = y < N - 1 ? i + N : i;
                float d = ((hv[ir] - hv[il]) + (hv[id] - hv[iu])) * 1.1f;
                float shade = 1f + d * 0.55f;
                float spec = d > 0.45f ? (d - 0.45f) * 1.2f : 0f;
                float lw = lv[i] * (0.55f + 0.6f * energy);
                float vg = 1f - 0.55f * Gfx.Clamp((r0 - 0.62f) / 0.38f, 0f, 1f);
                float R = (((pc >> 16) & 255) * br * shade + 255f * (lw * 0.6f + spec)) * vg;
                float G = (((pc >> 8) & 255) * br * shade + 255f * (lw * 0.55f + spec)) * vg;
                float B = ((pc & 255) * br * shade + 255f * (lw * 0.7f + spec)) * vg;
                float a = Gfx.Clamp((1.02f - r0) * (N * 0.5f), 0f, 1f);
                buf[i] = ((int)(a * 255f) << 24) | ((int)Gfx.Clamp(R, 0f, 255f) << 16) | ((int)Gfx.Clamp(G, 0f, 255f) << 8) | (int)Gfx.Clamp(B, 0f, 255f);
            }
        BitmapData bd = Bmp.LockBits(new Rectangle(0, 0, N, N), ImageLockMode.WriteOnly, PixelFormat.Format32bppArgb);
        Marshal.Copy(buf, 0, bd.Scan0, N * N);
        Bmp.UnlockBits(bd);
    }
}

class Card
{
    public HostItem Host;
    public Orb Orb;
    public RectangleF Cur, Tgt;
    public float Hover, Press, Active, Flash, Impulse, Appear, Age, Delay, Connecting, Sweep = -1f;
    public int Sessions;
    public List<float> Waves = new List<float>();
}

class HostsView : Control
{
    static readonly int[][] PAL = new int[][] {
        new int[] { 0xff3df2, 0x3de8ff, 0xffe27a }, new int[] { 0x8dff9a, 0x3de8ff, 0x8f6af0 },
        new int[] { 0xffe27a, 0xff3df2, 0xff7a3d }, new int[] { 0x3de8ff, 0x8f6af0, 0xffffff },
        new int[] { 0xff5a3d, 0xffe27a, 0xff3df2 }, new int[] { 0x22bfb0, 0xb6ff3d, 0x3de8ff } };
    static readonly int[] KIND = new int[] { 0, 1, 2, 0, 1, 2 };

    float S = Ui.Scale, zoom = 1f;
    bool sbHot, sbDrag;
    float sbGrab;
    public bool NoKeys;
    Config cfg;
    List<Card> all = new List<Card>(), vis = new List<Card>();
    string filter = "";
    Card hot, down, sel;
    float scroll, scrollT, maxScroll, clockT;
    Bitmap bg, bgEdge, glass;
    Font fName = new Font("Tahoma", 11f, FontStyle.Bold), fMeta = new Font("Consolas", 9f);
    StringFormat sf = new StringFormat(StringFormatFlags.NoWrap) { Trimming = StringTrimming.EllipsisCharacter, LineAlignment = StringAlignment.Near };

    public event Action<HostItem> Activated;
    public event Action<HostItem, Point> MenuRequested;
    public event Action StateChanged;

    public HostsView(Config c)
    {
        cfg = c;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.Selectable | ControlStyles.ResizeRedraw, true);
        TabStop = true;
        BackColor = Color.FromArgb(12, 7, 40);
        Sync();
    }

    static int Hash(string s) { unchecked { int h = 17; foreach (char ch in s) h = h * 31 + ch; return h & 0x7fffffff; } }

    public void Sync()
    {
        var keep = new List<Card>();
        foreach (var h in cfg.Hosts)
        {
            Card c = all.FirstOrDefault(x => x.Host == h);
            if (c == null)
            {
                int hs = Hash(h.Name ?? "");
                int pi = hs % 6;
                Color[] cols = new Color[] { Gfx.Rgb(PAL[pi][0]), Gfx.Rgb(PAL[pi][1]), Gfx.Rgb(PAL[pi][2]) };
                c = new Card { Host = h, Orb = new Orb(KIND[pi], cols, hs), Delay = keep.Count * 0.07f };
            }
            keep.Add(c);
        }
        all = keep;
        Refilter();
    }

    public void SetFilter(string f) { filter = (f ?? "").Trim().ToLower(); Refilter(); }

    void Refilter()
    {
        vis = all.Where(c => filter.Length == 0 || ((c.Host.Name ?? "") + " " + (c.Host.Command ?? "")).ToLower().IndexOf(filter) >= 0).ToList();
        if (hot != null && !vis.Contains(hot)) hot = null;
        if (sel == null || !vis.Contains(sel)) sel = vis.Count > 0 ? vis[0] : null;
        Layout2();
        Notify();
    }

    void Notify() { var h = StateChanged; if (h != null) h(); }

    int Cols() { return Width >= Ui.D(560) ? 2 : 1; }

    void Layout2()
    {
        if (Width < 10) return;
        float z = (float)Math.Round(Gfx.Clamp(Width / (778f * Ui.Scale), 1f, 2.2f) * 20f) / 20f;
        if (Math.Abs(z - zoom) > 0.001f)
        {
            zoom = z; S = Ui.Scale * z;
            fName.Dispose(); fMeta.Dispose();
            fName = new Font("Tahoma", 11f * z, FontStyle.Bold); fMeta = new Font("Consolas", 9f * z);
        }
        float P = 16 * S, gx = 24 * S, gy = 16 * S, ch = 92 * S;
        int cols = Cols();
        float cw = (Width - 2 * P - (cols - 1) * gx) / cols;
        for (int i = 0; i < vis.Count; i++)
        {
            var c = vis[i];
            c.Tgt = new RectangleF(P + (i % cols) * (cw + gx), P + (i / cols) * (ch + gy), cw, ch);
            if (c.Cur.Width < 1f) c.Cur = c.Tgt;
        }
        int rows = (vis.Count + cols - 1) / cols;
        float content = 2 * P + rows * ch + Math.Max(0, rows - 1) * gy;
        maxScroll = Math.Max(0f, content - Height);
        scrollT = Gfx.Clamp(scrollT, 0f, maxScroll);
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        Layout2();
        if (bg != null) { bg.Dispose(); bg = null; }
        if (bgEdge != null) { bgEdge.Dispose(); bgEdge = null; }
        if (Region != null) Region.Dispose();
        if (Width > 4 && Height > 4) using (var p = Gfx.Round(new RectangleF(0, 0, Width, Height), 12 * S)) Region = new Region(p);
        Layout2();
    }

    // ---------- состояние и анимация ----------
    public HostItem CurrentHost() { return hot != null ? hot.Host : (sel != null ? sel.Host : null); }
    public bool Hovering() { return hot != null; }
    public int ActiveCount() { int n = 0; foreach (var c in all) n += c.Sessions; return n; }
    public bool AnyConnecting() { foreach (var c in all) if (c.Connecting > 0f) return true; return false; }

    Card Find(HostItem h) { return all.FirstOrDefault(x => x.Host == h); }

    public void Pulse(HostItem h)
    {
        var c = Find(h); if (c == null) return;
        c.Flash = 1f; c.Impulse = 1f; c.Connecting = 1.6f;
        c.Waves.Add(0f); c.Waves.Add(-0.18f);
    }
    public void SessionStart(HostItem h) { var c = Find(h); if (c != null) c.Sessions++; }
    public void SessionEnd(HostItem h)
    {
        var c = Find(h);
        if (c == null) return;
        if (c.Sessions > 0) c.Sessions--;
        c.Waves.Add(0f);
    }

    bool OnScreen(Card c)
    {
        float y = c.Cur.Y - scroll;
        return y + c.Cur.Height > 0 && y < Height;
    }

    public void Step(float dt, bool orbs)
    {
        clockT += dt;
        scroll = Gfx.Ease(scroll, scrollT, dt, 14f);
        foreach (var c in all)
        {
            c.Age += dt;
            c.Appear = Gfx.Ease(c.Appear, c.Age > c.Delay ? 1f : 0f, dt, 7f);
            c.Hover = Gfx.Ease(c.Hover, c == hot ? 1f : 0f, dt, 12f);
            c.Press = Gfx.Ease(c.Press, (c == down && c == hot) ? 1f : 0f, dt, 25f);
            c.Active = Gfx.Ease(c.Active, c.Sessions > 0 ? 1f : 0f, dt, 6f);
            c.Flash = Math.Max(0f, c.Flash - dt * 2.2f);
            c.Impulse = Math.Max(0f, c.Impulse - dt * 1.4f);
            c.Connecting = Math.Max(0f, c.Connecting - dt);
            if (c.Sweep >= 0f) { c.Sweep += dt / 0.55f; if (c.Sweep > 1.2f) c.Sweep = -1f; }
            for (int k = c.Waves.Count - 1; k >= 0; k--)
            {
                c.Waves[k] = c.Waves[k] + dt / 0.9f;
                if (c.Waves[k] > 1f) c.Waves.RemoveAt(k);
            }
            RectangleF r = c.Cur;
            r.X = Gfx.Ease(r.X, c.Tgt.X, dt, 12f); r.Y = Gfx.Ease(r.Y, c.Tgt.Y, dt, 12f);
            r.Width = Gfx.Ease(r.Width, c.Tgt.Width, dt, 12f); r.Height = c.Tgt.Height;
            c.Cur = r;
            float energy = 0.25f + 0.55f * c.Hover + 0.45f * c.Active + c.Impulse;
            if (orbs && OnScreen(c) && c.Appear > 0.05f)
            {
                c.Orb.T += dt * (0.5f + 1.5f * energy);
                c.Orb.Render(Math.Min(energy, 1.3f));
            }
        }
        Invalidate();
    }

    // ---------- ввод ----------
    Card HitTest(Point p)
    {
        for (int i = vis.Count - 1; i >= 0; i--)
        {
            var c = vis[i];
            if (c.Appear < 0.3f) continue;
            if (new RectangleF(c.Cur.X, c.Cur.Y - scroll, c.Cur.Width, c.Cur.Height).Contains(p)) return c;
        }
        return null;
    }

    void SetHot(Card c)
    {
        if (c == hot) return;
        hot = c;
        if (c != null) c.Sweep = 0f;
        Cursor = c != null ? Cursors.Hand : Cursors.Default;
        Notify();
    }

    RectangleF SbTrack() { return new RectangleF(Width - 14 * S, 6 * S, 10 * S, Height - 12 * S); }
    RectangleF SbThumb()
    {
        var tr = SbTrack();
        float th = Math.Max(30 * S, tr.Height * Height / (maxScroll + Height));
        return new RectangleF(tr.X, tr.Y + (maxScroll > 0f ? scroll / maxScroll : 0f) * (tr.Height - th), tr.Width, th);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (sbDrag)
        {
            var tr = SbTrack(); var th = SbThumb();
            float range = tr.Height - th.Height;
            if (range > 1f) { scrollT = Gfx.Clamp((e.Y - sbGrab - tr.Y) / range * maxScroll, 0f, maxScroll); scroll = scrollT; }
            return;
        }
        bool over = maxScroll > 0.5f && Gfx.Inf(SbTrack(), 4 * S).Contains(e.Location);
        sbHot = over;
        if (over) { SetHot(null); Cursor = Cursors.Default; return; }
        SetHot(HitTest(e.Location));
    }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); sbHot = false; SetHot(null); down = null; }
    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        Focus();
        if (e.Button == MouseButtons.Left && maxScroll > 0.5f && Gfx.Inf(SbTrack(), 4 * S).Contains(e.Location))
        {
            var th = SbThumb();
            if (Gfx.Inf(th, 4 * S).Contains(e.Location)) { sbDrag = true; sbGrab = e.Y - th.Y; }
            else scrollT = Gfx.Clamp(scrollT + (e.Y < th.Y ? -1 : 1) * Height * 0.9f, 0f, maxScroll);
            return;
        }
        if (e.Button == MouseButtons.Left) down = hot;
    }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        if (sbDrag) { sbDrag = false; return; }
        if (e.Button == MouseButtons.Left && down != null && down == hot)
        {
            sel = down; Notify();
            var a = Activated; if (a != null) a(down.Host);
        }
        else if (e.Button == MouseButtons.Right && hot != null)
        {
            sel = hot; Notify();
            var m = MenuRequested; if (m != null) m(hot.Host, PointToScreen(e.Location));
        }
        down = null;
    }
    protected override void OnMouseWheel(MouseEventArgs e)
    {
        base.OnMouseWheel(e);
        scrollT = Gfx.Clamp(scrollT - e.Delta / 120f * 60f * S, 0f, maxScroll);
    }
    protected override bool IsInputKey(Keys keyData)
    {
        switch (keyData & Keys.KeyCode)
        {
            case Keys.Left: case Keys.Right: case Keys.Up: case Keys.Down: case Keys.Enter: return true;
        }
        return base.IsInputKey(keyData);
    }
    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        int n = vis.Count;
        if (n == 0) return;
        int i = sel != null ? vis.IndexOf(sel) : 0;
        if (i < 0) i = 0;
        int cols = Cols();
        if (e.KeyCode == Keys.Right) i++;
        else if (e.KeyCode == Keys.Left) i--;
        else if (e.KeyCode == Keys.Down) i += cols;
        else if (e.KeyCode == Keys.Up) i -= cols;
        else if (e.KeyCode == Keys.Enter)
        {
            var a = Activated; if (a != null && sel != null) a(sel.Host);
            e.Handled = true; return;
        }
        else return;
        i = Math.Max(0, Math.Min(n - 1, i));
        sel = vis[i];
        float P = 16 * S;
        if (sel.Tgt.Y - scrollT < P) scrollT = sel.Tgt.Y - P;
        else if (sel.Tgt.Bottom - scrollT > Height - P) scrollT = sel.Tgt.Bottom - Height + P;
        scrollT = Gfx.Clamp(scrollT, 0f, maxScroll);
        e.Handled = true;
        Notify();
    }

    // ---------- рисование ----------
    // ---- фон: выпуклая «металлическая» мандала, медленно вращается ----
    Pen RPen(Color c, float w, bool dashed, float off)
    {
        var p = new Pen(c, w);
        p.LineJoin = LineJoin.Round;
        if (dashed) { p.DashPattern = new float[] { 2.5f * S / w, 6f * S / w }; p.DashOffset = off / w; }
        return p;
    }

    static void Sq(Graphics g, Pen p, float cx, float cy, float s, float deg)
    {
        double a = deg * Math.PI / 180.0, ca = Math.Cos(a), sa = Math.Sin(a);
        float[] ox = { -s, s, s, -s }, oy = { -s, -s, s, s };
        var pts = new PointF[4];
        for (int i = 0; i < 4; i++) pts[i] = new PointF(cx + (float)(ox[i] * ca - oy[i] * sa), cy + (float)(ox[i] * sa + oy[i] * ca));
        g.DrawPolygon(p, pts);
    }

    void MandalaPass(Graphics g, Color lavC, Color cyC, float w, float dx, float dy, float cx, float cy, float k, float angA, float angB, float off)
    {
        cx += dx; cy += dy;
        using (var ls = RPen(lavC, w, false, 0f)) using (var ld = RPen(lavC, w, true, off)) using (var cp = RPen(cyC, w, false, 0f))
        {
            g.DrawEllipse(ls, cx - 360 * k, cy - 360 * k, 720 * k, 720 * k);
            g.DrawEllipse(ld, cx - 330 * k, cy - 330 * k, 660 * k, 660 * k);
            g.DrawEllipse(ls, cx - 270 * k, cy - 270 * k, 540 * k, 540 * k);
            g.DrawEllipse(ld, cx - 200 * k, cy - 200 * k, 400 * k, 400 * k);
            g.DrawEllipse(ls, cx - 130 * k, cy - 130 * k, 260 * k, 260 * k);
            g.DrawEllipse(cp, cx - 40 * k, cy - 40 * k, 80 * k, 80 * k);
            Sq(g, cp, cx, cy, 220 * k, angA);
            Sq(g, cp, cx, cy, 220 * k, angA + 45f);
            Sq(g, ls, cx, cy, 220 * k, angB + 22.5f);
            Sq(g, ls, cx, cy, 220 * k, angB + 67.5f);
        }
    }

    void DrawScroll(Graphics g)
    {
        if (maxScroll < 0.5f) return;
        var tr = SbTrack(); var th = SbThumb();
        bool act = sbHot || sbDrag;
        using (var p = Gfx.Round(new RectangleF(tr.X + 2.5f * S, tr.Y, tr.Width - 5 * S, tr.Height), 2.5f * S))
        {
            using (var b = new SolidBrush(Color.FromArgb(150, 0, 0, 0))) g.FillPath(b, p);
            using (var pen = new Pen(Color.FromArgb(40, 255, 255, 255), 1f)) g.DrawPath(pen, p);
        }
        var tb = new RectangleF(th.X + (act ? 0.5f : 1.5f) * S, th.Y, th.Width - (act ? 1f : 3f) * S, th.Height);
        using (var p = Gfx.Round(tb, tb.Width / 2f))
        {
            if (act) using (var pen = new Pen(Color.FromArgb(90, 120, 220, 255), 3 * S)) g.DrawPath(pen, p);
            using (var br = new LinearGradientBrush(tb, act ? Gfx.Rgb(0xffffff) : Gfx.Rgb(0xe6ecfb), act ? Gfx.Rgb(0x9aa6d0) : Gfx.Rgb(0x7882a8), 0f)) g.FillPath(br, p);
            using (var pen = new Pen(Color.FromArgb(180, 40, 40, 90), 1f)) g.DrawPath(pen, p);
        }
    }

    void DrawBase(Graphics g)
    {
        if (Width < 2 || Height < 2) return;
        var full = new Rectangle(0, 0, Width, Height);
        using (var br = new LinearGradientBrush(full, Color.FromArgb(12, 7, 40), Color.FromArgb(21, 12, 64), 90f)) g.FillRectangle(br, full);
    }

    void DrawEdges(Graphics g)
    {
        int w = Width, h = Height, e = (int)(8 * S) + 1, tp = (int)(12 * S) + 1;
        if (w < 2 * e || h < 2 * tp) return;
        using (var br = new LinearGradientBrush(new Rectangle(0, 0, w, tp), Color.FromArgb(210, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 90f)) g.FillRectangle(br, 0, 0, w, tp);
        using (var br = new LinearGradientBrush(new Rectangle(0, 0, e, h), Color.FromArgb(150, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 0f)) g.FillRectangle(br, 0, 0, e, h);
        using (var br = new LinearGradientBrush(new Rectangle(w - e, 0, e, h), Color.FromArgb(0, 0, 0, 0), Color.FromArgb(150, 0, 0, 0), 0f)) g.FillRectangle(br, w - e, 0, e, h);
        using (var pen = new Pen(Color.FromArgb(60, 255, 255, 255), 1f)) g.DrawLine(pen, 0, h - 1, w, h - 1);
    }

    void DrawMandala(Graphics g)
    {
        float u = Math.Max(1f, Height / 340f);
        float k = Height / 340f * 0.737f, cx = Width * 0.85f, cy = Height * 0.5f;
        float w = 5f * u, a = 0.2f;
        float angA = clockT * 360f / 160f, angB = -clockT * 360f / 110f, off = clockT * 6f * u;
        // тень → тело → свет → блик: источник света сверху-слева, линии читаются как выпуклые
        MandalaPass(g, Color.FromArgb((int)(190 * a), 0, 0, 0), Color.FromArgb((int)(190 * a), 0, 0, 0), w + 2f * u, 1.3f * u, 1.7f * u, cx, cy, k, angA, angB, off);
        MandalaPass(g, Color.FromArgb((int)(235 * a), 70, 54, 128), Color.FromArgb((int)(235 * a), 22, 86, 104), w, 0f, 0f, cx, cy, k, angA, angB, off);
        MandalaPass(g, Color.FromArgb((int)(235 * a), 196, 176, 250), Color.FromArgb((int)(235 * a), 96, 228, 242), w * 0.56f, -0.5f * u, -0.7f * u, cx, cy, k, angA, angB, off);
        MandalaPass(g, Color.FromArgb((int)(220 * a), 255, 255, 255), Color.FromArgb((int)(220 * a), 255, 255, 255), w * 0.18f, -0.95f * u, -1.3f * u, cx, cy, k, angA, angB, off);
    }

    void BuildBg()
    {
        int w = Math.Max(1, Width), h = Math.Max(1, Height);
        bg = new Bitmap(w, h, PixelFormat.Format32bppPArgb);
        bgEdge = new Bitmap(w, h, PixelFormat.Format32bppPArgb);
        var full = new Rectangle(0, 0, w, h);
        using (var g = Graphics.FromImage(bg))
        using (var br = new LinearGradientBrush(full, Color.FromArgb(12, 7, 40), Color.FromArgb(21, 12, 64), 90f)) g.FillRectangle(br, full);
        using (var g = Graphics.FromImage(bgEdge))
        {
            using (var br = new LinearGradientBrush(new Rectangle(0, 0, w, (int)(12 * S) + 1), Color.FromArgb(210, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 90f)) g.FillRectangle(br, 0, 0, w, (int)(12 * S));
            using (var br = new LinearGradientBrush(new Rectangle(0, 0, (int)(8 * S) + 1, h), Color.FromArgb(150, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 0f)) g.FillRectangle(br, 0, 0, (int)(8 * S), h);
            using (var br = new LinearGradientBrush(new Rectangle(w - (int)(8 * S) - 1, 0, (int)(8 * S) + 1, h), Color.FromArgb(0, 0, 0, 0), Color.FromArgb(150, 0, 0, 0), 0f)) g.FillRectangle(br, w - (int)(8 * S), 0, (int)(8 * S), h);
            using (var pen = new Pen(Color.FromArgb(60, 255, 255, 255), 1f)) g.DrawLine(pen, 0, h - 1, w, h - 1);
        }
    }

    void BuildGlass(int size)
    {
        glass = new Bitmap(size, size, PixelFormat.Format32bppPArgb);
        using (var g = Graphics.FromImage(glass))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var outer = new RectangleF(0.5f, 0.5f, size - 1f, size - 1f);
            var inner = Gfx.Inf(outer, -3 * S);
            using (var path = new GraphicsPath(FillMode.Alternate))
            {
                path.AddEllipse(outer); path.AddEllipse(inner);
                using (var br = Gfx.Chrome(outer)) g.FillPath(br, path);
            }
            using (var pen = new Pen(Color.FromArgb(210, 0, 0, 0), 1f)) { g.DrawEllipse(pen, inner); g.DrawEllipse(pen, outer); }
            using (var pen = new Pen(Color.FromArgb(110, 0, 0, 0), 4 * S)) g.DrawArc(pen, Gfx.Inf(inner, -2 * S), 25, 130);
            using (var gp = new GraphicsPath())
            {
                gp.AddEllipse(size * .2f, size * .1f, size * .6f, size * .34f);
                using (var pg = new PathGradientBrush(gp))
                {
                    pg.CenterColor = Color.FromArgb(150, 255, 255, 255);
                    pg.SurroundColors = new Color[] { Color.FromArgb(0, 255, 255, 255) };
                    g.FillPath(pg, gp);
                }
            }
        }
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.InterpolationMode = InterpolationMode.HighQualityBilinear;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        DrawBase(g);
        DrawMandala(g);
        DrawEdges(g);
        Card top = null;
        foreach (var c in vis) { if (c == hot) { top = c; continue; } DrawCard(g, c); }
        if (top != null) DrawCard(g, top);
        if (all.Count == 0)
            using (var f = new Font("Tahoma", 10f))
            using (var cf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
                Gfx.GlowText(g, "Хостов пока нет. Нажмите «+ Хост» и вставьте команду ssh.", f, new RectangleF(16 * S, 0, Width - 32 * S, Height), Gfx.Rgb(0xd6c8ff), Color.Empty, 1f, cf);
        DrawScroll(g);
    }

    void DrawCard(Graphics g, Card c)
    {
        float ap = Gfx.Clamp(c.Appear, 0f, 1f);
        if (ap < 0.02f) return;
        RectangleF r = c.Cur;
        r.Y = r.Y - scroll + (-2f * c.Hover + 1f * c.Press) * S + (1f - ap) * 14f * S;
        if (r.Bottom < 0 || r.Y > Height) return;
        float hov = c.Hover, prs = c.Press;
        bool isSel = c == sel;

        for (int k = 0; k < 4; k++)
        {
            float grow = (2 + k * 2 + hov * 2) * S;
            var sr = new RectangleF(r.X - grow, r.Y - grow + (3 + hov * 2) * S, r.Width + 2 * grow, r.Height + 2 * grow);
            using (var p = Gfx.Round(sr, 14 * S + grow))
            using (var b = new SolidBrush(Color.FromArgb((int)(ap * (44 - k * 10)), 0, 0, 0))) g.FillPath(b, p);
        }
        float gi = Math.Max(hov * 0.8f, isSel ? 1f : 0f) + c.Flash;
        if (gi > 0.02f)
        {
            Color gc = (isSel && hov < 0.5f) ? Color.FromArgb(255, 61, 242) : Color.FromArgb(61, 232, 255);
            for (int k = 5; k >= 1; k--)
                using (var p = Gfx.Round(Gfx.Inf(r, k * 1.6f * S), 14 * S + k * 1.6f * S))
                using (var pen = new Pen(Color.FromArgb((int)Gfx.Clamp(ap * 52f * gi / k, 0f, 255f), gc), 2 * S)) g.DrawPath(pen, p);
        }
        using (var path = Gfx.Round(r, 14 * S))
        using (var br = Gfx.Chrome(r)) g.FillPath(br, path);
        if (isSel)
            using (var p = Gfx.Round(Gfx.Inf(r, 1f * S), 15 * S))
            using (var pen = new Pen(Color.FromArgb((int)(ap * 255), 255, 61, 242), 2 * S)) g.DrawPath(pen, p);

        RectangleF ir = Gfx.Inf(r, -2 * S);
        using (var ip = Gfx.Round(ir, 12 * S))
        {
            using (var gb = new LinearGradientBrush(ir, Color.FromArgb((int)(228 * ap), 60, 40, 140), Color.FromArgb((int)(230 * ap), 10, 7, 38), 90f)) g.FillPath(gb, ip);
            var gloss = new RectangleF(ir.X, ir.Y, ir.Width, ir.Height / 2f);
            g.SetClip(ip); g.SetClip(gloss, CombineMode.Intersect);
            using (var wb = new SolidBrush(Color.FromArgb((int)(30 * ap + 14 * hov), 255, 255, 255))) g.FillRectangle(wb, gloss);
            g.ResetClip();
            if (prs > 0.02f) using (var kb = new SolidBrush(Color.FromArgb((int)(70 * prs), 0, 0, 0))) g.FillPath(kb, ip);
            g.SetClip(ip); g.SetClip(new RectangleF(ir.X, ir.Y, ir.Width, 4 * S), CombineMode.Intersect);
            using (var pen = new Pen(Color.FromArgb((int)(90 * ap), 255, 255, 255), 1.4f * S)) g.DrawPath(pen, ip);
            g.ResetClip();
            g.SetClip(ip); g.SetClip(new RectangleF(ir.X, ir.Bottom - 6 * S, ir.Width, 6 * S), CombineMode.Intersect);
            using (var pen = new Pen(Color.FromArgb((int)(150 * ap), 0, 0, 0), 2.4f * S)) g.DrawPath(pen, ip);
            g.ResetClip();

            g.SetClip(ip);
            if (c.Sweep >= 0f)
            {
                float sx = ir.X - ir.Width * 0.3f + ir.Width * 1.6f * c.Sweep;
                var br = new RectangleF(sx, ir.Y, 44 * S, ir.Height);
                using (var lb = new LinearGradientBrush(br, Color.Transparent, Color.Transparent, 0f))
                {
                    var cb = new ColorBlend(3);
                    cb.Colors = new Color[] { Color.FromArgb(0, 255, 255, 255), Color.FromArgb(80, 255, 255, 255), Color.FromArgb(0, 255, 255, 255) };
                    cb.Positions = new float[] { 0f, .5f, 1f };
                    lb.InterpolationColors = cb;
                    g.FillPolygon(lb, new PointF[] { new PointF(sx + 14 * S, ir.Y), new PointF(sx + 44 * S, ir.Y), new PointF(sx + 30 * S, ir.Bottom), new PointF(sx, ir.Bottom) });
                }
            }
            // орб
            float os = 64 * S;
            float sc = (0.85f + 0.15f * ap) * (1f + 0.06f * hov - 0.04f * prs);
            float ocx = ir.X + 12 * S + os / 2f, ocy = ir.Y + ir.Height / 2f;
            var orr = new RectangleF(ocx - os * sc / 2f, ocy - os * sc / 2f, os * sc, os * sc);
            float pulse = 0.5f + 0.5f * (float)Math.Sin(clockT * 4f);
            if (c.Active > 0.02f)
                for (int k = 1; k <= 3; k++)
                    using (var pen = new Pen(Color.FromArgb((int)(Gfx.Clamp(c.Active * (60 + 70 * pulse) / k, 0f, 255f)), 61, 255, 90), 2 * S))
                        g.DrawEllipse(pen, Gfx.Inf(orr, k * 2f * S));
            if (hov > 0.02f)
                using (var pen = new Pen(Color.FromArgb((int)(70 * hov), 120, 220, 255), 3 * S)) g.DrawEllipse(pen, Gfx.Inf(orr, 2.5f * S));
            g.DrawImage(c.Orb.Bmp, Gfx.Inf(orr, -3 * S));
            if (glass == null || glass.Width != (int)os) { if (glass != null) glass.Dispose(); BuildGlass((int)os); }
            g.DrawImage(glass, orr);
            foreach (float w in c.Waves)
            {
                if (w < 0f) continue;
                float rr = os / 2f * (1f + w * 2.4f);
                using (var pen = new Pen(Color.FromArgb((int)(210 * (1f - w)), 61, 232, 255), (3.2f * (1f - w) + 0.6f) * S))
                    g.DrawEllipse(pen, ocx - rr, ocy - rr, rr * 2, rr * 2);
            }
            if (c.Flash > 0.01f) using (var fb = new SolidBrush(Color.FromArgb((int)(120 * c.Flash), 255, 255, 255))) g.FillPath(fb, ip);
            g.ResetClip();

            // текст
            bool badge = NoKeys && !string.IsNullOrEmpty(c.Host.Key);
            string l1, l2;
            Ssh.Summary(c.Host.Command, out l1, out l2);
            float tx = ir.X + 12 * S + os + 16 * S;
            float tw = ir.Right - 12 * S - tx;
            float y0 = ir.Y + (ir.Height - 60 * S) / 2f;
            Gfx.GlowText(g, c.Host.Name ?? "", fName, new RectangleF(tx, y0, tw - (badge ? 34 * S : 0f), 18 * S), Color.White, Color.FromArgb(120, 169, 140, 255), ap, sf);
            Gfx.GlowText(g, l1, fMeta, new RectangleF(tx, y0 + 18 * S, tw, 14 * S), Gfx.Rgb(0x9ff0ff), Color.FromArgb(50, 61, 232, 255), ap, sf);
            if (l2.Length > 0) Gfx.GlowText(g, l2, fMeta, new RectangleF(tx, y0 + 32 * S, tw, 14 * S), Gfx.Rgb(0xd6c8ff), Color.FromArgb(50, 169, 140, 255), ap, sf);
            else Gfx.GlowText(g, "без проброса", fMeta, new RectangleF(tx, y0 + 32 * S, tw, 14 * S), Gfx.Rgb(0x8a7fb5), Color.Empty, ap, sf);
            bool conn = c.Connecting > 0f;
            Color ledc = conn ? Color.FromArgb(255, 200, 60) : Color.FromArgb(61, 255, 90);
            if (conn && ((int)(clockT * 6f) & 1) == 0) ledc = Color.FromArgb(120, 90, 20);
            else if (!conn && c.Active > 0.5f) ledc = Gfx.Lerp(Color.FromArgb(40, 160, 60), Color.FromArgb(120, 255, 140), pulse);
            Gfx.Led(g, tx, y0 + 46 * S + 3 * S, 8 * S, ledc);
            string key = string.IsNullOrEmpty(c.Host.Key) ? "без ключа" : "ключ: " + c.Host.Key;
            Color kc = Gfx.Rgb(0x8dff9a);
            if (conn) { key = "ПОДКЛЮЧЕНИЕ…"; kc = Color.FromArgb(255, 210, 90); }
            else if (c.Sessions > 0) key += "  ·  СЕССИЯ";
            Gfx.GlowText(g, key, fMeta, new RectangleF(tx + 14 * S, y0 + 46 * S, tw - 14 * S, 14 * S), kc, Color.FromArgb(50, 61, 255, 90), ap, sf);
            if (badge) DrawNoKey(g, new RectangleF(ir.Right - 12 * S - 24 * S, ir.Y + 8 * S, 24 * S, 24 * S));
        }
    }

    void DrawNoKey(Graphics g, RectangleF r)
    {
        float u = r.Width / 24f, cx = r.X + r.Width / 2f, cy = r.Y + r.Height / 2f;
        using (var br = new SolidBrush(Color.FromArgb(70, 255, 40, 60))) g.FillEllipse(br, Gfx.Inf(r, 3 * S));
        using (var br = new LinearGradientBrush(r, Color.FromArgb(255, 112, 124), Color.FromArgb(196, 22, 44), 90f)) g.FillEllipse(br, r);
        using (var pen = new Pen(Color.FromArgb(235, 255, 255, 255), 1.2f * S)) g.DrawEllipse(pen, r);
        PointF p1 = new PointF(cx - 8f * u, cy - 8f * u), p2 = new PointF(cx + 8f * u, cy + 8f * u);
        // ключ рисуем с «вырезом» вдоль черты, чтобы зачёркивание читалось сразу
        using (var band = new GraphicsPath())
        {
            using (var wp = new Pen(Color.Black, 5.4f * u) { StartCap = LineCap.Round, EndCap = LineCap.Round }) { band.AddLine(p1, p2); band.Widen(wp); }
            g.SetClip(band, CombineMode.Exclude);
            using (var pen = new Pen(Color.White, 2f * u) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
            {
                g.DrawEllipse(pen, cx - 8.4f * u, cy - 2.8f * u, 5.6f * u, 5.6f * u);
                g.DrawLine(pen, cx - 2.8f * u, cy, cx + 8f * u, cy);
                g.DrawLine(pen, cx + 3.6f * u, cy, cx + 3.6f * u, cy + 3.4f * u);
                g.DrawLine(pen, cx + 7.4f * u, cy, cx + 7.4f * u, cy + 3.4f * u);
            }
            g.ResetClip();
        }
        using (var pen = new Pen(Color.White, 2.2f * u) { StartCap = LineCap.Round, EndCap = LineCap.Round }) g.DrawLine(pen, p1, p2);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) { if (bg != null) bg.Dispose(); if (bgEdge != null) bgEdge.Dispose(); if (glass != null) glass.Dispose(); }
        base.Dispose(disposing);
    }
}

class GelButton : Control, IStep
{
    float S = Ui.Scale, hov, prs, hovD = -1f, prsD = -1f, pad;
    bool isHot, isDown;
    string label;
    Font f = new Font("Tahoma", 9f, FontStyle.Bold);

    public GelButton(string text)
    {
        label = text.ToUpper();
        pad = 6 * S;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        Cursor = Cursors.Hand;
        TabStop = false;
    }
    public void Place(int x, int y, int w, int h) { SetBounds(x - (int)pad, y - (int)pad, w + 2 * (int)pad, h + 2 * (int)pad); }
    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); isHot = true; }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); isHot = false; isDown = false; }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); isDown = true; }
    protected override void OnMouseUp(MouseEventArgs e) { base.OnMouseUp(e); isDown = false; }
    public void Step(float dt)
    {
        hov = Gfx.Ease(hov, isHot ? 1f : 0f, dt, 14f);
        prs = Gfx.Ease(prs, isDown ? 1f : 0f, dt, 28f);
        if (Math.Abs(hov - hovD) > 0.004f || Math.Abs(prs - prsD) > 0.004f) Invalidate();
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        hovD = hov; prsD = prs;
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        var pill = new RectangleF(pad, pad, Width - 2 * pad, Height - 2 * pad);
        pill.Y += prs * S;
        for (int k = 4; k >= 1; k--)
            using (var p = Gfx.Round(Gfx.Inf(pill, k * 1.5f * S), pill.Height / 2f + k * 1.5f * S))
            using (var pen = new Pen(Color.FromArgb((int)(16 + 54 * hov) / k, 160, 110, 255), 2 * S)) g.DrawPath(pen, p);
        var sh = pill; sh.Offset(0, 2 * S);
        using (var p = Gfx.Round(sh, pill.Height / 2f)) using (var b = new SolidBrush(Color.FromArgb(120, 0, 0, 0))) g.FillPath(b, p);
        using (var path = Gfx.Round(pill, pill.Height / 2f))
        {
            using (var br = Gfx.Gel(pill, hov * 0.3f - prs * 0.18f, 0xf4eeff, 0xc4aaff, 0x8f6af0, 0xd2bcff)) g.FillPath(br, path);
            using (var pen = new Pen(Gfx.Rgb(0x6a4fc0), 1f)) g.DrawPath(pen, path);
            g.SetClip(path);
            g.SetClip(new RectangleF(pill.X, pill.Y, pill.Width, 3 * S), CombineMode.Intersect);
            using (var pen = new Pen(Color.FromArgb(170, 255, 255, 255), 1.5f * S)) g.DrawPath(pen, path);
            g.ResetClip();
        }
        float w = Gfx.SpacedWidth(g, label, f, 1.2f * S);
        float x = pill.X + (pill.Width - w) / 2f, y = pill.Y + (pill.Height - f.GetHeight(g)) / 2f;
        Gfx.Spaced(g, label, f, Color.FromArgb(190, 255, 255, 255), x, y + 1f, 1.2f * S);
        Gfx.Spaced(g, label, f, Gfx.Rgb(0x1a1050), x, y, 1.2f * S);
    }
}

class SearchBox : Control, IStep
{
    float S = Ui.Scale, foc, focD = -1f, pad;
    TextBox tb = new TextBox();
    public event EventHandler Changed;

    public SearchBox()
    {
        pad = 6 * S;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
        tb.BorderStyle = BorderStyle.None;
        tb.BackColor = Color.FromArgb(5, 3, 26);
        tb.ForeColor = Color.FromArgb(159, 240, 255);
        tb.Font = new Font("Consolas", 9.5f);
        tb.TextChanged += delegate { var h = Changed; if (h != null) h(this, EventArgs.Empty); };
        Controls.Add(tb);
    }
    public string Value { get { return tb.Text; } }
    public void Place(int x, int y, int w, int h) { SetBounds(x - (int)pad, y - (int)pad, w + 2 * (int)pad, h + 2 * (int)pad); }
    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        int ph = Height - 2 * (int)pad;
        tb.Width = Width - 2 * (int)pad - (int)(32 * S);
        tb.Location = new Point((int)pad + (int)(16 * S), (int)pad + (ph - tb.Height) / 2);
    }
    public void Step(float dt)
    {
        foc = Gfx.Ease(foc, tb.Focused ? 1f : 0f, dt, 12f);
        if (Math.Abs(foc - focD) > 0.004f) Invalidate();
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        focD = foc;
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        var pill = new RectangleF(pad, pad, Width - 2 * pad, Height - 2 * pad);
        for (int k = 3; k >= 1; k--)
            using (var p = Gfx.Round(Gfx.Inf(pill, k * 1.5f * S), pill.Height / 2f + k * 1.5f * S))
            using (var pen = new Pen(Color.FromArgb((int)(60 * foc) / k, 61, 232, 255), 2 * S)) g.DrawPath(pen, p);
        using (var p = Gfx.Round(Gfx.Inf(pill, 0), pill.Height / 2f))
        {
            using (var b = new SolidBrush(Color.FromArgb(5, 3, 26))) g.FillPath(b, p);
            g.SetClip(p);
            using (var lb = new LinearGradientBrush(new RectangleF(pill.X, pill.Y, pill.Width, 8 * S), Color.FromArgb(200, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 90f)) g.FillRectangle(lb, pill.X, pill.Y, pill.Width, 8 * S);
            g.ResetClip();
            using (var pen = new Pen(Color.FromArgb((int)(70 + 150 * foc), foc > 0.5f ? Color.FromArgb(61, 232, 255) : Color.FromArgb(26, 15, 74)), 1.2f * S)) g.DrawPath(pen, p);
        }
        var low = pill; low.Offset(0, 1f * S);
        using (var p = Gfx.Round(low, pill.Height / 2f)) using (var pen = new Pen(Color.FromArgb(60, 255, 255, 255), 1f)) { g.SetClip(new RectangleF(pill.X, pill.Bottom - 2 * S, pill.Width, 4 * S)); g.DrawPath(pen, p); g.ResetClip(); }
    }
}

class StatusLcd : Control
{
    float S = Ui.Scale, t;
    string text = "";
    bool blink;
    Font f = new Font("Consolas", 9f);
    StringFormat sf = new StringFormat(StringFormatFlags.NoWrap) { Trimming = StringTrimming.EllipsisCharacter, LineAlignment = StringAlignment.Center };

    public StatusLcd()
    {
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.SupportsTransparentBackColor, true);
        BackColor = Color.Transparent;
    }
    public void SetText(string s, bool amberBlink)
    {
        if (s == text && amberBlink == blink) return;
        text = s; blink = amberBlink; Invalidate();
    }
    public void Step(float dt) { if (blink) { t += dt; Invalidate(); } }
    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        var r = new RectangleF(0, 0, Width - 1, Height - 2 * S);
        using (var p = Gfx.Round(r, 8 * S))
        {
            using (var b = new SolidBrush(Color.FromArgb(2, 6, 10))) g.FillPath(b, p);
            g.SetClip(p);
            using (var lb = new LinearGradientBrush(new RectangleF(0, 0, Width, 8 * S), Color.FromArgb(200, 0, 0, 0), Color.FromArgb(0, 0, 0, 0), 90f)) g.FillRectangle(lb, 0, 0, Width, 8 * S);
            g.ResetClip();
        }
        var low = r; low.Offset(0, 1.2f * S);
        using (var p = Gfx.Round(low, 8 * S)) using (var pen = new Pen(Color.FromArgb(70, 255, 255, 255), 1f)) { g.SetClip(new RectangleF(0, Height - 5 * S, Width, 5 * S)); g.DrawPath(pen, p); g.ResetClip(); }
        Color led = blink && ((int)(t * 6f) & 1) == 0 ? Color.FromArgb(120, 90, 20) : (blink ? Color.FromArgb(255, 200, 60) : Color.FromArgb(61, 255, 90));
        Gfx.Led(g, 16 * S, r.Height / 2f - 4 * S, 8 * S, led);
        var tr = new RectangleF(34 * S, 0, Width - 50 * S, r.Height);
        Gfx.GlowText(g, text, f, tr, Gfx.Rgb(0x9ff0ff), Color.FromArgb(60, 61, 232, 255), 1f, sf);
    }
}

static class Env
{
    public const string SshMissing = "ssh отсутствует, установите его самостоятельно.\n\nВ Windows 10/11: «Параметры» → «Приложения» → «Дополнительные компоненты» → «Добавить компонент» → «Клиент OpenSSH».";

    public static string FindSsh()
    {
        try
        {
            // 1) как это делает cmd: по порядку папок из PATH (новый ssh обычно раньше системного)
            foreach (string d in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(';'))
            {
                string dd = d.Trim().Trim('"');
                if (dd.Length == 0) continue;
                try { string f = Path.Combine(dd, "ssh.exe"); if (File.Exists(f)) return f; } catch { }
            }
            // 2) запасные места: Program Files (новый), затем System32 (встроенный, старый)
            string win = Environment.GetEnvironmentVariable("WINDIR") ?? "";
            string[] fixedPaths = new string[] {
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OpenSSH\\ssh.exe"),
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "OpenSSH\\ssh.exe"),
                Path.Combine(win, "Sysnative\\OpenSSH\\ssh.exe") };
            foreach (string f in fixedPaths) if (File.Exists(f)) return f;
        }
        catch { }
        return null;
    }

    // ssh-keygen берём из той же папки, что и найденный ssh
    public static string KeygenPath()
    {
        string ssh = FindSsh();
        if (ssh != null)
        {
            string k = Path.Combine(Path.GetDirectoryName(ssh), "ssh-keygen.exe");
            if (File.Exists(k)) return k;
        }
        return "ssh-keygen";
    }

    // Запускает программу без окна, возвращает вывод (stdout+stderr) или null, если не удалось / не уложилась во время
    static string Run(string exe, string args, int ms, out int code)
    {
        code = -1;
        try
        {
            var psi = new ProcessStartInfo(exe, args);
            psi.UseShellExecute = false; psi.CreateNoWindow = true;
            psi.RedirectStandardInput = true; psi.RedirectStandardOutput = true; psi.RedirectStandardError = true;
            var sb = new StringBuilder();
            using (var p = Process.Start(psi))
            {
                p.OutputDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.ErrorDataReceived += delegate(object s, DataReceivedEventArgs e) { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.BeginOutputReadLine(); p.BeginErrorReadLine();
                try { p.StandardInput.Close(); } catch { }
                if (!p.WaitForExit(ms)) { try { p.Kill(); } catch { } return null; }
                p.WaitForExit();
                code = p.ExitCode;
                lock (sb) return sb.ToString().Trim();
            }
        }
        catch { return null; }
    }

    // 0 - всё в порядке, 1 - ssh не найден, 2 - слишком старый ssh, 3 - служба ключей не работает
    public static int Check(out string why)
    {
        why = "";
        string ssh = FindSsh();
        if (ssh == null) return 1;
        int code;
        string ver = Run(ssh, "-V", 8000, out code);
        var m = Regex.Match(ver ?? "", @"(\d+)\.(\d+)");
        if (m.Success)
        {
            int ma = int.Parse(m.Groups[1].Value), mi = int.Parse(m.Groups[2].Value);
            if (ma < 8 || (ma == 8 && mi < 4)) { why = "версия OpenSSH " + ma + "." + mi + " (для подстановки пароля нужна 8.4 или новее)"; return 2; }
        }
        try { if (Store.Unprotect(Store.Protect("t")) != "t") throw new Exception(); }
        catch { why = "шифрование паролей Windows (DPAPI) не работает"; return 3; }
        string ap = Store.AskpassPath();
        bool badPath = !File.Exists(ap);
        foreach (char ch in ap) if (ch == ' ' || ch > 127) badPath = true;
        if (badPath) { why = "не удалось подготовить программу подстановки пароля (путь «" + ap + "» недоступен, содержит пробелы или не-латинские символы)"; return 3; }
        string dir = Path.Combine(Path.GetTempPath(), "sshhosts_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            string key = Path.Combine(dir, "k");
            string o = Run(KeygenPath(), "-q -t ed25519 -N \"sshhosts-test\" -f \"" + key + "\"", 20000, out code);
            if (o == null || code != 0 || !File.Exists(key)) { why = "ssh-keygen не создал тестовый ключ" + (string.IsNullOrEmpty(o) ? "" : ": " + o); return 3; }
            string err;
            int r = Ssh.CheckKey(key, "sshhosts-test", out err);
            if (r != 0) { why = r == 3 ? "подстановка пароля не отвечает (ssh-keygen завис)" : (string.IsNullOrEmpty(err) ? "ssh-keygen не принял пароль" : err); return 3; }
            return 0;
        }
        catch (Exception ex) { why = ex.Message; return 3; }
        finally { try { Directory.Delete(dir, true); } catch { } }
    }
}

class MainForm : Form
{
    float S = Ui.Scale;
    Config cfg = Store.Load();
    HostsView view;
    GelButton bAdd, bKeys;
    SearchBox search;
    StatusLcd stat;
    Timer tm = new Timer();
    Stopwatch sw = Stopwatch.StartNew();
    double last;
    int tick;
    Rectangle[] wb = new Rectangle[3];
    int wbHot = -1, wbDown = -1;
    bool maxed;
    Rectangle restore;
    TextureBrush carbon;
    Font fTitle = new Font("Tahoma", 9.75f, FontStyle.Bold), fLbl = new Font("Tahoma", 9f, FontStyle.Bold);
    int searchLeft;
    bool noKeys, checking, fixingMax;

    public MainForm()
    {
        Text = "SSH Hosts";
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(21, 11, 58);
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        ClientSize = new Size(Ui.D(832), Ui.D(512));
        MinimumSize = new Size(Ui.D(560), Ui.D(420));

        using (var tile = new Bitmap(4, 4, PixelFormat.Format32bppArgb))
        {
            for (int y = 0; y < 4; y++)
                for (int x = 0; x < 4; x++)
                {
                    Color c = Color.Transparent;
                    if (((x - y) & 3) < 2) c = Color.FromArgb(70, 0, 0, 0);
                    else if (((x + y) & 3) < 2) c = Color.FromArgb(10, 255, 255, 255);
                    tile.SetPixel(x, y, c);
                }
            carbon = new TextureBrush(tile);
        }

        bAdd = new GelButton("+ Хост"); bKeys = new GelButton("Ключи");
        search = new SearchBox(); view = new HostsView(cfg); stat = new StatusLcd();
        Controls.AddRange(new Control[] { view, stat, bAdd, bKeys, search });
        bAdd.Click += delegate { AddHost(); };
        bKeys.Click += delegate { using (var d = new KeysDialog(cfg)) d.ShowDialog(this); view.Sync(); UpdateStatus(); };
        search.Changed += delegate { view.SetFilter(search.Value); };
        view.Activated += OnActivate;
        view.MenuRequested += OnMenu;
        view.StateChanged += UpdateStatus;
        tm.Interval = 33;
        tm.Tick += Tick;
        tm.Start();
        stat.Click += delegate { if (noKeys && !checking) RunChecks(true); };
        Shown += delegate { RunChecks(false); };
        DoLayout();
        UpdateStatus();
    }

    protected override CreateParams CreateParams
    {
        get { var cp = base.CreateParams; cp.Style |= 0x20000 | 0x80000 | 0x40000; cp.ExStyle |= 0x02000000; return cp; }
    }

    void DoLayout()
    {
        int b = Ui.D(3), W = ClientSize.Width, H = ClientSize.Height, mx = b + Ui.D(24);
        int top = b + Ui.D(40);
        bAdd.Place(mx, top + Ui.D(12), Ui.D(112), Ui.D(32));
        bKeys.Place(mx + Ui.D(128), top + Ui.D(12), Ui.D(112), Ui.D(32));
        int sw2 = Ui.D(200);
        search.Place(W - mx - sw2, top + Ui.D(12), sw2, Ui.D(32));
        searchLeft = W - mx - sw2;
        int panelTop = top + Ui.D(56), statH = Ui.D(36), statTop = H - b - Ui.D(16) - statH;
        stat.SetBounds(mx, statTop, W - 2 * mx, statH);
        view.SetBounds(mx, panelTop, W - 2 * mx, Math.Max(Ui.D(60), statTop - Ui.D(16) - panelTop));
        int bw = Ui.D(24), bh = Ui.D(16), gap = Ui.D(8), x0 = W - b - Ui.D(24) - (3 * bw + 2 * gap);
        for (int i = 0; i < 3; i++) wb[i] = new Rectangle(x0 + i * (bw + gap), b + Ui.D(12), bw, bh);
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        if (view == null) return;
        DoLayout();
        if (Region != null) { Region.Dispose(); Region = null; }
        if (!maxed && Width > 10 && Height > 10) using (var p = Gfx.Round(new RectangleF(0, 0, Width, Height), 14 * S)) Region = new Region(p);
        if (WindowState == FormWindowState.Maximized && !fixingMax)
        {
            fixingMax = true;
            WindowState = FormWindowState.Normal;
            if (!maxed) ToggleMax();
            fixingMax = false;
        }
    }

    void ToggleMax()
    {
        if (!maxed) { restore = Bounds; maxed = true; Bounds = Screen.FromControl(this).WorkingArea; }
        else { maxed = false; Bounds = restore; }
        Invalidate();
    }

    bool OverButtons(Point p) { foreach (var r in wb) if (Rectangle.Inflate(r, 2, 2).Contains(p)) return true; return false; }

    protected override void WndProc(ref Message m)
    {
        // WS_THICKFRAME нужен, чтобы Windows вообще разрешала тянуть края; видимую рамку убираем
        if (m.Msg == 0x83) { m.Result = IntPtr.Zero; return; }                         // WM_NCCALCSIZE: клиентская область = всё окно
        if (m.Msg == 0x85) { m.Result = IntPtr.Zero; return; }                         // WM_NCPAINT: системную рамку не рисуем
        if (m.Msg == 0x86) { m.LParam = (IntPtr)(-1); base.WndProc(ref m); return; }   // WM_NCACTIVATE: не перерисовывать рамку при смене фокуса
        if (m.Msg == 0x84)
        {
            long lp = m.LParam.ToInt64();
            Point p = PointToClient(new Point((short)(lp & 0xFFFF), (short)((lp >> 16) & 0xFFFF)));
            int e = Ui.D(6);
            if (!maxed)
            {
                bool l = p.X < e, r = p.X >= Width - e, t = p.Y < e, bt = p.Y >= Height - e;
                int res = 0;
                if (t && l) res = 13; else if (t && r) res = 14; else if (bt && l) res = 16; else if (bt && r) res = 17;
                else if (l) res = 10; else if (r) res = 11; else if (t) res = 12; else if (bt) res = 15;
                if (res != 0) { m.Result = (IntPtr)res; return; }
            }
            if (p.Y < Ui.D(43) && !OverButtons(p)) { m.Result = (IntPtr)2; return; }
            m.Result = (IntPtr)1;
            return;
        }
        if (m.Msg == 0xA3) { ToggleMax(); return; }
        base.WndProc(ref m);
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        int h = -1;
        for (int i = 0; i < 3; i++) if (wb[i].Contains(e.Location)) h = i;
        if (h != wbHot) { wbHot = h; Invalidate(new Rectangle(wb[0].X - 4, wb[0].Y - 4, wb[2].Right - wb[0].X + 8, wb[0].Height + 8)); }
    }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); if (wbHot != -1) { wbHot = -1; Invalidate(); } }
    protected override void OnMouseDown(MouseEventArgs e) { base.OnMouseDown(e); if (e.Button == MouseButtons.Left) { wbDown = wbHot; Invalidate(); } }
    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        int d = wbDown; wbDown = -1; Invalidate();
        if (e.Button != MouseButtons.Left || d < 0 || d != wbHot) return;
        if (d == 0) WindowState = FormWindowState.Minimized;
        else if (d == 1) ToggleMax();
        else Close();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        Skin.Frame(g, Width, Height, "SSH HOSTS", maxed, carbon, true);
        float b = 3 * S;
        // подпись поиска
        float lw = Gfx.SpacedWidth(g, "ПОИСК", fLbl, 1.2f * S);
        float lx = searchLeft - 12 * S - lw, ly = b + 40 * S + 12 * S + (32 * S - fLbl.GetHeight(g)) / 2f;
        Gfx.Spaced(g, "ПОИСК", fLbl, Color.Black, lx, ly + 1, 1.2f * S);
        Gfx.Spaced(g, "ПОИСК", fLbl, Gfx.Rgb(0xefe8ff), lx, ly, 1.2f * S);
        // кнопки окна
        for (int i = 0; i < 3; i++)
        {
            var r = new RectangleF(wb[i].X, wb[i].Y, wb[i].Width, wb[i].Height);
            if (i == wbDown && i == wbHot) r.Offset(0, 1);
            float k = i == wbHot ? 0.35f : 0f;
            using (var p = Gfx.Round(r, 4 * S))
            {
                using (var br = i == 2 && wbHot == 2 ? Gfx.Gel(r, 0f, 0xffe0e6, 0xff9aa8, 0xe0506a, 0xffb0bc) : Gfx.Gel(r, k, 0xffffff, 0xb9c6da, 0x8d9db6, 0xdbe5f4)) g.FillPath(br, p);
                using (var pen = new Pen(Gfx.Rgb(0x4a4f80), 1f)) g.DrawPath(pen, p);
            }
            using (var pen = new Pen(Gfx.Rgb(0x1a1050), 1.6f * S))
            {
                float cx = r.X + r.Width / 2f, cy = r.Y + r.Height / 2f;
                if (i == 0) g.DrawLine(pen, cx - 5 * S, cy + 3 * S, cx + 5 * S, cy + 3 * S);
                else if (i == 1) g.DrawRectangle(pen, cx - 5 * S, cy - 4 * S, 10 * S, 8 * S);
                else { g.DrawLine(pen, cx - 4 * S, cy - 4 * S, cx + 4 * S, cy + 4 * S); g.DrawLine(pen, cx - 4 * S, cy + 4 * S, cx + 4 * S, cy - 4 * S); }
            }
        }
    }

    void Tick(object s, EventArgs e)
    {
        double now = sw.Elapsed.TotalSeconds;
        float dt = (float)Math.Min(0.1, now - last);
        last = now;
        if (WindowState == FormWindowState.Minimized || !Visible) return;
        tick++;
        if (Form.ActiveForm != this && (tick & 1) == 1) return;
        view.Step(dt, true);
        bAdd.Step(dt); bKeys.Step(dt); search.Step(dt); stat.Step(dt);
    }

    static string Plural(int n, string one, string few, string many)
    {
        int a = n % 100, b = n % 10;
        if (a >= 11 && a <= 14) return many;
        if (b == 1) return one;
        if (b >= 2 && b <= 4) return few;
        return many;
    }

    void UpdateStatus()
    {
        if (checking) { stat.SetText("ПРОВЕРКА SSH И СЛУЖБ КЛЮЧЕЙ…", true); return; }
        var h = view.CurrentHost();
        int n = cfg.Hosts.Count;
        string s = n + " " + Plural(n, "ХОСТ", "ХОСТА", "ХОСТОВ");
        if (h != null)
        {
            s += "  ·  " + (view.Hovering() ? "ХОСТ" : "ВЫБРАН") + ": " + h.Name + "  ·  " + Ssh.Strip(h.Command);
            if (noKeys && !string.IsNullOrEmpty(h.Key)) s += "  ·  КЛЮЧ НЕДОСТУПЕН";
        }
        int a = view.ActiveCount();
        if (a > 0) s += "  ·  СЕССИЙ: " + a;
        if (noKeys) s = "РЕЖИМ БЕЗ КЛЮЧЕЙ  ·  " + s;
        stat.SetText(s, view.AnyConnecting());
        stat.Cursor = noKeys ? Cursors.Hand : Cursors.Default;
    }

    void RunChecks(bool manual)
    {
        if (checking) return;
        checking = true;
        UpdateStatus();
        System.Threading.ThreadPool.QueueUserWorkItem(delegate
        {
            string why;
            int r = Env.Check(out why);
            try { BeginInvoke(new Action(delegate { checking = false; OnChecked(r, why, manual); })); } catch { }
        });
    }

    void OnChecked(int r, string why, bool manual)
    {
        if (IsDisposed) return;
        if (r == 0)
        {
            noKeys = false; view.NoKeys = false; UpdateStatus();
            if (manual) Dlg.Box(this, "Всё в порядке: ssh найден, служба ключей работает. Режим «без ключей» выключен.", "SSH Hosts", false);
            return;
        }
        if (r == 1) { UpdateStatus(); Dlg.Box(this, Env.SshMissing, "SSH Hosts", false); return; }
        UpdateStatus();
        if (manual)
        {
            noKeys = true; view.NoKeys = true; UpdateStatus();
            Dlg.Box(this, "Служба работы с ключами по-прежнему недоступна: " + why + ".\n\nРежим «без ключей» остаётся включённым.", "SSH Hosts", false);
            return;
        }
        bool yes = Dlg.Box(this, "Служба работы с ключами недоступна: " + why + ".\n\nЗапустить программу в режиме «без ключей»?\n\nДа — к хостам без ключа можно подключаться как обычно, а у хостов с ключом появится красный значок и предупреждение перед подключением.\nНет — закрыть программу.", "SSH Hosts", true) == DialogResult.Yes;
        if (!yes) { Close(); return; }
        noKeys = true; view.NoKeys = true;
        UpdateStatus();
    }

    void OnActivate(HostItem h)
    {
        if (Env.FindSsh() == null) { Dlg.Box(this, Env.SshMissing, "SSH Hosts", false); return; }
        if (noKeys && !string.IsNullOrEmpty(h.Key) &&
            Dlg.Box(this, "Служба работы с ключами недоступна, а у хоста «" + h.Name + "» указан ключ «" + h.Key + "». Подключение, скорее всего, не удастся (Permission denied).\n\nТочно подключаться?", "SSH Hosts", true) != DialogResult.Yes) return;
        var p = Ssh.Connect(h, cfg);
        if (p == null) return;
        view.Pulse(h);
        view.SessionStart(h);
        try
        {
            p.EnableRaisingEvents = true;
            p.Exited += delegate
            {
                try { BeginInvoke(new Action(delegate { view.SessionEnd(h); UpdateStatus(); })); } catch { }
            };
        }
        catch { }
        UpdateStatus();
    }

    void AddHost()
    {
        var h = new HostItem();
        using (var d = new HostDialog(cfg, h, true))
            if (d.ShowDialog(this) == DialogResult.OK) { cfg.Hosts.Add(h); Store.Save(cfg); view.Sync(); UpdateStatus(); }
    }

    void OnMenu(HostItem h, Point pt)
    {
        PopupMenu.Open(this, new Rectangle(pt.X, pt.Y, 0, 0), new string[] { "Подключиться", "Изменить", "Дублировать", "Удалить" }, -1, delegate(int i)
        {
            if (i == 0) OnActivate(h);
            else if (i == 1)
            {
                using (var d = new HostDialog(cfg, h, false))
                    if (d.ShowDialog(this) == DialogResult.OK) { Store.Save(cfg); view.Sync(); UpdateStatus(); }
            }
            else if (i == 2)
            {
                cfg.Hosts.Add(new HostItem { Name = h.Name + " (копия)", Command = h.Command, Key = h.Key });
                Store.Save(cfg); view.Sync(); UpdateStatus();
            }
            else if (Dlg.Box(this, "Удалить хост «" + h.Name + "»?", "SSH Hosts", true) == DialogResult.Yes)
            { cfg.Hosts.Remove(h); Store.Save(cfg); view.Sync(); UpdateStatus(); }
        });
    }
}

static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        Ui.Init();
        // Режим askpass: ssh вызывает это же приложение, чтобы получить пароль ключа
        if (Environment.GetEnvironmentVariable("SSHGUI_KEY") != null && args.Length > 0)
        {
            Environment.Exit(Askpass(args[0]));
            return;
        }
        Application.Run(new MainForm());
    }

    static int Askpass(string prompt)
    {
        string answer = null;
        string keyName = Environment.GetEnvironmentVariable("SSHGUI_KEY");
        var k = Store.Load().Keys.FirstOrDefault(x => x.Name == keyName);
        string testPass = Environment.GetEnvironmentVariable("SSHGUI_PASS");
        bool isPassphrase = prompt.IndexOf("passphrase", StringComparison.OrdinalIgnoreCase) >= 0;
        if (testPass != null && isPassphrase)
        {
            answer = testPass;
        }
        else if (k != null && !string.IsNullOrEmpty(k.Pass) && isPassphrase)
        {
            try { answer = Store.Unprotect(k.Pass); } catch { }
        }
        if (answer == null)
        {
            using (var d = new PromptDialog(prompt))
            {
                if (d.ShowDialog() != DialogResult.OK) return 1;
                answer = d.Value;
            }
        }
        byte[] bytes = new UTF8Encoding(false).GetBytes(answer + "\n");
        using (var o = Console.OpenStandardOutput()) { o.Write(bytes, 0, bytes.Length); o.Flush(); }
        return 0;
    }
}
