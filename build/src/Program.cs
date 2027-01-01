using System;
using System.Diagnostics;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

namespace TechCheck
{
    internal static class Program
    {
        private const string ScriptResource = "TechCheck.ps1";
        private const string AppTitle = "TechCheck";
        private static string logPath = string.Empty;

        [STAThread]
        private static void Main(string[] args)
        {
            try { Application.EnableVisualStyles(); } catch { }
            try { Application.SetCompatibleTextRenderingDefault(false); } catch { }

            string dataDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TechCheck");
            try { Directory.CreateDirectory(dataDir); } catch { }
            logPath = Path.Combine(dataDir, "launcher.log");
            Log("start " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));

            AppDomain.CurrentDomain.UnhandledException += delegate (object s, UnhandledExceptionEventArgs e)
            {
                Log("unhandled: " + e.ExceptionObject);
            };

            bool reportMode = false;
            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    string t = (args[i] ?? string.Empty).Trim().TrimStart('-', '/').ToLowerInvariant();
                    if (t == "report" || t == "cli") { reportMode = true; }
                }
            }

            string script;
            try
            {
                script = LoadScript();
            }
            catch (Exception ex)
            {
                Fatal("הקובץ הפנימי של הכלי חסר או פגום.", ex);
                return;
            }
            Log("script loaded, chars=" + script.Length);

            string outDir = Path.Combine(dataDir, "Reports");
            try { Directory.CreateDirectory(outDir); } catch { }
            Environment.SetEnvironmentVariable("TECHCHECK_OUTDIR", outDir);
            Environment.SetEnvironmentVariable("TECHCHECK_VERSION", AppVersion());
            if (reportMode) { Environment.SetEnvironmentVariable("TECHCHECK_MODE", "cli"); }

            try
            {
                RunInProcess(script);
                Log("in-process run finished");
                return;
            }
            catch (Exception ex)
            {
                Log("in-process failed: " + ex);
            }

            if (TrySpawn(script, dataDir, reportMode))
            {
                return;
            }

            Fatal("לא ניתן להפעיל את PowerShell במחשב הזה.", null);
        }

        private static string AppVersion()
        {
            // FileVersion carries the version.txt value. AssemblyVersion stays at 1.0.0.0 so the
            // binding identity does not move on every release, so it cannot be the source here.
            try
            {
                System.Reflection.Assembly asm = System.Reflection.Assembly.GetExecutingAssembly();
                string fv = null;
                try { fv = System.Diagnostics.FileVersionInfo.GetVersionInfo(asm.Location).FileVersion; } catch { }
                if (string.IsNullOrEmpty(fv))
                {
                    object[] attrs = asm.GetCustomAttributes(typeof(System.Reflection.AssemblyFileVersionAttribute), false);
                    if (attrs != null && attrs.Length > 0) { fv = ((System.Reflection.AssemblyFileVersionAttribute)attrs[0]).Version; }
                }
                if (!string.IsNullOrEmpty(fv))
                {
                    string[] parts = fv.Split('.');
                    if (parts.Length >= 2) { return parts[0] + "." + parts[1]; }
                }
            }
            catch { }
            return "1.1";
        }

        private static void RunInProcess(string script)
        {
            using (Runspace runspace = RunspaceFactory.CreateRunspace())
            {
                runspace.Open();
                using (PowerShell ps = PowerShell.Create())
                {
                    ps.Runspace = runspace;
                    ps.AddScript(script, false);
                    ps.Invoke();

                    if (ps.Streams != null && ps.Streams.Error != null && ps.Streams.Error.Count > 0)
                    {
                        StringBuilder sb = new StringBuilder();
                        sb.AppendLine("הכלי נתקל בשגיאות בזמן הריצה:");
                        sb.AppendLine();
                        int shown = 0;
                        for (int i = 0; i < ps.Streams.Error.Count && shown < 5; i++)
                        {
                            sb.AppendLine(ps.Streams.Error[i].ToString());
                            shown++;
                        }
                        sb.AppendLine();
                        sb.AppendLine("לוג: " + logPath);
                        Log("ps errors: " + sb.ToString());
                        MessageBox.Show(sb.ToString(), AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
            }
        }

        private static bool TrySpawn(string script, string dataDir, bool reportMode)
        {
            try
            {
                string dir = Path.Combine(dataDir, "app");
                Directory.CreateDirectory(dir);
                string path = Path.Combine(dir, "TechCheck.ps1");
                File.WriteAllText(path, script, new UTF8Encoding(true));

                string arguments = "-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + path + "\"";
                if (reportMode) { arguments = arguments + " -Cli"; }

                ProcessStartInfo psi = new ProcessStartInfo("powershell.exe", arguments);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WorkingDirectory = dir;
                Process.Start(psi);
                Log("spawned powershell fallback: " + path);
                return true;
            }
            catch (Exception ex)
            {
                Log("spawn failed: " + ex);
                return false;
            }
        }

        private static string LoadScript()
        {
            Assembly asm = Assembly.GetExecutingAssembly();
            using (Stream stream = asm.GetManifestResourceStream(ScriptResource))
            {
                if (stream == null)
                {
                    throw new InvalidOperationException("embedded resource not found: " + ScriptResource);
                }
                using (StreamReader reader = new StreamReader(stream, new UTF8Encoding(false), true))
                {
                    return reader.ReadToEnd();
                }
            }
        }

        private static void Fatal(string message, Exception ex)
        {
            string text = message;
            if (ex != null)
            {
                text = text + "\r\n\r\n" + ex.Message;
            }
            text = text + "\r\n\r\nאפשר להריץ את הסקריפט ישירות: Start.bat";
            text = text + "\r\nלוג: " + logPath;
            Log("fatal: " + message + " " + (ex == null ? string.Empty : ex.ToString()));
            try
            {
                MessageBox.Show(text, AppTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch { }
        }

        private static void Log(string line)
        {
            try
            {
                if (string.IsNullOrEmpty(logPath)) { return; }
                File.AppendAllText(logPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + line + Environment.NewLine, new UTF8Encoding(true));
            }
            catch { }
        }
    }
}
