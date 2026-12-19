using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CommandLine;
using Microsoft.Win32;
using NLog;
using ReactiveUI;
using Shadowsocks.Controller;
using Shadowsocks.Controller.Hotkeys;
using Shadowsocks.Util;
using Shadowsocks.View;
using Splat;
using WPFLocalizeExtension.Engine;

namespace Shadowsocks
{
    internal static class Program
    {
        private static readonly Logger logger = LogManager.GetCurrentClassLogger();

        public static ShadowsocksController MainController { get; private set; }
        public static MenuViewController MenuController { get; private set; }
        public static CommandLineOption Options { get; private set; }
        public static string[] Args { get; private set; }

        // https://github.com/dotnet/runtime/issues/13051#issuecomment-510267727
        public static readonly string ExecutablePath = Process.GetCurrentProcess().MainModule?.FileName;
        public static readonly string WorkingDirectory = Path.GetDirectoryName(ExecutablePath);

        private static readonly Mutex mutex = new Mutex(true, $"Shadowsocks_{ExecutablePath.GetHashCode()}");

        /// <summary>
        /// 应用程序的主入口点。
        /// </summary>
        /// </summary>
        [STAThread]
        private static void Main(string[] args)
        {
            #region Single Instance and IPC
            bool hasAnotherInstance = !mutex.WaitOne(TimeSpan.Zero, true);

            // store args for further use
            Args = args;
            Parser.Default.ParseArguments<CommandLineOption>(args)
                .WithParsed(opt => Options = opt)
                .WithNotParsed(e => e.Output());

            if (hasAnotherInstance)
            {
                if (!string.IsNullOrWhiteSpace(Options.OpenUrl))
                {
                    IPCService.RequestOpenUrl(Options.OpenUrl);
                }
                else
                {
                    MessageBox.Show(I18N.GetString("Find Shadowsocks icon in your notify tray.")
                                    + Environment.NewLine
                                    + I18N.GetString("If you want to start multiple Shadowsocks, make a copy in another directory."),
                        I18N.GetString("Shadowsocks is already running."));
                }
                return;
            }
            #endregion

            #region Enviroment Setup
            Directory.SetCurrentDirectory(WorkingDirectory);
            NLog.LogManager.Configuration = null;
            NLog.LogManager.DisableLogging();

            // .NET Framework 4.7.2 on Win7 compatibility
            ServicePointManager.SecurityProtocol |=
                SecurityProtocolType.Tls | SecurityProtocolType.Tls11 | SecurityProtocolType.Tls12;
            #endregion

            #region Compactibility Check
            // Check OS since we are using dual-mode socket
            if (!Utils.IsWinVistaOrHigher())
            {
                MessageBox.Show(I18N.GetString("Unsupported operating system, use Windows Vista at least."),
                "Shadowsocks Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            // Check .NET Framework version
            if (!Utils.IsSupportedRuntimeVersion())
            {
                if (DialogResult.OK == MessageBox.Show(I18N.GetString("Unsupported .NET Framework, please update to {0} or later.", "4.8"),
                "Shadowsocks Error", MessageBoxButtons.OKCancel, MessageBoxIcon.Error))
                {
                    Process.Start("https://dotnet.microsoft.com/download/dotnet-framework/net48");
                }
                return;
            }
            #endregion

            #region Self-Packing Generator & Passphrase Unlock
            string localConfigPath = Path.Combine(WorkingDirectory, "gui-config.json");
            if (Model.OverlayConfig.HasPassphraseProtectedOverlay(ExecutablePath))
            {
                while (true)
                {
                    if (!ShowPassphraseDialog("Shadowsocks 解锁", "请输入启动口令以解锁配置：", false, out string unlockPass))
                    {
                        return;
                    }
                    if (Model.OverlayConfig.TryLoadFromExe(ExecutablePath, unlockPass, out Model.Configuration unlocked))
                    {
                        Model.OverlayConfig.UnlockedConfig = unlocked;
                        break;
                    }
                    MessageBox.Show("启动口令错误，请重试。", "Shadowsocks", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
            }
            else if (!Model.OverlayConfig.HasEmbeddedOverlay(ExecutablePath) && File.Exists(localConfigPath))
            {
                bool packFlag = Array.Exists(args, a => a == "--pack" || a == "-p");
                string outputExePath = Path.Combine(WorkingDirectory, "Shadowsocks_packed.exe");
                if (packFlag)
                {
                    string cliPass = null;
                    for (int i = 0; i < args.Length - 1; i++)
                    {
                        if (args[i] == "--pass" || args[i] == "-k")
                        {
                            cliPass = args[i + 1];
                            break;
                        }
                    }
                    try
                    {
                        Model.OverlayConfig.GenerateConfiguredExe(ExecutablePath, localConfigPath, outputExePath, cliPass);
                        MessageBox.Show($"生成成功：{outputExePath}", "Shadowsocks 生成器", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show($"生成失败：{ex.Message}", "Shadowsocks 生成器", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                    return;
                }

                var choice = MessageBox.Show(
                    "检测到同目录下存在 gui-config.json。\n\n是否生成内置该配置的独立单文件 Shadowsocks_packed.exe？\n\n• 点击 [是]：生成 Shadowsocks_packed.exe（之后只需这一个文件即可在任意电脑双击运行）\n• 点击 [否]：不生成，直接以当前 gui-config.json 运行\n• 点击 [取消]：退出",
                    "Shadowsocks 生成器",
                    MessageBoxButtons.YesNoCancel,
                    MessageBoxIcon.Question);

                if (choice == DialogResult.Yes)
                {
                    if (!ShowPassphraseDialog("设置启动口令（可选）", "请输入启动口令（留空则免口令直接启动）：", true, out string packPass))
                    {
                        return;
                    }
                    try
                    {
                        Model.OverlayConfig.GenerateConfiguredExe(ExecutablePath, localConfigPath, outputExePath, packPass);
                        string modeTip = string.IsNullOrEmpty(packPass)
                            ? "模式：免口令直接启动"
                            : "模式：AES-256 口令加密保护（启动时需输入口令）";
                        MessageBox.Show(
                            $"生成成功！\n\n输出文件：{outputExePath}\n{modeTip}\n\n以后只需单独携带该 exe，在任意电脑双击即可运行。",
                            "Shadowsocks 生成器",
                            MessageBoxButtons.OK,
                            MessageBoxIcon.Information);
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show($"生成失败：{ex.Message}", "Shadowsocks 生成器", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                    return;
                }
                if (choice == DialogResult.Cancel)
                {
                    return;
                }
            }
            #endregion

            #region Event Handlers Setup
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            // handle UI exceptions
            Application.ThreadException += Application_ThreadException;
            // handle non-UI exceptions
            AppDomain.CurrentDomain.UnhandledException += CurrentDomain_UnhandledException;
            Application.ApplicationExit += Application_ApplicationExit;
            SystemEvents.PowerModeChanged += SystemEvents_PowerModeChanged;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            #endregion

            LocalizeDictionary.Instance.Culture = Thread.CurrentThread.CurrentCulture;

            MainController = new ShadowsocksController();
            MenuController = new MenuViewController(MainController);

            MainController.Start();

            Application.Run();

        }

        private static int exited = 0;
        private static void CurrentDomain_UnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            if (Interlocked.Increment(ref exited) == 1)
            {
                string errMsg = e.ExceptionObject.ToString();
                logger.Error(errMsg);
                MessageBox.Show(
                    $"{I18N.GetString("Unexpected error, shadowsocks will exit. Please report to")} https://github.com/shadowsocks/shadowsocks-windows/issues {Environment.NewLine}{errMsg}",
                    "Shadowsocks non-UI Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Application.Exit();
            }
        }

        private static void Application_ThreadException(object sender, ThreadExceptionEventArgs e)
        {
            if (Interlocked.Increment(ref exited) == 1)
            {
                string errorMsg = $"Exception Detail: {Environment.NewLine}{e.Exception}";
                logger.Error(errorMsg);
                MessageBox.Show(
                    $"{I18N.GetString("Unexpected error, shadowsocks will exit. Please report to")} https://github.com/shadowsocks/shadowsocks-windows/issues {Environment.NewLine}{errorMsg}",
                    "Shadowsocks UI Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
                Application.Exit();
            }
        }

        private static void SystemEvents_PowerModeChanged(object sender, PowerModeChangedEventArgs e)
        {
            switch (e.Mode)
            {
                case PowerModes.Resume:
                    logger.Info("os wake up");
                    if (MainController != null)
                    {
                        Task.Factory.StartNew(() =>
                        {
                            Thread.Sleep(10 * 1000);
                            try
                            {
                                MainController.Start(true);
                                logger.Info("controller started");
                            }
                            catch (Exception ex)
                            {
                                logger.LogUsefulException(ex);
                            }
                        });
                    }
                    break;
                case PowerModes.Suspend:
                    if (MainController != null)
                    {
                        MainController.Stop();
                        logger.Info("controller stopped");
                    }
                    logger.Info("os suspend");
                    break;
            }
        }

        private static void Application_ApplicationExit(object sender, EventArgs e)
        {
            // detach static event handlers
            Application.ApplicationExit -= Application_ApplicationExit;
            SystemEvents.PowerModeChanged -= SystemEvents_PowerModeChanged;
            Application.ThreadException -= Application_ThreadException;
            HotKeys.Destroy();
            if (MainController != null)
            {
                MainController.Stop();
                MainController = null;
            }
        }

        private static bool ShowPassphraseDialog(string title, string prompt, bool allowEmpty, out string passphrase)
        {
            passphrase = null;
            using (var form = new Form())
            using (var label = new Label())
            using (var textBox = new TextBox())
            using (var okButton = new Button())
            using (var cancelButton = new Button())
            {
                form.Text = title;
                form.FormBorderStyle = FormBorderStyle.FixedDialog;
                form.MaximizeBox = false;
                form.MinimizeBox = false;
                form.StartPosition = FormStartPosition.CenterScreen;
                form.TopMost = true;
                form.ClientSize = new System.Drawing.Size(360, 125);

                label.Text = prompt;
                label.SetBounds(12, 14, 336, 22);

                textBox.UseSystemPasswordChar = true;
                textBox.SetBounds(12, 40, 336, 24);

                okButton.Text = "确定";
                okButton.DialogResult = DialogResult.OK;
                okButton.SetBounds(184, 82, 78, 28);

                cancelButton.Text = "取消";
                cancelButton.DialogResult = DialogResult.Cancel;
                cancelButton.SetBounds(270, 82, 78, 28);

                form.Controls.AddRange(new Control[] { label, textBox, okButton, cancelButton });
                form.AcceptButton = okButton;
                form.CancelButton = cancelButton;

                while (true)
                {
                    if (form.ShowDialog() != DialogResult.OK)
                    {
                        return false;
                    }
                    if (!allowEmpty && string.IsNullOrEmpty(textBox.Text))
                    {
                        MessageBox.Show("口令不能为空。", title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        continue;
                    }
                    passphrase = textBox.Text;
                    return true;
                }
            }
        }
    }
}
