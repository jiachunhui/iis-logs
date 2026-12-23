using System.Runtime.InteropServices;

namespace IisLogs;

/// <summary>通过 Windows 服务控制管理器 API 安装/卸载/启停服务，不调用 shell。</summary>
public static class ServiceInstaller
{
    private const uint SC_MANAGER_ALL_ACCESS = 0xF003F;
    private const uint SERVICE_ALL_ACCESS = 0xF01FF;
    private const uint SERVICE_WIN32_OWN_PROCESS = 0x10;
    private const uint SERVICE_AUTO_START = 0x2;
    private const uint SERVICE_ERROR_NORMAL = 0x1;
    private const uint SERVICE_CONTROL_STOP = 0x1;
    private const int ERROR_SERVICE_EXISTS = 1073;
    private const int ERROR_SERVICE_DOES_NOT_EXIST = 1060;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct SERVICE_DESCRIPTION
    {
        public string lpDescription;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint access);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateService(IntPtr hSCManager, string serviceName, string displayName,
        uint desiredAccess, uint serviceType, uint startType, uint errorControl, string binaryPathName,
        string? loadOrderGroup, IntPtr tagId, string? dependencies, string? serviceStartName, string? password);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool ChangeServiceConfig2(IntPtr hService, uint infoLevel, ref SERVICE_DESCRIPTION info);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr OpenService(IntPtr hSCManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool StartService(IntPtr hService, int numArgs, IntPtr[]? args);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool ControlService(IntPtr hService, uint control, ref SERVICE_STATUS status);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceStatus(IntPtr hService, ref SERVICE_STATUS status);

    private const uint SERVICE_STOPPED = 1;
    private const uint SERVICE_START_PENDING = 2;
    private const uint SERVICE_STOP_PENDING = 3;
    private const uint SERVICE_RUNNING = 4;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DeleteService(IntPtr hService);

    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    private struct SERVICE_STATUS
    {
        public uint dwServiceType;
        public uint dwCurrentState;
        public uint dwControlsAccepted;
        public uint dwWin32ExitCode;
        public uint dwServiceSpecificExitCode;
        public uint dwCheckPoint;
        public uint dwWaitHint;
    }

    private static string ErrorText(int code) => new System.ComponentModel.Win32Exception(code).Message;

    public static int Install(string serviceName, string displayName, string description, string exePath, string configFile)
    {
        var scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero) return Fail(OpenScmError());
        try
        {
            // 二进制路径由固定模板构成；对路径中的引号做转义，防止注入
            var safeExe = exePath.Replace("\"", "");
            var safeCfg = configFile.Replace("\"", "");
            var binPath = $"\"{safeExe}\" run --config \"{safeCfg}\"";
            var svc = CreateService(scm, serviceName, displayName, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, binPath, null, IntPtr.Zero, null, null, null);
            if (svc == IntPtr.Zero)
            {
                var err = Marshal.GetLastWin32Error();
                if (err == ERROR_SERVICE_EXISTS)
                {
                    Console.Error.WriteLine($"服务 {serviceName} 已存在，如需重装请先卸载。");
                    return 1;
                }
                return Fail("创建服务失败：" + ErrorText(err));
            }
            try
            {
                var desc = new SERVICE_DESCRIPTION { lpDescription = description };
                ChangeServiceConfig2(svc, 1, ref desc);
            }
            finally { CloseServiceHandle(svc); }
            Console.WriteLine($"服务 {serviceName} 已安装（自动启动）。运行 `iis-logs start` 启动。");
            return 0;
        }
        finally { CloseServiceHandle(scm); }
    }

    public static int Uninstall(string serviceName)
    {
        var scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero) return Fail(OpenScmError());
        try
        {
            var svc = OpenService(scm, serviceName, SERVICE_ALL_ACCESS);
            if (svc == IntPtr.Zero)
            {
                var err = Marshal.GetLastWin32Error();
                if (err == ERROR_SERVICE_DOES_NOT_EXIST)
                {
                    Console.WriteLine($"服务 {serviceName} 不存在。");
                    return 0;
                }
                return Fail("打开服务失败：" + ErrorText(err));
            }
            try
            {
                var status = new SERVICE_STATUS();
                ControlService(svc, SERVICE_CONTROL_STOP, ref status);
                if (!DeleteService(svc)) return Fail("删除服务失败：" + ErrorText(Marshal.GetLastWin32Error()));
                Console.WriteLine($"服务 {serviceName} 已卸载。");
                return 0;
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    public static int Start(string serviceName) => StartStop(serviceName, start: true);

    public static int Stop(string serviceName) => StartStop(serviceName, start: false);

    private static int StartStop(string serviceName, bool start)
    {
        var scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero) return Fail(OpenScmError());
        try
        {
            var svc = OpenService(scm, serviceName, SERVICE_ALL_ACCESS);
            if (svc == IntPtr.Zero) return Fail("打开服务失败：" + ErrorText(Marshal.GetLastWin32Error()));
            try
            {
                if (start)
                {
                    if (!StartService(svc, 0, null))
                    {
                        var err = Marshal.GetLastWin32Error();
                        if (err == 1056) // ERROR_SERVICE_ALREADY_RUNNING
                        {
                            Console.WriteLine($"服务 {serviceName} 已在运行。");
                            return 0;
                        }
                        return Fail("启动服务失败：" + ErrorText(err));
                    }
                    if (!WaitForState(svc, SERVICE_RUNNING, 15_000, out var st))
                    {
                        return Fail($"启动服务失败：服务未进入运行状态（当前状态={StateName(st.dwCurrentState)}，退出码={st.dwWin32ExitCode}）。请查看 Windows 事件查看器 → Windows 日志 → 应用程序 中来源为 IisLogs 的记录，或运行 `iis-logs doctor`。");
                    }
                    Console.WriteLine($"服务 {serviceName} 已启动。");
                    return 0;
                }
                var status = new SERVICE_STATUS();
                if (!ControlService(svc, SERVICE_CONTROL_STOP, ref status)) return Fail("停止服务失败：" + ErrorText(Marshal.GetLastWin32Error()));
                if (!WaitForState(svc, SERVICE_STOPPED, 15_000, out var st2))
                    return Fail($"停止服务超时（当前状态={StateName(st2.dwCurrentState)}）");
                Console.WriteLine($"服务 {serviceName} 已停止。");
                return 0;
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    private static bool WaitForState(IntPtr svc, uint target, int timeoutMs, out SERVICE_STATUS status)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        status = new SERVICE_STATUS();
        while (true)
        {
            if (QueryServiceStatus(svc, ref status) && status.dwCurrentState == target) return true;
            if (Environment.TickCount64 >= deadline) return false;
            Thread.Sleep(200);
        }
    }

    private static string StateName(uint state) => state switch
    {
        SERVICE_STOPPED => "已停止",
        SERVICE_START_PENDING => "正在启动",
        SERVICE_STOP_PENDING => "正在停止",
        SERVICE_RUNNING => "运行中",
        _ => state.ToString(),
    };

    /// <summary>查询服务状态；服务不存在返回 false。</summary>
    public static bool TryGetState(string serviceName, out uint state, out uint exitCode)
    {
        state = 0;
        exitCode = 0;
        var scm = OpenSCManager(null, null, SC_MANAGER_ALL_ACCESS);
        if (scm == IntPtr.Zero) return false;
        try
        {
            var svc = OpenService(scm, serviceName, SERVICE_ALL_ACCESS);
            if (svc == IntPtr.Zero) return false;
            try
            {
                var st = new SERVICE_STATUS();
                if (!QueryServiceStatus(svc, ref st)) return false;
                state = st.dwCurrentState;
                exitCode = st.dwWin32ExitCode;
                return true;
            }
            finally { CloseServiceHandle(svc); }
        }
        finally { CloseServiceHandle(scm); }
    }

    public static string StateNameOf(uint state) => StateName(state);

    private static string OpenScmError()
    {
        var err = Marshal.GetLastWin32Error();
        return $"打开服务管理器失败（请以管理员身份运行）: {ErrorText(err)}";
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
