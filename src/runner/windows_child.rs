use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, PipeReader};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler, CTRL_BREAK_EVENT,
};
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

pub(super) struct Child {
    process: OwnedHandle,
    pid: u32,
}

impl Child {
    pub(super) fn spawn(singbox: &Path, config: &Path) -> io::Result<(Self, PipeReader)> {
        let singbox = singbox.canonicalize()?;
        let config = config.canonicalize()?;
        let exe = wide(singbox.as_os_str());
        let cwd = wide(config.parent().expect("absolute config file").as_os_str());
        // Windows filenames cannot contain quotes. Both quoted arguments end in filenames.
        let mut command = OsString::from("\"");
        command.push(singbox.as_os_str());
        command.push("\" run -c \"");
        command.push(config.as_os_str());
        command.push("\" --disable-color");
        let mut command = wide(&command);

        let (output, writer) = io::pipe()?;
        let nul = File::open("NUL")?;
        let handles = [nul.as_raw_handle(), writer.as_raw_handle()];
        for handle in handles {
            check(unsafe {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)
            })?;
        }
        let mut attributes = HandleList::new(&handles)?;
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = std::mem::size_of_val(&startup) as u32;
        startup.StartupInfo.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
        startup.StartupInfo.wShowWindow = SW_HIDE as u16;
        startup.StartupInfo.hStdInput = handles[0];
        startup.StartupInfo.hStdOutput = handles[1];
        startup.StartupInfo.hStdError = handles[1];
        startup.lpAttributeList = attributes.ptr();

        let mut child: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        check(unsafe {
            CreateProcessW(
                exe.as_ptr(),
                command.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NEW_CONSOLE | CREATE_SUSPENDED,
                null(),
                cwd.as_ptr(),
                &startup.StartupInfo,
                &mut child,
            )
        })?;
        let thread = unsafe { OwnedHandle::from_raw_handle(child.hThread) };
        let process = unsafe { OwnedHandle::from_raw_handle(child.hProcess) };
        let mut child = Self {
            process,
            pid: child.dwProcessId,
        };
        let result = if !crate::winjob::bind(child.process.as_raw_handle()) {
            Err(io::Error::other(
                "не удалось привязать sing-box к процессу Foxray",
            ))
        } else if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        };
        if let Err(error) = result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        Ok((child, output))
    }

    pub(super) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.wait_for(0)
    }

    pub(super) fn wait(&mut self) -> io::Result<ExitStatus> {
        self.wait_for(INFINITE)?
            .ok_or_else(|| io::Error::other("не удалось дождаться sing-box"))
    }

    pub(super) fn kill(&mut self) -> io::Result<()> {
        check(unsafe { TerminateProcess(self.process.as_raw_handle(), 1) })
    }

    pub(super) fn stop_gracefully(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        check(unsafe { AttachConsole(self.pid) })?;
        let _console = AttachedConsole;
        check(unsafe { SetConsoleCtrlHandler(Some(ignore_break), 1) })?;
        // Go handles Ctrl+Break as SIGINT, even when a process ignores Ctrl+C.
        check(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) })?;
        self.wait_for(3000)?.map(|_| ()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "sing-box не завершился после Ctrl+Break",
            )
        })
    }

    fn wait_for(&self, timeout: u32) -> io::Result<Option<ExitStatus>> {
        let handle = self.process.as_raw_handle();
        match unsafe { WaitForSingleObject(handle, timeout) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut status = 0;
                check(unsafe { GetExitCodeProcess(handle, &mut status) })?;
                Ok(Some(ExitStatus::from_raw(status)))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }
}

struct AttachedConsole;

unsafe extern "system" fn ignore_break(event: u32) -> i32 {
    i32::from(event == CTRL_BREAK_EVENT)
}

impl Drop for AttachedConsole {
    fn drop(&mut self) {
        unsafe { FreeConsole() };
    }
}

// Restrict inheritance to the input/output handles of this child.
struct HandleList(Vec<usize>);

impl HandleList {
    fn new(handles: &[HANDLE]) -> io::Result<Self> {
        let mut size = 0;
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut storage = vec![0_usize; size.div_ceil(std::mem::size_of::<usize>())];
        check(unsafe {
            InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), 1, 0, &mut size)
        })?;
        let mut list = Self(storage);
        check(unsafe {
            UpdateProcThreadAttribute(
                list.ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast(),
                std::mem::size_of_val(handles),
                null_mut(),
                null(),
            )
        })?;
        Ok(list)
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }
}

impl Drop for HandleList {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

fn wide(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain([0]).collect()
}

fn check(code: i32) -> io::Result<()> {
    if code == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn singbox_exits_cleanly_from_its_hidden_console() {
    use std::io::{BufRead, BufReader};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let Some(binary) = std::env::var_os("SINGBOX_CONFIG_CHECK") else {
        return;
    };
    let config = std::env::temp_dir().join(format!("foxray-console-{}.json", std::process::id()));
    let mut settings =
        serde_json::json!({"log":{"level":"info"},"outbounds":[{"type":"direct","tag":"direct"}]});
    let tun = std::env::var_os("SINGBOX_TEST_TUN").is_some();
    let alias = format!("Foxray cleanup test {}", std::process::id());
    let adapter_exists = || {
        let mut luid = NET_LUID_LH { Value: 0 };
        unsafe { ConvertInterfaceAliasToLuid(wide(OsStr::new(&alias)).as_ptr(), &mut luid) == 0 }
    };
    if tun {
        assert!(!adapter_exists());
        // The test only creates an isolated adapter. It does not change system routes or DNS.
        settings["inbounds"] = serde_json::json!([{
            "type": "tun", "interface_name": alias, "address": ["198.19.255.249/30"],
            "stack": "system", "auto_route": false,
        }]);
    }
    std::fs::write(&config, serde_json::to_vec(&settings).unwrap()).unwrap();
    // Unlike the GUI, the test process may have inherited the test runner's console.
    unsafe { FreeConsole() };
    let spawned = Child::spawn(Path::new(&binary), &config);
    let (mut child, output) = spawned.unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            let _ = sender.send(line);
        }
    });
    let started = std::iter::from_fn(|| receiver.recv_timeout(Duration::from_secs(5)).ok())
        .any(|line| line.contains("sing-box started ("));
    let adapter_was_present = tun && adapter_exists();
    let result = child.stop_gracefully();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().unwrap();
    reader.join().unwrap();
    let _ = std::fs::remove_file(&config);
    assert!(started, "sing-box did not start");
    result.unwrap();
    assert!(status.success(), "sing-box exit status: {status}");
    if tun {
        assert!(adapter_was_present, "sing-box did not create a TUN adapter");
        let deadline = Instant::now() + Duration::from_secs(5);
        while adapter_exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            !adapter_exists(),
            "sing-box left its test TUN adapter behind"
        );
    }
}
