use serde::Serialize;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tauri::{Manager, RunEvent, State};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineConfig {
    pub base_url: String,
    pub token: String,
}

struct SidecarState {
    inner: Arc<Mutex<Option<ManagedSidecar>>>,
    boot_lock: Arc<Mutex<()>>,
    fullscreen: AtomicBool,
}

struct ManagedSidecar {
    child: Child,
    config: EngineConfig,
    #[cfg(windows)]
    _job: Option<WindowsJobObject>,
}

impl Drop for ManagedSidecar {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(windows)]
struct WindowsJobObject {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for WindowsJobObject {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobObject {}

#[cfg(windows)]
impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
fn attach_kill_on_close_job(child: &Child) -> Option<WindowsJobObject> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            windows_sys::Win32::Foundation::CloseHandle(job);
            return None;
        }
        let proc_handle = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        if AssignProcessToJobObject(job, proc_handle) == 0 {
            windows_sys::Win32::Foundation::CloseHandle(job);
            return None;
        }
        Some(WindowsJobObject { handle: job })
    }
}

fn find_free_port() -> Result<u16, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("Port bind failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Local addr error: {e}"))?
        .port();
    Ok(port)
}

enum LaunchSpec {
    Binary(PathBuf),
    PythonVenv { python: PathBuf, cwd: PathBuf },
}

fn resolve_sidecar_launch() -> Result<LaunchSpec, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from));

    if let Some(dir) = &exe_dir {
        for candidate in [
            dir.join("tracegraph-engine.exe"),
            dir.join("tracegraph-engine-x86_64-pc-windows-msvc.exe"),
        ] {
            if candidate.exists() {
                return Ok(LaunchSpec::Binary(candidate));
            }
        }
    }

    // Development fallbacks relative to workspace / src-tauri
    let cwd = std::env::current_dir().map_err(|e| format!("cwd error: {e}"))?;
    for root in [cwd.clone(), cwd.join("..")] {
        let bin = root
            .join("src-tauri")
            .join("binaries")
            .join("tracegraph-engine-x86_64-pc-windows-msvc.exe");
        if bin.exists() {
            return Ok(LaunchSpec::Binary(bin));
        }
        let venv_py = root
            .join("engine")
            .join(".venv")
            .join("Scripts")
            .join("python.exe");
        if venv_py.exists() {
            return Ok(LaunchSpec::PythonVenv {
                python: venv_py,
                cwd: root.join("engine"),
            });
        }
    }

    Err("Could not locate tracegraph-engine binary or engine/.venv Python runtime".into())
}

fn wait_for_health(child: &mut Child, port: u16, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let addr = format!("127.0.0.1:{port}");
    while Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("Sidecar exited early with status: {status}"));
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(
            &addr.parse().map_err(|e| format!("addr parse: {e}"))?,
            Duration::from_millis(250),
        ) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
            let req = format!(
                "GET /api/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).is_ok() {
                let mut buf = [0u8; 256];
                if let Ok(n) = stream.read(&mut buf) {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if text.contains("200 OK") {
                        return Ok(());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    Err(format!("Sidecar did not respond on http://{addr}/api/health within {:?}", timeout))
}

fn spawn_sidecar() -> Result<ManagedSidecar, String> {
    let port = find_free_port()?;
    let token = uuid::Uuid::new_v4().simple().to_string();
    let spec = resolve_sidecar_launch()?;

    let mut cmd = match spec {
        LaunchSpec::Binary(bin) => {
            let mut c = Command::new(bin);
            c.args(["--port", &port.to_string(), "--token", &token]);
            c
        }
        LaunchSpec::PythonVenv { python, cwd } => {
            let mut c = Command::new(python);
            c.current_dir(cwd);
            c.args([
                "-m",
                "tracegraph_engine",
                "--port",
                &port.to_string(),
                "--token",
                &token,
            ]);
            c
        }
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn forensic sidecar: {e}"))?;

    #[cfg(windows)]
    let job = attach_kill_on_close_job(&child);

    if let Err(err) = wait_for_health(&mut child, port, Duration::from_secs(60)) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    Ok(ManagedSidecar {
        child,
        config: EngineConfig {
            base_url: format!("http://127.0.0.1:{port}"),
            token,
        },
        #[cfg(windows)]
        _job: job,
    })
}

fn ensure_sidecar_running(
    inner: &Arc<Mutex<Option<ManagedSidecar>>>,
    boot_lock: &Arc<Mutex<()>>,
) -> Result<EngineConfig, String> {
    let _boot_guard = boot_lock
        .lock()
        .map_err(|_| "Sidecar boot lock poisoned".to_string())?;

    {
        let mut guard = inner
            .lock()
            .map_err(|_| "Sidecar state lock poisoned".to_string())?;
        if let Some(existing) = guard.as_mut() {
            if existing.child.try_wait().ok().flatten().is_none() {
                return Ok(existing.config.clone());
            }
        }
    }

    let fresh = spawn_sidecar()?;
    let cfg = fresh.config.clone();
    let mut guard = inner
        .lock()
        .map_err(|_| "Sidecar state lock poisoned".to_string())?;
    *guard = Some(fresh);
    Ok(cfg)
}

#[tauri::command]
async fn get_engine_config(state: State<'_, SidecarState>) -> Result<EngineConfig, String> {
    let inner = Arc::clone(&state.inner);
    let boot_lock = Arc::clone(&state.boot_lock);
    tauri::async_runtime::spawn_blocking(move || ensure_sidecar_running(&inner, &boot_lock))
        .await
        .map_err(|e| format!("Sidecar task join error: {e}"))?
}

#[tauri::command]
async fn restart_engine(state: State<'_, SidecarState>) -> Result<EngineConfig, String> {
    let inner = Arc::clone(&state.inner);
    let boot_lock = Arc::clone(&state.boot_lock);
    tauri::async_runtime::spawn_blocking(move || {
        let _boot_guard = boot_lock
            .lock()
            .map_err(|_| "Sidecar boot lock poisoned".to_string())?;
        {
            let mut guard = inner
                .lock()
                .map_err(|_| "Sidecar state lock poisoned".to_string())?;
            *guard = None; // Drop kills existing child & waits cleanly off the UI thread
        }
        let fresh = spawn_sidecar()?;
        let cfg = fresh.config.clone();
        let mut guard = inner
            .lock()
            .map_err(|_| "Sidecar state lock poisoned".to_string())?;
        *guard = Some(fresh);
        Ok(cfg)
    })
    .await
    .map_err(|e| format!("Sidecar restart task join error: {e}"))?
}

#[tauri::command]
fn set_fullscreen(
    window: tauri::Window,
    state: State<'_, SidecarState>,
    fullscreen: bool,
) -> Result<bool, String> {
    // Use borderless maximized instead of Win32 exclusive fullscreen so Windows 11 DWM/WebView2
    // never drops hardware mouse cursor after 3-5 seconds.
    let _ = window.set_fullscreen(false);
    if fullscreen {
        window
            .set_decorations(false)
            .map_err(|e| format!("Failed to hide decorations: {e}"))?;
        window
            .maximize()
            .map_err(|e| format!("Failed to maximize window: {e}"))?;
        let _ = window.set_focus();
        state.fullscreen.store(true, Ordering::SeqCst);
        Ok(true)
    } else {
        let _ = window.unmaximize();
        window
            .set_decorations(true)
            .map_err(|e| format!("Failed to restore decorations: {e}"))?;
        let _ = window.set_focus();
        state.fullscreen.store(false, Ordering::SeqCst);
        Ok(false)
    }
}

#[tauri::command]
fn is_fullscreen(state: State<'_, SidecarState>) -> Result<bool, String> {
    Ok(state.fullscreen.load(Ordering::SeqCst))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .manage(SidecarState {
            inner: Arc::new(Mutex::new(None)),
            boot_lock: Arc::new(Mutex::new(())),
            fullscreen: AtomicBool::new(false),
        })
        .invoke_handler(tauri::generate_handler![
            get_engine_config,
            restart_engine,
            set_fullscreen,
            is_fullscreen
        ])
        .setup(|app| {
            // Start sidecar off the Win32 UI thread while splash plays
            let state = app.state::<SidecarState>();
            let inner = Arc::clone(&state.inner);
            let boot_lock = Arc::clone(&state.boot_lock);
            std::thread::spawn(move || {
                let _ = ensure_sidecar_running(&inner, &boot_lock);
            });
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building TraceGraph Tauri application");

    app.run(|app_handle, event| {
        if matches!(event, RunEvent::Exit | RunEvent::ExitRequested { .. }) {
            let state = app_handle.state::<SidecarState>();
            let result = state.inner.lock();
            if let Ok(mut guard) = result {
                *guard = None;
            }
        }
    });
}
