//! Worker process confinement.
//!
//! `#[cfg(windows)]`: Win32 Job Object — `JOB_OBJECT_LIMIT_PROCESS_MEMORY`
//! + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, with `QueryInformationJobObject`
//!   readback so a misconfigured limit fails the spawn closed.
//!
//! `#[cfg(unix)]`: no Job Objects exist — confinement is a dedicated
//! process group (`setsid` in the child's `pre_exec`, so pgid == pid and
//! `terminate` kills the whole group with `kill(-pgid, SIGKILL)`),
//! `RLIMIT_AS` applied in `pre_exec`, and cgroup v2 `memory.max`
//! *detection* for observability (enforcement needs delegation; the
//! rlimit is the hard bound).

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::io;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    };

    /// Owning handle to a Windows Job Object.
    pub struct JobObject {
        handle: HANDLE,
    }

    // HANDLE is a raw pointer; we own it exclusively and only touch it from
    // &self methods — Send+Sync are sound.
    unsafe impl Send for JobObject {}
    unsafe impl Sync for JobObject {}

    impl JobObject {
        pub fn new() -> io::Result<Self> {
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(Self { handle: h })
                }
            }
        }

        /// `JOBOBJECT_LIMIT_PROCESS_MEMORY` + `KILL_ON_JOB_CLOSE`, then read
        /// the limits back and confirm they stuck (fail closed on mismatch).
        pub fn set_memory_limit(&self, bytes: usize) -> io::Result<()> {
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            info.ProcessMemoryLimit = bytes;
            let ok = unsafe {
                SetInformationJobObject(
                    self.handle,
                    JobObjectExtendedLimitInformation,
                    &info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let (flags, limit) = self.limit_info()?;
            if flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY == 0
                || flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0
                || limit != bytes
            {
                return Err(io::Error::other("job object limit readback mismatch"));
            }
            Ok(())
        }

        /// Read back `(LimitFlags, ProcessMemoryLimit)` for verification.
        pub fn limit_info(&self) -> io::Result<(u32, usize)> {
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            let mut ret = 0u32;
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle,
                    JobObjectExtendedLimitInformation,
                    &mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *mut c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    &mut ret,
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((
                info.BasicLimitInformation.LimitFlags,
                info.ProcessMemoryLimit,
            ))
        }

        /// Assign an already-created process. `process` is the child's raw
        /// HANDLE (`Child::raw_handle`).
        pub fn assign(&self, process: *mut c_void) -> io::Result<()> {
            let ok = unsafe { AssignProcessToJobObject(self.handle, process as HANDLE) };
            if ok == 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        /// Kill every process in the job (worker + any grandchildren).
        pub fn terminate(&self, exit_code: u32) {
            unsafe {
                TerminateJobObject(self.handle, exit_code);
            }
        }
    }

    impl Drop for JobObject {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::io;
    use std::sync::Mutex;

    /// Unix confinement handle: the child's pid, used to kill its whole
    /// process group (`setsid` in `pre_exec` makes pgid == pid). The
    /// memory bound is `RLIMIT_AS`, applied in `pre_exec` — `limit` only
    /// records what was requested for `limit_info` readback.
    pub struct JobObject {
        pid: Mutex<Option<u32>>,
        limit: Mutex<usize>,
    }

    impl JobObject {
        pub fn new() -> io::Result<Self> {
            Ok(Self {
                pid: Mutex::new(None),
                limit: Mutex::new(0),
            })
        }

        /// Record the requested bound. The real `RLIMIT_AS` is applied by
        /// the pool's `pre_exec` hook at spawn time.
        pub fn set_memory_limit(&self, bytes: usize) -> io::Result<()> {
            *self.limit.lock().unwrap() = bytes;
            Ok(())
        }

        /// `(flags, limit)` readback — flags are unused on unix.
        pub fn limit_info(&self) -> io::Result<(u32, usize)> {
            Ok((0, *self.limit.lock().unwrap()))
        }

        /// Bind the spawned child's pid so `terminate` can killpg.
        pub fn assign_pid(&self, pid: u32) {
            *self.pid.lock().unwrap() = Some(pid);
        }

        /// SIGKILL the child's process group (worker + grandchildren).
        /// Falls back to a plain kill if the group is already gone.
        pub fn terminate(&self, _exit_code: u32) {
            let pid = *self.pid.lock().unwrap();
            if let Some(pid) = pid {
                unsafe {
                    // Negative pid = process group; setsid made pgid == pid.
                    libc::kill(-(pid as i32), libc::SIGKILL);
                    libc::kill(pid as i32, libc::SIGKILL);
                }
            }
        }
    }
}

pub use imp::JobObject;

/// cgroup v2 memory ceiling visible to this process, in bytes.
/// `None` when unconstrained (`memory.max == "max"`) or not in a cgroup v2
/// hierarchy. Detection only — enforcement is `RLIMIT_AS`/Job Objects.
#[cfg(unix)]
pub fn cgroup_memory_max() -> Option<u64> {
    let text = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()?;
    let t = text.trim();
    if t == "max" {
        return None;
    }
    t.parse::<u64>().ok()
}

#[cfg(not(unix))]
pub fn cgroup_memory_max() -> Option<u64> {
    None
}
