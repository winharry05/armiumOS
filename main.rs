use std::ffi::CString;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

fn mount_fs(src: &str, tgt: &str, fstype: &str) {
    let _ = fs::create_dir_all(tgt);
    let (s, t, f) = (CString::new(src).unwrap(), CString::new(tgt).unwrap(), CString::new(fstype).unwrap());
    unsafe { libc::mount(s.as_ptr(), t.as_ptr(), f.as_ptr(), 0, std::ptr::null()); }
}

fn main() {
    mount_fs("proc", "/proc", "proc");
    mount_fs("sysfs", "/sys", "sysfs");
    mount_fs("devtmpfs", "/dev", "devtmpfs");

    // Check critical files before booting
    if fs::metadata("/etc/xdg/weston/weston.ini").is_err() {
        loop { thread::sleep(Duration::from_secs(60)); }
    }

    // Start your Weston desktop & keep it alive
    loop {
        let _ = Command::new("/usr/bin/weston").status();
        thread::sleep(Duration::from_millis(200));
    }
}
