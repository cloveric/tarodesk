//! Interactive remote terminal (POSIX PTY on macOS/Linux, piped shell on Windows).

use anyhow::Result;
use std::io::{Read, Write};
use tokio::sync::mpsc;

pub struct RemoteShell {
    writer: std::sync::Mutex<Box<dyn Write + Send>>,
    #[cfg(unix)]
    master_fd: i32,
    #[cfg(unix)]
    child_pid: libc::pid_t,
    #[cfg(not(unix))]
    child: std::sync::Mutex<std::process::Child>,
}

impl RemoteShell {
    pub fn spawn(
        cols: u16,
        rows: u16,
        shell_override: Option<&str>,
        output_tx: mpsc::UnboundedSender<Vec<u8>>,
        exit_tx: mpsc::UnboundedSender<Option<i32>>,
    ) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::io::FromRawFd;

            let mut master: libc::c_int = -1;
            let mut slave: libc::c_int = -1;
            let mut ws = libc::winsize {
                ws_row: rows.max(4),
                ws_col: cols.max(20),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            #[allow(clippy::unnecessary_mut_passed)]
            let rc = unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut ws,
                )
            };
            if rc != 0 || master < 0 || slave < 0 {
                anyhow::bail!("openpty_failed");
            }

            let shell = shell_override
                .map(str::to_string)
                .or_else(|| {
                    std::env::var("SHELL")
                        .ok()
                        .filter(|s| std::path::Path::new(s).exists())
                })
                .or_else(|| {
                    ["/bin/zsh", "/bin/bash", "/bin/sh"]
                        .into_iter()
                        .find(|p| std::path::Path::new(p).exists())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "/bin/sh".into());
            let c_shell =
                CString::new(shell.clone()).unwrap_or_else(|_| CString::new("/bin/sh").unwrap());
            let c_login = CString::new("-l").unwrap();

            let pid = unsafe { libc::fork() };
            if pid < 0 {
                unsafe {
                    libc::close(master);
                    libc::close(slave);
                }
                anyhow::bail!("pty_fork_failed");
            }
            if pid == 0 {
                unsafe {
                    libc::close(master);
                    libc::setsid();
                    libc::ioctl(slave, libc::TIOCSCTTY as _, 0);
                    libc::dup2(slave, 0);
                    libc::dup2(slave, 1);
                    libc::dup2(slave, 2);
                    if slave > 2 {
                        libc::close(slave);
                    }
                    let term_k = CString::new("TERM").unwrap();
                    let term_v = CString::new("xterm-256color").unwrap();
                    libc::setenv(term_k.as_ptr(), term_v.as_ptr(), 1);
                    let argv = [c_shell.as_ptr(), c_login.as_ptr(), std::ptr::null()];
                    libc::execv(c_shell.as_ptr(), argv.as_ptr());
                    libc::_exit(127);
                }
            }
            unsafe { libc::close(slave) };

            let read_fd = unsafe { libc::dup(master) };
            let write_file = unsafe { std::fs::File::from_raw_fd(master) };
            let mut read_file = unsafe { std::fs::File::from_raw_fd(read_fd) };

            std::thread::Builder::new()
                .name("tarodesk-pty-reader".into())
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match read_file.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if output_tx.send(buf[..n].to_vec()).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let mut status: libc::c_int = 0;
                    let code = unsafe {
                        if libc::waitpid(pid, &mut status, 0) > 0 && libc::WIFEXITED(status) {
                            Some(libc::WEXITSTATUS(status))
                        } else {
                            None
                        }
                    };
                    let _ = exit_tx.send(code);
                })?;

            Ok(Self {
                writer: std::sync::Mutex::new(Box::new(write_file)),
                master_fd: master,
                child_pid: pid,
            })
        }
        #[cfg(not(unix))]
        {
            use std::process::{Command, Stdio};
            let _ = (cols, rows);
            let shell = shell_override.unwrap_or("cmd.exe");
            let mut child = Command::new(shell)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| anyhow::anyhow!("no_stdin"))?;
            let mut stdout = child
                .stdout
                .take()
                .ok_or_else(|| anyhow::anyhow!("no_stdout"))?;
            let stderr = child.stderr.take();
            let err_out_tx = output_tx.clone();
            if let Some(mut stderr) = stderr {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = stderr.read(&mut buf) {
                        if n == 0 || err_out_tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                });
            }
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = stdout.read(&mut buf) {
                    if n == 0 || output_tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                let _ = exit_tx.send(Some(0));
            });
            Ok(Self {
                writer: std::sync::Mutex::new(Box::new(stdin)),
                child: std::sync::Mutex::new(child),
            })
        }
    }

    pub fn write_input(&self, data: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().unwrap();
        w.write_all(data)?;
        w.flush()?;
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        #[cfg(unix)]
        {
            let ws = libc::winsize {
                ws_row: rows.max(4),
                ws_col: cols.max(20),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            unsafe {
                libc::ioctl(self.master_fd, libc::TIOCSWINSZ as _, &ws);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (cols, rows);
        }
        Ok(())
    }
}

impl Drop for RemoteShell {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::kill(self.child_pid, libc::SIGHUP);
            let _ = libc::kill(self.child_pid, libc::SIGTERM);
        }
        #[cfg(not(unix))]
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
        }
    }
}
