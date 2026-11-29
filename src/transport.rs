//! Transport: length-prefixed JSON frames over a Unix domain stream socket,
//! with kernel-verified `SO_PEERCRED`, plus a spool-file fallback.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// Maximum frame size we'll accept (a command line can be long, but not unbounded).
pub const MAX_FRAME: u32 = 8 * 1024 * 1024;

pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = payload.len() as u32;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

/// Read one frame. `Ok(None)` on clean EOF. Errors on truncation.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match read_exact_or_eof(r, &mut len_buf)? {
        false => return Ok(None),
        true => {}
    }
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "eof in header",
                ));
            }
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// Kernel-verified peer credentials via `SO_PEERCRED` (Linux).
#[cfg(target_os = "linux")]
pub fn peer_cred(stream: &UnixStream) -> Option<crate::event::PeerCred> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: zeroed ucred, correct size; we only read on success.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    Some(crate::event::PeerCred {
        pid: u32::try_from(cred.pid).ok(),
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// Non-Linux fallback (no `SO_PEERCRED`).
#[cfg(not(target_os = "linux"))]
pub fn peer_cred(_stream: &UnixStream) -> Option<crate::event::PeerCred> {
    None
}

/// Send a payload to the daemon socket. Returns `Ok(false)` if the daemon isn't reachable.
pub fn send_to_socket(socket_path: &Path, payload: &[u8]) -> io::Result<bool> {
    match UnixStream::connect(socket_path) {
        Ok(mut s) => {
            s.set_write_timeout(Some(std::time::Duration::from_millis(2000)))
                .ok();
            write_frame(&mut s, payload)?;
            // read one-byte ack, best-effort
            let mut ack = [0u8; 1];
            let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(2000)));
            let _ = s.read(&mut ack);
            Ok(true)
        }
        Err(_) => Ok(false),
    }
}

pub struct SocketServer {
    listener: UnixListener,
    path: PathBuf,
}

impl SocketServer {
    pub fn bind(path: &Path) -> io::Result<SocketServer> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Remove stale socket.
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        // World-writable so any local user can *send* events; reads are protected
        // by socket being consumed only by us + we verify SO_PEERCRED.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666));
        }
        Ok(SocketServer {
            listener,
            path: path.to_path_buf(),
        })
    }

    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SocketServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
