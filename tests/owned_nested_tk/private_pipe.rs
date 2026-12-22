// Test child transport only. Nothing in this file is built into the worker.
use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver, Sender},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const BYTES: usize = 24;
const MAX_FRAME: usize = 1024;

enum Request {
    Send(Vec<u8>),
    Receive,
    Eof,
}

enum Response {
    Sent,
    Click([u8; BYTES]),
    Done,
    Eof,
}

fn error(detail: &'static str) -> io::Error {
    io::Error::other(detail)
}

pub struct Probe {
    child: Child,
    tx: Option<Sender<Request>>,
    rx: Receiver<io::Result<Response>>,
    thread: Option<JoinHandle<()>>,
    deadline: Instant,
}

impl Probe {
    pub fn spawn(python: &Path, script: &Path, report: &Path) -> io::Result<Self> {
        let mut child = Command::new(python)
            .arg("-I").arg("-B").arg(script).arg("--report").arg(report)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit())
            .spawn().map_err(|_| error("configured test Tk child could not start"))?;
        let (Some(stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error("test child missing its private pipes"));
        };
        let mut stdin = Some(stdin);
        let (tx, commands) = mpsc::channel();
        let (results, rx) = mpsc::channel();
        let result = thread::Builder::new().name("owned-nested-test-bridge".into()).spawn(move || {
            while let Ok(command) = commands.recv() {
                let reply = (|| match command {
                    Request::Send(bytes) => {
                        let writer = stdin.as_mut().ok_or_else(|| error("test writer closed"))?;
                        writer.write_all(&bytes)?;
                        writer.flush()?;
                        Ok(Response::Sent)
                    }
                    Request::Receive => {
                        let mut prefix = [0];
                        stdout.read_exact(&mut prefix)?;
                        match prefix[0] {
                            b'C' => {
                                let mut packet = [0; BYTES];
                                stdout.read_exact(&mut packet)?;
                                Ok(Response::Click(packet))
                            }
                            b'X' => Ok(Response::Done),
                            _ => Err(error("invalid test child message")),
                        }
                    }
                    Request::Eof => {
                        drop(stdin.take());
                        let mut extra = [0];
                        if stdout.read(&mut extra)? != 0 {
                            return Err(error("test child emitted data after close"));
                        }
                        Ok(Response::Eof)
                    }
                })();
                let bad = reply.is_err();
                if results.send(reply).is_err() || bad {
                    break;
                }
            }
        });
        let thread = match result {
            Ok(thread) => thread,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error("could not start bounded test pipe supervisor"));
            }
        };
        Ok(Self {
            child, tx: Some(tx), rx, thread: Some(thread),
            deadline: Instant::now() + Duration::from_secs(40),
        })
    }

    fn exchange(&self, req: Request) -> io::Result<Response> {
        let time = self.deadline.checked_duration_since(Instant::now())
            .ok_or_else(|| error("overall controlled Tk deadline exceeded"))?;
        self.tx.as_ref().ok_or_else(|| error("test supervisor closed"))?
            .send(req).map_err(|_| error("test supervisor exited"))?;
        self.rx.recv_timeout(time).map_err(|_| error("timed out awaiting controlled Tk child"))?
            .map_err(|_| error("controlled test pipe read/write failed"))
    }

    pub fn frame(&self, bytes: &[u8]) -> io::Result<()> {
        if !(22..=MAX_FRAME).contains(&bytes.len()) {
            return Err(error("typed fixture frame outside test pipe bounds"));
        }
        let mut reply = Vec::with_capacity(5 + bytes.len());
        reply.push(b'F');
        reply.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        reply.extend_from_slice(bytes);
        match self.exchange(Request::Send(reply))? {
            Response::Sent => Ok(()),
            _ => Err(error("unexpected frame acknowledgement")),
        }
    }

    pub fn refuse(&self, reason: u8) -> io::Result<()> {
        if !matches!(reason, b'S' | b'F') {
            return Err(error("unknown controlled test refusal"));
        }
        match self.exchange(Request::Send(vec![b'R', reason]))? {
            Response::Sent => Ok(()),
            _ => Err(error("unexpected refusal acknowledgement")),
        }
    }

    pub fn click(&self) -> io::Result<[u8; BYTES]> {
        match self.exchange(Request::Receive)? {
            Response::Click(packet) => Ok(packet),
            _ => Err(error("test child closed before all expected actions")),
        }
    }

    pub fn finish(mut self) -> io::Result<()> {
        if !matches!(self.exchange(Request::Receive)?, Response::Done)
            || !matches!(self.exchange(Request::Eof)?, Response::Eof)
        {
            return Err(error("test child did not close at exact command budget"));
        }
        loop {
            if let Some(status) = self.child.try_wait()? {
                return if status.success() { Ok(()) } else { Err(error("test child did not exit cleanly")) };
            }
            if Instant::now() >= self.deadline {
                return Err(error("test child did not exit before its overall deadline"));
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        // Also covers errors and panics. Closing the process breaks any
        // blocked pipe operation; closing the channel breaks a waiting loop.
        let _ = self.child.kill();
        let _ = self.child.wait();
        drop(self.tx.take());
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}
