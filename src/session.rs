use anyhow::{Result, bail, ensure};
use std::{io::Write, process::Child};
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Incident {
    MemoryRead,
    UnauthorizedChannel,
    MonitorLost,
    RegistrationFailed,
    Stale,
}
#[derive(Clone, Copy)]
pub enum Request {
    Unlock,
    Url,
    Network,
}
impl Request {
    pub fn run(self, _send: impl FnOnce()) -> Result<()> {
        match self {
            Self::Unlock => bail!("Unlock unavailable without verified isolation and monitoring"),
            Self::Url | Self::Network => bail!("External access disabled"),
        }
    }
}
pub struct Session<'a> {
    ui: &'a mut Child,
    worker: &'a mut Child,
    generation: Option<u64>,
    reason: Option<Incident>,
    active: bool,
}
impl<'a> Session<'a> {
    pub fn new(ui: &'a mut Child, worker: &'a mut Child) -> Self {
        Self {
            ui,
            worker,
            generation: None,
            reason: None,
            active: false,
        }
    }
    pub fn children(&mut self) -> (&mut Child, &mut Child) {
        (self.ui, self.worker)
    }
    pub fn reason(&self) -> Option<Incident> {
        self.reason
    }
    fn reject(&mut self, event: Incident) -> Result<()> {
        self.stop(event)?;
        bail!("session terminated")
    }
    pub fn register(&mut self, generation: u64, monitor: bool, offline: bool) -> Result<()> {
        ensure!(self.reason.is_none(), "terminated");
        if !monitor || !offline || self.generation.is_some() {
            return self.reject(Incident::RegistrationFailed);
        }
        self.generation = Some(generation);
        Ok(())
    }
    fn check(&mut self, generation: u64) -> Result<()> {
        ensure!(self.reason.is_none(), "terminated");
        if self.generation != Some(generation) {
            return self.reject(Incident::Stale);
        }
        Ok(())
    }
    pub fn authorize(&mut self, generation: u64) -> Result<()> {
        self.check(generation)?;
        if self.active {
            return self.reject(Incident::UnauthorizedChannel);
        }
        let ok = [&mut self.ui, &mut self.worker]
            .into_iter()
            .all(|p| p.stdin.as_mut().is_some_and(|s| s.write_all(&[1]).is_ok()));
        if !ok {
            return self.reject(Incident::RegistrationFailed);
        }
        self.active = true;
        Ok(())
    }
    pub fn control(&mut self, generation: u64, byte: u8) -> Result<()> {
        self.check(generation)?;
        if !self.active || byte != 2 {
            return self.reject(Incident::UnauthorizedChannel);
        }
        self.active = false;
        self.generation = None;
        if !self
            .worker
            .stdin
            .as_mut()
            .is_some_and(|s| s.write_all(&[byte]).is_ok())
        {
            return self.reject(Incident::MonitorLost);
        }
        Ok(())
    }
    pub fn stop(&mut self, event: Incident) -> Result<()> {
        self.reason.get_or_insert(event);
        self.generation = None;
        self.active = false;
        let worker = self.worker.kill();
        let ui = self.ui.kill();
        worker?;
        ui?;
        self.worker.wait()?;
        self.ui.wait()?;
        Ok(())
    }
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        if self.reason.is_none() {
            let _ = self.stop(Incident::MonitorLost);
        }
    }
}
