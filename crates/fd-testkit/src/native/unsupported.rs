//! Stand-in for hosts that cannot execute x86-64 instructions natively.

use super::{Error, Mode, Outcome};
use crate::mem::Memory;
use crate::state::CpuState;

pub const SUPPORTED: bool = false;

pub struct Runner;

impl Runner {
    pub fn new(_: Mode) -> Result<Self, Error> {
        Err(Error::Unsupported)
    }

    pub fn run(&mut self, _: &CpuState, _: &Memory, _: u32, _: bool) -> Result<(Outcome, u32), Error> {
        Err(Error::Unsupported)
    }

    pub fn kill_child(&mut self) {}

    pub fn spawn_count(&self) -> u32 {
        0
    }

    pub fn child_maps(&mut self) -> Result<String, Error> {
        Err(Error::Unsupported)
    }
}
