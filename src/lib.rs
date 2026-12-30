//! `ZenTree` (`ztree` / `zwt`) library surface — Instant Copy-on-Write parallel Git worktree
//! sandboxes with Attic zero-work-loss recovery and descriptor-confined cleanup.

pub mod attic;
pub mod attic_zstd;
pub mod auth;
pub mod companions;
pub mod confinement;
pub mod cow;
pub mod git_ops;
pub mod harvest;
pub mod lease;
pub mod ops;
pub mod ops_maint;
pub mod self_update;
pub mod state;
pub mod stats;
pub mod sys;
pub mod tools;
