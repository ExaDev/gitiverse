//! Unified library facade and binaries for the gitiverse peer-to-peer Git forge.
//!
//! Re-exports `gitiverse-core` (`core`), `gitiverse-git` (`git`), `gitiverse-cob` (`cob`),
//! `gitiverse-ci` (`ci`), and `gitiverse-node` (`node`), while shipping both the `gitiverse`
//! CLI/daemon binary and the `git-remote-gitiverse` Git remote helper binary.

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod handler;

pub use gitiverse_ci as ci;
pub use gitiverse_cob as cob;
pub use gitiverse_core as core;
pub use gitiverse_git as git;
pub use gitiverse_node as node;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexports_all_gitiverse_subsystem_crates() {
        assert!(std::mem::size_of::<core::RepoId>() > 0);
        assert!(std::mem::size_of::<git::Oid>() > 0);
        assert!(std::mem::size_of::<cob::OpId>() > 0);
        assert!(std::mem::size_of::<ci::CheckStatus>() > 0);
        assert!(std::mem::size_of::<node::NodeConfig>() > 0);
    }
}
