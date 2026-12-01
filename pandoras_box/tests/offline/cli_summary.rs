//! From the project root, with Rust already installed:
//! ```sh
//! (
//!     set -eu
//!     tmp=$(mktemp -d)
//!     trap 'rm -rf "$tmp"' EXIT
//!     rustc --edition=2021 -D warnings --test pandoras_box/tests/offline/cli_summary.rs -o "$tmp/check"
//!     "$tmp/check"
//! )
//! ```

extern crate self as pandoras_box;

mod runtime {
    use std::path::PathBuf;

    pub struct PandorasBoxRunSummary {
        pub mission_dir: PathBuf,
        pub requested_targets: usize,
        pub reachable_targets: usize,
        pub unreachable_targets: usize,
        pub skipped_targets: usize,
        pub attempted_targets: usize,
        pub completed_hosts: usize,
        pub failed_hosts: usize,
        pub planning_only: bool,
    }
}

#[path = "../../src/cli_summary.rs"]
mod cli_summary;

use cli_summary::MissionSummaryLine;
use runtime::PandorasBoxRunSummary;

fn live_complete() -> PandorasBoxRunSummary {
    PandorasBoxRunSummary {
        mission_dir: "fixture/mission".into(),
        requested_targets: 1,
        reachable_targets: 1,
        unreachable_targets: 0,
        skipped_targets: 0,
        attempted_targets: 1,
        completed_hosts: 1,
        failed_hosts: 0,
        planning_only: false,
    }
}

#[test]
fn dry_run_reports_a_plan_not_a_live_completion() {
    let summary = PandorasBoxRunSummary {
        planning_only: true,
        skipped_targets: 1,
        attempted_targets: 0,
        ..live_complete()
    };
    assert_eq!(
        MissionSummaryLine(&summary).to_string(),
        "Pandora's Box dry run: requested=1 reachable=1 unreachable=0 skipped=1 attempted=0 planned=1 failed=0 mission_dir=fixture/mission"
    );
}

#[test]
fn dry_run_retains_plan_failures() {
    let summary = PandorasBoxRunSummary {
        planning_only: true,
        requested_targets: 2,
        reachable_targets: 2,
        skipped_targets: 1,
        attempted_targets: 0,
        failed_hosts: 1,
        ..live_complete()
    };
    assert_eq!(
        MissionSummaryLine(&summary).to_string(),
        "Pandora's Box dry run: requested=2 reachable=2 unreachable=0 skipped=1 attempted=0 planned=1 failed=1 mission_dir=fixture/mission"
    );
}

#[test]
fn live_completion_line_is_unchanged() {
    assert_eq!(
        MissionSummaryLine(&live_complete()).to_string(),
        "Pandora's Box completed: requested=1 reachable=1 unreachable=0 skipped=0 attempted=1 complete=1 failed=0 mission_dir=fixture/mission"
    );
}

#[test]
fn live_failure_line_is_unchanged() {
    let summary = PandorasBoxRunSummary {
        completed_hosts: 0,
        failed_hosts: 1,
        ..live_complete()
    };
    assert_eq!(
        MissionSummaryLine(&summary).to_string(),
        "Pandora's Box completed: requested=1 reachable=1 unreachable=0 skipped=0 attempted=1 complete=0 failed=1 mission_dir=fixture/mission"
    );
}
