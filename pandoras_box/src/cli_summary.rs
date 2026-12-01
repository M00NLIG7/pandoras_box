use pandoras_box::runtime::PandorasBoxRunSummary;
use std::fmt;

pub(super) struct MissionSummaryLine<'a>(pub(super) &'a PandorasBoxRunSummary);

impl fmt::Display for MissionSummaryLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let summary = self.0;
        // A valid plan is recorded as a completed host in a planning-only summary.
        let (outcome, host_count_label) = if summary.planning_only {
            ("dry run", "planned")
        } else {
            ("completed", "complete")
        };
        write!(
            f,
            concat!(
                "Pandora's Box {}: requested={} reachable={} unreachable={} skipped={} ",
                "attempted={} {}={} failed={} mission_dir={}"
            ),
            outcome,
            summary.requested_targets,
            summary.reachable_targets,
            summary.unreachable_targets,
            summary.skipped_targets,
            summary.attempted_targets,
            host_count_label,
            summary.completed_hosts,
            summary.failed_hosts,
            summary.mission_dir.display()
        )
    }
}
