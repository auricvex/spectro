//! Init-time validation: signal/feature checks and sampling ratios.

use crate::config::{Config, Sampling};
use crate::error::{Error, Result};

/// Fail loudly when a configured signal lacks its cargo feature, never
/// a silent no-op.
pub(crate) fn check_signal_features(tracing: bool, logs: bool, metrics: bool) -> Result<()> {
    // With every feature on this is a no-op; the binding keeps the
    // parameters used in that configuration too.
    let _ = (tracing, logs, metrics);
    #[cfg(not(feature = "traces"))]
    if tracing {
        return Err(Error::invalid_config(
            "tracing",
            "tracing requires the 'traces' cargo feature",
        ));
    }
    #[cfg(not(feature = "logs"))]
    if logs {
        return Err(Error::invalid_config(
            "logging",
            "log export requires the 'logs' cargo feature",
        ));
    }
    #[cfg(not(feature = "metrics"))]
    if metrics {
        return Err(Error::invalid_config(
            "metrics",
            "metrics requires the 'metrics' cargo feature",
        ));
    }
    Ok(())
}

/// Reject out-of-range sampling ratios anywhere in the sampling tree,
/// and invalid sampling rules.
pub(crate) fn validate_sampling(config: &Config) -> Result<()> {
    if let Some(tracing) = &config.tracing {
        validate_sampling_value(&tracing.sampling)?;
        tracing.sampling_rules.validate()?;
    }
    Ok(())
}

/// Reject a `TraceIdRatio` outside `0.0..=1.0`, recursing into `ParentBased`.
fn validate_sampling_value(sampling: &Sampling) -> Result<()> {
    match sampling {
        Sampling::AlwaysOn | Sampling::AlwaysOff => Ok(()),
        Sampling::TraceIdRatio(ratio) => {
            if ratio.is_finite() && (0.0..=1.0).contains(ratio) {
                Ok(())
            } else {
                Err(Error::invalid_config(
                    "tracing.sampling",
                    "trace_id_ratio must be between 0.0 and 1.0",
                ))
            }
        }
        Sampling::ParentBased(parent) => {
            validate_sampling_value(&parent.root)?;
            validate_sampling_value(&parent.remote_parent_sampled)?;
            validate_sampling_value(&parent.remote_parent_not_sampled)?;
            validate_sampling_value(&parent.local_parent_sampled)?;
            validate_sampling_value(&parent.local_parent_not_sampled)?;
            Ok(())
        }
    }
}
