//! Fail-closed protocol for advancing a provisioned monotonic NV counter.
//!
//! This module deliberately separates the command transport from the
//! read/compare/increment/read-back protocol. It does not provision TPM NV
//! indices, authenticate a TPM, pin an NV Name, or integrate with MLS storage.
//! A concrete transport must validate those properties before it is passed
//! here. The owner must also serialize all writers for the same index.

use std::fmt;

#[cfg(all(target_os = "linux", feature = "tpm2-tss-linux"))]
pub mod tpm2_linux;

/// The minimal operations required from a monotonic counter transport.
///
/// An implementation is bound to exactly one already-provisioned counter.
/// It must not silently select a different NV index or create a missing one.
pub trait NvCounterTransport {
    /// Read the current unsigned 64-bit counter value.
    fn read_counter(&mut self) -> Result<u64, String>;

    /// Issue exactly one increment command.
    ///
    /// An error does not prove that the TPM did not execute the command: the
    /// command may have completed while its response was lost.
    fn increment_counter(&mut self) -> Result<(), String>;
}

/// How the increment was resolved after an authenticated read-back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncrementResolution {
    /// The increment command returned success and read-back confirmed it.
    Acknowledged,
    /// The command returned an error, but read-back proved the increment
    /// happened. This resolves the uncertain command outcome without retrying.
    AppliedDespiteTransportError,
}

/// Positive evidence that one expected increment is now visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvanceReceipt {
    pub generation: u64,
    pub resolution: IncrementResolution,
}

/// Errors from the monotonic counter protocol.
///
/// OutcomeUnknown is deliberately distinct from an ordinary transport
/// error. Callers must fail closed and must not blindly retry an increment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    Transport {
        operation: &'static str,
        detail: String,
    },
    GenerationMismatch {
        expected: u64,
        observed: u64,
    },
    GenerationExhausted,
    IncrementNotApplied {
        expected: u64,
        detail: String,
    },
    OutcomeUnknown {
        expected: u64,
        target: u64,
        increment_error: Option<String>,
        readback_error: String,
    },
    AcknowledgedButNotAdvanced {
        expected: u64,
        target: u64,
        observed: u64,
    },
}

impl fmt::Display for AnchorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport { operation, detail } => {
                write!(formatter, "monotonic anchor {operation} failed: {detail}")
            }
            Self::GenerationMismatch { expected, observed } => write!(
                formatter,
                "monotonic anchor generation mismatch: expected {expected}, observed {observed}"
            ),
            Self::GenerationExhausted => {
                formatter.write_str("monotonic anchor generation is exhausted")
            }
            Self::IncrementNotApplied { expected, detail } => write!(
                formatter,
                "monotonic anchor did not advance beyond {expected}: {detail}"
            ),
            Self::OutcomeUnknown {
                expected,
                target,
                increment_error,
                readback_error,
            } => write!(
                formatter,
                "monotonic anchor increment outcome is unknown (expected {expected}, target {target}, increment error: {}, read-back error: {readback_error})",
                increment_error.as_deref().unwrap_or("none")
            ),
            Self::AcknowledgedButNotAdvanced {
                expected,
                target,
                observed,
            } => write!(
                formatter,
                "monotonic anchor acknowledged increment from {expected} to {target}, but read-back returned {observed}"
            ),
        }
    }
}

impl std::error::Error for AnchorError {}

/// Serialized read/compare/increment/read-back protocol for one NV counter.
///
/// The object requires exclusive ownership of the counter for the duration
/// of each call. The TPM command itself is not compare-and-swap. A concurrent
/// writer can increment between the initial read and the command; this is
/// detected as a generation mismatch and must be treated as fail-closed.
pub struct MonotonicCounter<T> {
    transport: T,
}

impl<T> MonotonicCounter<T>
where
    T: NvCounterTransport,
{
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Read the counter without changing it.
    pub fn read(&mut self) -> Result<u64, AnchorError> {
        self.transport
            .read_counter()
            .map_err(|detail| AnchorError::Transport {
                operation: "read",
                detail,
            })
    }

    /// Advance toward exactly the next generation after observing
    /// that the counter equals expected.
    ///
    /// This is not a hardware compare-and-swap operation. The caller must
    /// hold an exclusive, cross-process/profile writer lease for the complete
    /// read/compare/increment/read-back sequence. Without that lease, a
    /// different writer can advance the counter between the pre-read and
    /// increment, and a one-step read-back cannot identify which writer
    /// caused the change.
    ///
    /// The command is never retried automatically. If the transport reports
    /// an increment error, a read-back is performed to resolve the outcome:
    /// - expected + 1: return success, marked as applied despite the error;
    /// - expected: return IncrementNotApplied, so the caller may decide
    ///   whether to retry after re-checking its journal and lock ownership;
    /// - any other value: return GenerationMismatch.
    ///
    /// If read-back itself fails, return OutcomeUnknown. The caller must
    /// keep the profile unavailable until an independent read resolves the
    /// exact counter value. It must not replay the increment blindly.
    pub fn advance_exactly_one(&mut self, expected: u64) -> Result<AdvanceReceipt, AnchorError> {
        let target = expected
            .checked_add(1)
            .ok_or(AnchorError::GenerationExhausted)?;

        let before = self
            .transport
            .read_counter()
            .map_err(|detail| AnchorError::Transport {
                operation: "pre-increment read",
                detail,
            })?;

        if before != expected {
            return Err(AnchorError::GenerationMismatch {
                expected,
                observed: before,
            });
        }

        let increment_result = self.transport.increment_counter();
        let increment_error = increment_result.as_ref().err().cloned();

        let after = match self.transport.read_counter() {
            Ok(value) => value,
            Err(readback_error) => {
                return Err(AnchorError::OutcomeUnknown {
                    expected,
                    target,
                    increment_error,
                    readback_error,
                });
            }
        };

        if after == target {
            return Ok(AdvanceReceipt {
                generation: target,
                resolution: if increment_result.is_ok() {
                    IncrementResolution::Acknowledged
                } else {
                    IncrementResolution::AppliedDespiteTransportError
                },
            });
        }

        match increment_result {
            Err(detail) if after == expected => {
                Err(AnchorError::IncrementNotApplied { expected, detail })
            }
            Ok(()) if after == expected => Err(AnchorError::AcknowledgedButNotAdvanced {
                expected,
                target,
                observed: after,
            }),
            _ => Err(AnchorError::GenerationMismatch {
                expected: target,
                observed: after,
            }),
        }
    }

    /// Return the underlying transport for diagnostics or controlled shutdown.
    ///
    /// This does not resolve an OutcomeUnknown result by itself.
    pub fn into_transport(self) -> T {
        self.transport
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy)]
    enum IncrementBehavior {
        Apply,
        ApplyThenLoseResponse,
        RejectWithoutApplying,
        AcknowledgeWithoutApplying,
        ApplyTwice,
    }

    struct FakeCounter {
        value: u64,
        behavior: IncrementBehavior,
        fail_read_number: Option<usize>,
        read_count: usize,
        increment_count: usize,
    }

    impl FakeCounter {
        fn new(value: u64, behavior: IncrementBehavior) -> Self {
            Self {
                value,
                behavior,
                fail_read_number: None,
                read_count: 0,
                increment_count: 0,
            }
        }

        fn fail_on_read(mut self, read_number: usize) -> Self {
            self.fail_read_number = Some(read_number);
            self
        }
    }

    impl NvCounterTransport for FakeCounter {
        fn read_counter(&mut self) -> Result<u64, String> {
            self.read_count += 1;
            if self.fail_read_number == Some(self.read_count) {
                return Err(format!("injected read failure {}", self.read_count));
            }
            Ok(self.value)
        }

        fn increment_counter(&mut self) -> Result<(), String> {
            self.increment_count += 1;
            match self.behavior {
                IncrementBehavior::Apply => {
                    self.value = self.value.checked_add(1).ok_or("overflow")?;
                    Ok(())
                }
                IncrementBehavior::ApplyThenLoseResponse => {
                    self.value = self.value.checked_add(1).ok_or("overflow")?;
                    Err("response lost after command execution".to_owned())
                }
                IncrementBehavior::RejectWithoutApplying => {
                    Err("command rejected before execution".to_owned())
                }
                IncrementBehavior::AcknowledgeWithoutApplying => Ok(()),
                IncrementBehavior::ApplyTwice => {
                    self.value = self.value.checked_add(2).ok_or("overflow")?;
                    Ok(())
                }
            }
        }
    }

    #[test]
    fn advances_one_generation_after_read_back_confirmation() {
        let mut counter = MonotonicCounter::new(FakeCounter::new(41, IncrementBehavior::Apply));

        let receipt = counter.advance_exactly_one(41).expect("advance");

        assert_eq!(
            receipt,
            AdvanceReceipt {
                generation: 42,
                resolution: IncrementResolution::Acknowledged,
            }
        );
        let transport = counter.into_transport();
        assert_eq!(transport.value, 42);
        assert_eq!(transport.increment_count, 1);
    }

    #[test]
    fn lost_increment_response_is_resolved_by_read_back_without_retry() {
        let mut counter = MonotonicCounter::new(FakeCounter::new(
            7,
            IncrementBehavior::ApplyThenLoseResponse,
        ));

        let receipt = counter
            .advance_exactly_one(7)
            .expect("read-back proves the increment happened");

        assert_eq!(
            receipt,
            AdvanceReceipt {
                generation: 8,
                resolution: IncrementResolution::AppliedDespiteTransportError,
            }
        );
        let transport = counter.into_transport();
        assert_eq!(transport.value, 8);
        assert_eq!(transport.increment_count, 1);
    }

    #[test]
    fn rejected_increment_is_reported_as_not_applied() {
        let mut counter = MonotonicCounter::new(FakeCounter::new(
            12,
            IncrementBehavior::RejectWithoutApplying,
        ));

        assert_eq!(
            counter.advance_exactly_one(12),
            Err(AnchorError::IncrementNotApplied {
                expected: 12,
                detail: "command rejected before execution".to_owned(),
            })
        );
        let transport = counter.into_transport();
        assert_eq!(transport.value, 12);
        assert_eq!(transport.increment_count, 1);
    }

    #[test]
    fn preexisting_generation_mismatch_never_issues_increment() {
        let mut counter = MonotonicCounter::new(FakeCounter::new(13, IncrementBehavior::Apply));

        assert_eq!(
            counter.advance_exactly_one(12),
            Err(AnchorError::GenerationMismatch {
                expected: 12,
                observed: 13,
            })
        );
        assert_eq!(counter.into_transport().increment_count, 0);
    }

    #[test]
    fn concurrent_increment_is_detected_after_read_back() {
        let mut counter =
            MonotonicCounter::new(FakeCounter::new(20, IncrementBehavior::ApplyTwice));

        assert_eq!(
            counter.advance_exactly_one(20),
            Err(AnchorError::GenerationMismatch {
                expected: 21,
                observed: 22,
            })
        );
        assert_eq!(counter.into_transport().value, 22);
    }

    #[test]
    fn failed_read_back_after_an_increment_returns_outcome_unknown() {
        let fake = FakeCounter::new(30, IncrementBehavior::ApplyThenLoseResponse).fail_on_read(2);
        let mut counter = MonotonicCounter::new(fake);

        assert!(matches!(
            counter.advance_exactly_one(30),
            Err(AnchorError::OutcomeUnknown {
                expected: 30,
                target: 31,
                increment_error: Some(_),
                readback_error,
            }) if readback_error == "injected read failure 2"
        ));
        let transport = counter.into_transport();
        assert_eq!(transport.value, 31);
        assert_eq!(transport.increment_count, 1);
    }

    #[test]
    fn acknowledged_increment_without_read_back_change_fails_closed() {
        let mut counter = MonotonicCounter::new(FakeCounter::new(
            5,
            IncrementBehavior::AcknowledgeWithoutApplying,
        ));

        assert_eq!(
            counter.advance_exactly_one(5),
            Err(AnchorError::AcknowledgedButNotAdvanced {
                expected: 5,
                target: 6,
                observed: 5,
            })
        );
    }

    #[test]
    fn pre_increment_read_failure_does_not_issue_increment() {
        let fake = FakeCounter::new(3, IncrementBehavior::Apply).fail_on_read(1);
        let mut counter = MonotonicCounter::new(fake);

        assert!(matches!(
            counter.advance_exactly_one(3),
            Err(AnchorError::Transport {
                operation: "pre-increment read",
                ..
            })
        ));
        assert_eq!(counter.into_transport().increment_count, 0);
    }

    #[test]
    fn exhausted_generation_does_not_issue_a_command() {
        let mut counter =
            MonotonicCounter::new(FakeCounter::new(u64::MAX, IncrementBehavior::Apply));

        assert_eq!(
            counter.advance_exactly_one(u64::MAX),
            Err(AnchorError::GenerationExhausted)
        );
        assert_eq!(counter.into_transport().increment_count, 0);
    }

    #[test]
    fn acknowledged_increment_with_failed_read_back_is_also_unknown() {
        let fake = FakeCounter::new(60, IncrementBehavior::Apply).fail_on_read(2);
        let mut counter = MonotonicCounter::new(fake);

        assert!(matches!(
            counter.advance_exactly_one(60),
            Err(AnchorError::OutcomeUnknown {
                expected: 60,
                target: 61,
                increment_error: None,
                ..
            })
        ));
        assert_eq!(counter.into_transport().value, 61);
    }
}
