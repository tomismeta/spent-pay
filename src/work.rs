#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentOutcome {
    Unknown,
    Settled,
    ExpiredUnsettled,
}

impl PaymentOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Settled => "settled",
            Self::ExpiredUnsettled => "expired_unsettled",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "unknown" => Ok(Self::Unknown),
            "settled" => Ok(Self::Settled),
            "expired_unsettled" => Ok(Self::ExpiredUnsettled),
            other => Err(format!("invalid payment_outcome: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FulfillmentOutcome {
    Unknown,
    Confirmed,
    NotExecuted,
}

impl FulfillmentOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Confirmed => "confirmed",
            Self::NotExecuted => "not_executed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "unknown" => Ok(Self::Unknown),
            "confirmed" => Ok(Self::Confirmed),
            "not_executed" => Ok(Self::NotExecuted),
            other => Err(format!("invalid fulfillment_outcome: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionSource {
    OperatorAttestation,
    ChainFinality,
}

impl ExecutionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OperatorAttestation => "operator_attestation",
            Self::ChainFinality => "chain_finality",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "operator_attestation" => Ok(Self::OperatorAttestation),
            "chain_finality" => Ok(Self::ChainFinality),
            other => Err(format!("invalid execution_source: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStateKind {
    ProbeSent,
    Admitted,
    AbortedLocal,
    OutcomeUnknown,
    HttpSuccessValidated,
    PaymentSettledUnfulfilled,
    PaymentExpiredUnexecuted,
    ExecutionConfirmed,
    NotExecuted,
    QuarantinedUnpaidSuccess,
    Disputed,
}

impl AttemptStateKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProbeSent => "probe_sent",
            Self::Admitted => "admitted",
            Self::AbortedLocal => "aborted_local",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::HttpSuccessValidated => "http_success_validated",
            Self::PaymentSettledUnfulfilled => "payment_settled_unfulfilled",
            Self::PaymentExpiredUnexecuted => "payment_expired_unexecuted",
            Self::ExecutionConfirmed => "execution_confirmed",
            Self::NotExecuted => "not_executed",
            Self::QuarantinedUnpaidSuccess => "quarantined_unpaid_success",
            Self::Disputed => "disputed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "probe_sent" => Ok(Self::ProbeSent),
            "admitted" => Ok(Self::Admitted),
            "aborted_local" => Ok(Self::AbortedLocal),
            "outcome_unknown" => Ok(Self::OutcomeUnknown),
            "http_success_validated" => Ok(Self::HttpSuccessValidated),
            "payment_settled_unfulfilled" => Ok(Self::PaymentSettledUnfulfilled),
            "payment_expired_unexecuted" => Ok(Self::PaymentExpiredUnexecuted),
            "execution_confirmed" => Ok(Self::ExecutionConfirmed),
            "not_executed" => Ok(Self::NotExecuted),
            "quarantined_unpaid_success" => Ok(Self::QuarantinedUnpaidSuccess),
            "disputed" => Ok(Self::Disputed),
            other => Err(format!("unknown attempt state: {other}")),
        }
    }

    pub const fn is_unresolved(self) -> bool {
        matches!(
            self,
            Self::ProbeSent
                | Self::Admitted
                | Self::OutcomeUnknown
                | Self::PaymentSettledUnfulfilled
                | Self::PaymentExpiredUnexecuted
                | Self::QuarantinedUnpaidSuccess
                | Self::Disputed
        )
    }

    pub const fn is_settled_success(self) -> bool {
        matches!(self, Self::HttpSuccessValidated | Self::ExecutionConfirmed)
    }

    pub const fn is_replacement_basis(self) -> bool {
        matches!(self, Self::NotExecuted)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkDisposition {
    Eligible,
    InFlight,
    OutcomeUnknown,
    HttpSuccessValidated,
    PaymentSettledUnfulfilled,
    PaymentExpiredUnexecuted,
    QuarantinedUnpaidSuccess,
    ExecutionConfirmed,
    ReplacementRequired,
    BlockedCapacity,
    LocalAbortLimit,
    Closed,
    NotExecutedClosed,
    Disputed,
}

impl WorkDisposition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eligible => "eligible",
            Self::InFlight => "in_flight",
            Self::OutcomeUnknown => "outcome_unknown",
            Self::HttpSuccessValidated => "http_success_validated",
            Self::PaymentSettledUnfulfilled => "payment_settled_unfulfilled",
            Self::PaymentExpiredUnexecuted => "payment_expired_unexecuted",
            Self::QuarantinedUnpaidSuccess => "quarantined_unpaid_success",
            Self::ExecutionConfirmed => "execution_confirmed",
            Self::ReplacementRequired => "replacement_required",
            Self::BlockedCapacity => "blocked_capacity",
            Self::LocalAbortLimit => "local_abort_limit",
            Self::Closed => "closed",
            Self::NotExecutedClosed => "not_executed_closed",
            Self::Disputed => "disputed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "eligible" => Ok(Self::Eligible),
            "in_flight" => Ok(Self::InFlight),
            "outcome_unknown" => Ok(Self::OutcomeUnknown),
            "http_success_validated" => Ok(Self::HttpSuccessValidated),
            "payment_settled_unfulfilled" => Ok(Self::PaymentSettledUnfulfilled),
            "payment_expired_unexecuted" => Ok(Self::PaymentExpiredUnexecuted),
            "quarantined_unpaid_success" => Ok(Self::QuarantinedUnpaidSuccess),
            "execution_confirmed" => Ok(Self::ExecutionConfirmed),
            "replacement_required" => Ok(Self::ReplacementRequired),
            "blocked_capacity" => Ok(Self::BlockedCapacity),
            "local_abort_limit" => Ok(Self::LocalAbortLimit),
            "closed" => Ok(Self::Closed),
            "not_executed_closed" => Ok(Self::NotExecutedClosed),
            "disputed" => Ok(Self::Disputed),
            other => Err(format!("unknown work_disposition: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionBasis {
    Settled,
    Unresolved,
    Admitted,
    AfterLocalAbort,
    AfterNotExecuted,
}

impl ActionBasis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Settled => "settled",
            Self::Unresolved => "unresolved",
            Self::Admitted => "admitted",
            Self::AfterLocalAbort => "after_local_abort",
            Self::AfterNotExecuted => "after_not_executed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "settled" => Ok(Self::Settled),
            "unresolved" => Ok(Self::Unresolved),
            "admitted" => Ok(Self::Admitted),
            "after_local_abort" => Ok(Self::AfterLocalAbort),
            "after_not_executed" => Ok(Self::AfterNotExecuted),
            other => Err(format!("invalid action_basis: {other}")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrthogonalState {
    pub state: AttemptStateKind,
    pub payment: PaymentOutcome,
    pub fulfillment: FulfillmentOutcome,
    pub closed: bool,
}

impl OrthogonalState {
    pub const fn new_admitted() -> Self {
        Self {
            state: AttemptStateKind::Admitted,
            payment: PaymentOutcome::Unknown,
            fulfillment: FulfillmentOutcome::Unknown,
            closed: false,
        }
    }

    pub const fn new_probe_sent() -> Self {
        Self {
            state: AttemptStateKind::ProbeSent,
            payment: PaymentOutcome::Unknown,
            fulfillment: FulfillmentOutcome::Unknown,
            closed: false,
        }
    }

    pub const fn apply_orphan_recovery(self) -> Self {
        match self.state {
            AttemptStateKind::Admitted => Self {
                state: AttemptStateKind::OutcomeUnknown,
                payment: PaymentOutcome::Unknown,
                fulfillment: FulfillmentOutcome::Unknown,
                closed: self.closed,
            },
            AttemptStateKind::ProbeSent => Self {
                state: AttemptStateKind::QuarantinedUnpaidSuccess,
                payment: PaymentOutcome::ExpiredUnsettled,
                fulfillment: FulfillmentOutcome::Unknown,
                closed: self.closed,
            },
            _ => self,
        }
    }

    pub const fn apply_chain_settled(self) -> Result<Self, &'static str> {
        if self.state as u8 == AttemptStateKind::QuarantinedUnpaidSuccess as u8 {
            return Err("cannot apply chain settlement to unpaid quarantine");
        }
        if self.state as u8 == AttemptStateKind::AbortedLocal as u8 {
            return Err("cannot apply chain settlement to pre-wire local abort");
        }
        if matches!(self.payment, PaymentOutcome::ExpiredUnsettled)
            || matches!(self.state, AttemptStateKind::NotExecuted)
            || matches!(self.fulfillment, FulfillmentOutcome::NotExecuted)
        {
            return Ok(Self {
                state: AttemptStateKind::Disputed,
                payment: PaymentOutcome::Settled,
                fulfillment: self.fulfillment,
                closed: self.closed,
            });
        }
        let next_state = match self.state {
            AttemptStateKind::HttpSuccessValidated => AttemptStateKind::HttpSuccessValidated,
            AttemptStateKind::ExecutionConfirmed => AttemptStateKind::ExecutionConfirmed,
            AttemptStateKind::Disputed => AttemptStateKind::Disputed,
            AttemptStateKind::OutcomeUnknown
            | AttemptStateKind::PaymentSettledUnfulfilled
            | AttemptStateKind::Admitted => AttemptStateKind::PaymentSettledUnfulfilled,
            AttemptStateKind::PaymentExpiredUnexecuted => AttemptStateKind::Disputed,
            AttemptStateKind::ProbeSent
            | AttemptStateKind::AbortedLocal
            | AttemptStateKind::NotExecuted
            | AttemptStateKind::QuarantinedUnpaidSuccess => AttemptStateKind::Disputed,
        };
        Ok(Self {
            state: next_state,
            payment: PaymentOutcome::Settled,
            fulfillment: self.fulfillment,
            closed: self.closed,
        })
    }

    pub const fn apply_chain_expired_unsettled(self) -> Result<Self, &'static str> {
        if self.state as u8 == AttemptStateKind::QuarantinedUnpaidSuccess as u8 {
            return Err("cannot apply chain expiry to unpaid quarantine");
        }
        if self.state as u8 == AttemptStateKind::AbortedLocal as u8 {
            return Err("cannot apply chain expiry to pre-wire local abort");
        }
        if matches!(self.payment, PaymentOutcome::Settled) {
            return Ok(Self {
                state: AttemptStateKind::Disputed,
                payment: PaymentOutcome::Settled,
                fulfillment: self.fulfillment,
                closed: self.closed,
            });
        }
        let next_state = match self.state {
            AttemptStateKind::OutcomeUnknown | AttemptStateKind::PaymentExpiredUnexecuted => {
                AttemptStateKind::PaymentExpiredUnexecuted
            }
            AttemptStateKind::NotExecuted => AttemptStateKind::NotExecuted,
            AttemptStateKind::HttpSuccessValidated => AttemptStateKind::HttpSuccessValidated,
            AttemptStateKind::ExecutionConfirmed => AttemptStateKind::ExecutionConfirmed,
            AttemptStateKind::Disputed => AttemptStateKind::Disputed,
            AttemptStateKind::Admitted
            | AttemptStateKind::AbortedLocal
            | AttemptStateKind::PaymentSettledUnfulfilled
            | AttemptStateKind::ProbeSent
            | AttemptStateKind::QuarantinedUnpaidSuccess => AttemptStateKind::Disputed,
        };
        Ok(Self {
            state: next_state,
            payment: PaymentOutcome::ExpiredUnsettled,
            fulfillment: self.fulfillment,
            closed: self.closed,
        })
    }

    pub const fn apply_operator_executed(self) -> Result<Self, &'static str> {
        if self.closed {
            return Err("cannot mark closed work as executed");
        }
        match self.state {
            AttemptStateKind::OutcomeUnknown
            | AttemptStateKind::PaymentSettledUnfulfilled
            | AttemptStateKind::PaymentExpiredUnexecuted
            | AttemptStateKind::QuarantinedUnpaidSuccess => Ok(Self {
                state: AttemptStateKind::ExecutionConfirmed,
                payment: self.payment,
                fulfillment: FulfillmentOutcome::Confirmed,
                closed: false,
            }),
            AttemptStateKind::ExecutionConfirmed | AttemptStateKind::HttpSuccessValidated => {
                Ok(self)
            }
            AttemptStateKind::NotExecuted => Ok(Self {
                state: AttemptStateKind::Disputed,
                payment: self.payment,
                fulfillment: FulfillmentOutcome::Confirmed,
                closed: false,
            }),
            AttemptStateKind::Admitted | AttemptStateKind::ProbeSent => {
                Err("cannot resolve active in-flight attempt")
            }
            AttemptStateKind::AbortedLocal => {
                Err("cannot mark locally aborted attempt as executed")
            }
            AttemptStateKind::Disputed => Err("disputed attempt cannot be marked executed"),
        }
    }

    pub const fn apply_operator_not_executed(self) -> Result<Self, &'static str> {
        if self.closed {
            return Err("cannot resolve closed work");
        }
        if matches!(self.payment, PaymentOutcome::Settled) {
            return Err("finalized payment settlement permanently forbids --not-executed");
        }
        if matches!(self.state, AttemptStateKind::QuarantinedUnpaidSuccess) {
            return Err("unpaid 2xx quarantine permanently forbids --not-executed");
        }
        if !matches!(self.payment, PaymentOutcome::ExpiredUnsettled) {
            return Err(
                "must prove finalized payment expiry via resolve --lookup before --not-executed",
            );
        }
        match self.state {
            AttemptStateKind::PaymentExpiredUnexecuted => Ok(Self {
                state: AttemptStateKind::NotExecuted,
                payment: PaymentOutcome::ExpiredUnsettled,
                fulfillment: FulfillmentOutcome::NotExecuted,
                closed: false,
            }),
            AttemptStateKind::NotExecuted => Ok(self),
            AttemptStateKind::HttpSuccessValidated | AttemptStateKind::ExecutionConfirmed => {
                Ok(Self {
                    state: AttemptStateKind::Disputed,
                    payment: self.payment,
                    fulfillment: FulfillmentOutcome::NotExecuted,
                    closed: false,
                })
            }
            _ => Err("attempt state does not permit --not-executed"),
        }
    }

    pub const fn can_replace(self) -> Result<(), &'static str> {
        if self.closed {
            return Err("closed work cannot be replaced");
        }
        if matches!(self.payment, PaymentOutcome::Settled) {
            return Err("finalized payment settlement permanently forbids replacement");
        }
        if matches!(self.state, AttemptStateKind::QuarantinedUnpaidSuccess) {
            return Err("unpaid 2xx quarantine permanently forbids replacement");
        }
        if matches!(self.state, AttemptStateKind::NotExecuted)
            && matches!(self.payment, PaymentOutcome::ExpiredUnsettled)
            && matches!(self.fulfillment, FulfillmentOutcome::NotExecuted)
        {
            Ok(())
        } else {
            Err(
                "replacement requires payment_outcome=expired_unsettled and fulfillment_outcome=not_executed",
            )
        }
    }

    pub const fn can_close(self) -> Result<(), &'static str> {
        if self.closed {
            return Err("work is already closed");
        }
        match self.state {
            AttemptStateKind::AbortedLocal
            | AttemptStateKind::OutcomeUnknown
            | AttemptStateKind::PaymentSettledUnfulfilled
            | AttemptStateKind::PaymentExpiredUnexecuted
            | AttemptStateKind::NotExecuted
            | AttemptStateKind::QuarantinedUnpaidSuccess
            | AttemptStateKind::Disputed => Ok(()),
            AttemptStateKind::Admitted | AttemptStateKind::ProbeSent => {
                Err("cannot close active in-flight attempt")
            }
            AttemptStateKind::HttpSuccessValidated | AttemptStateKind::ExecutionConfirmed => {
                Err("cannot close fulfilled work")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkSummary {
    pub is_closed: bool,
    pub is_tombstoned: bool,
    pub total_attempts: u32,
    pub current_rev_local_aborts: u32,
    pub revision_count: u32,
    pub max_attempts_per_work: u32,
    pub max_revisions_per_work: u32,
    pub max_local_aborts_per_revision: u32,
    pub has_in_flight: bool,
    pub has_disputed: bool,
    pub has_quarantined: bool,
    pub has_settled_unfulfilled: bool,
    pub has_expired_unexecuted: bool,
    pub has_outcome_unknown: bool,
    pub has_execution_confirmed: bool,
    pub has_http_success: bool,
    pub current_rev_has_not_executed: bool,
    pub current_rev_has_local_abort: bool,
}

pub const fn empty_work_summary(
    is_closed: bool,
    revision_count: u32,
    max_attempts_per_work: u32,
    max_revisions_per_work: u32,
    max_local_aborts_per_revision: u32,
) -> WorkSummary {
    WorkSummary {
        is_closed,
        is_tombstoned: false,
        total_attempts: 0,
        current_rev_local_aborts: 0,
        revision_count,
        max_attempts_per_work,
        max_revisions_per_work,
        max_local_aborts_per_revision,
        has_in_flight: false,
        has_disputed: false,
        has_quarantined: false,
        has_settled_unfulfilled: false,
        has_expired_unexecuted: false,
        has_outcome_unknown: false,
        has_execution_confirmed: false,
        has_http_success: false,
        current_rev_has_not_executed: false,
        current_rev_has_local_abort: false,
    }
}

pub const fn fold_attempt_into_summary(
    mut s: WorkSummary,
    current_revision: u32,
    attempt_revision: u32,
    kind: AttemptStateKind,
) -> WorkSummary {
    s.total_attempts = s.total_attempts.saturating_add(1);
    match kind {
        AttemptStateKind::ProbeSent | AttemptStateKind::Admitted => s.has_in_flight = true,
        AttemptStateKind::Disputed => s.has_disputed = true,
        AttemptStateKind::QuarantinedUnpaidSuccess => s.has_quarantined = true,
        AttemptStateKind::PaymentSettledUnfulfilled => s.has_settled_unfulfilled = true,
        AttemptStateKind::PaymentExpiredUnexecuted => s.has_expired_unexecuted = true,
        AttemptStateKind::OutcomeUnknown => s.has_outcome_unknown = true,
        AttemptStateKind::ExecutionConfirmed => s.has_execution_confirmed = true,
        AttemptStateKind::HttpSuccessValidated => s.has_http_success = true,
        AttemptStateKind::NotExecuted => {
            if attempt_revision == current_revision {
                s.current_rev_has_not_executed = true;
            }
        }
        AttemptStateKind::AbortedLocal => {
            if attempt_revision == current_revision {
                s.current_rev_has_local_abort = true;
                s.current_rev_local_aborts = s.current_rev_local_aborts.saturating_add(1);
            }
        }
    }
    s
}

pub const fn derive_work_disposition(s: WorkSummary) -> WorkDisposition {
    if s.has_in_flight {
        return WorkDisposition::InFlight;
    }
    if s.has_disputed {
        return WorkDisposition::Disputed;
    }
    if s.is_closed {
        if !s.has_settled_unfulfilled
            && !s.has_quarantined
            && !s.has_outcome_unknown
            && !s.has_expired_unexecuted
            && !s.has_execution_confirmed
            && !s.has_http_success
            && (s.current_rev_has_not_executed || s.current_rev_has_local_abort)
        {
            return WorkDisposition::NotExecutedClosed;
        }
        return WorkDisposition::Closed;
    }
    if s.has_settled_unfulfilled {
        return WorkDisposition::PaymentSettledUnfulfilled;
    }
    if s.has_execution_confirmed {
        return WorkDisposition::ExecutionConfirmed;
    }
    if s.has_http_success {
        return WorkDisposition::HttpSuccessValidated;
    }
    if s.has_quarantined {
        return WorkDisposition::QuarantinedUnpaidSuccess;
    }
    if s.has_expired_unexecuted {
        return WorkDisposition::PaymentExpiredUnexecuted;
    }
    if s.has_outcome_unknown {
        return WorkDisposition::OutcomeUnknown;
    }
    if s.current_rev_has_not_executed {
        if s.total_attempts >= s.max_attempts_per_work
            || s.revision_count >= s.max_revisions_per_work
        {
            return WorkDisposition::BlockedCapacity;
        }
        return WorkDisposition::ReplacementRequired;
    }
    if s.current_rev_has_local_abort {
        if s.current_rev_local_aborts >= s.max_local_aborts_per_revision {
            return WorkDisposition::LocalAbortLimit;
        }
        if s.total_attempts >= s.max_attempts_per_work {
            return WorkDisposition::BlockedCapacity;
        }
        return WorkDisposition::Eligible;
    }
    WorkDisposition::Eligible
}

pub const fn derive_action_basis(s: WorkSummary) -> ActionBasis {
    if s.has_in_flight {
        return ActionBasis::Admitted;
    }
    if s.has_disputed {
        return ActionBasis::Unresolved;
    }
    if s.is_closed {
        return ActionBasis::Settled;
    }
    if s.has_settled_unfulfilled {
        return ActionBasis::Unresolved;
    }
    if s.has_execution_confirmed || s.has_http_success {
        return ActionBasis::Settled;
    }
    if s.has_quarantined || s.has_expired_unexecuted || s.has_outcome_unknown {
        return ActionBasis::Unresolved;
    }
    if s.current_rev_has_not_executed {
        return ActionBasis::AfterNotExecuted;
    }
    if s.current_rev_has_local_abort {
        return ActionBasis::AfterLocalAbort;
    }
    ActionBasis::Settled
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthActionBucket {
    UnresolvedWorks,
    ReplacementRequired,
    BlockedWorks,
    InFlight,
    RetryableWorks,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkActionCounts {
    pub unresolved_works: u64,
    pub replacement_required: u64,
    pub blocked_works: u64,
    pub in_flight: u64,
    pub retryable_works: u64,
}

impl WorkActionCounts {
    pub fn record(&mut self, bucket: Option<HealthActionBucket>) {
        match bucket {
            Some(HealthActionBucket::UnresolvedWorks) => {
                self.unresolved_works = self.unresolved_works.saturating_add(1);
            }
            Some(HealthActionBucket::ReplacementRequired) => {
                self.replacement_required = self.replacement_required.saturating_add(1);
            }
            Some(HealthActionBucket::BlockedWorks) => {
                self.blocked_works = self.blocked_works.saturating_add(1);
            }
            Some(HealthActionBucket::InFlight) => {
                self.in_flight = self.in_flight.saturating_add(1);
            }
            Some(HealthActionBucket::RetryableWorks) => {
                self.retryable_works = self.retryable_works.saturating_add(1);
            }
            None => {}
        }
    }
}

pub const fn classify_health_action_bucket(
    basis: ActionBasis,
    current_revision: u32,
    attempt_count: u32,
    local_abort_count: u32,
    max_attempts_per_work: u32,
    max_revisions_per_work: u32,
    max_local_aborts_per_revision: u32,
) -> Option<HealthActionBucket> {
    let revision_count = current_revision.saturating_add(1);
    match basis {
        ActionBasis::Settled => None,
        ActionBasis::Admitted => Some(HealthActionBucket::InFlight),
        ActionBasis::Unresolved => Some(HealthActionBucket::UnresolvedWorks),
        ActionBasis::AfterNotExecuted => {
            if attempt_count >= max_attempts_per_work || revision_count >= max_revisions_per_work {
                Some(HealthActionBucket::BlockedWorks)
            } else {
                Some(HealthActionBucket::ReplacementRequired)
            }
        }
        ActionBasis::AfterLocalAbort => {
            if local_abort_count >= max_local_aborts_per_revision
                || attempt_count >= max_attempts_per_work
            {
                Some(HealthActionBucket::BlockedWorks)
            } else {
                Some(HealthActionBucket::RetryableWorks)
            }
        }
    }
}

pub fn checked_total_debit(amount: u64, fee_bound: u64) -> Result<u64, String> {
    let sum = amount
        .checked_add(fee_bound)
        .ok_or_else(|| "total spend overflow".to_owned())?;
    if sum > i64::MAX as u64 {
        return Err("total spend exceeds signed ledger range".into());
    }
    Ok(sum)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_payment() -> PaymentOutcome {
        match kani::any::<u8>() % 3 {
            0 => PaymentOutcome::Unknown,
            1 => PaymentOutcome::Settled,
            _ => PaymentOutcome::ExpiredUnsettled,
        }
    }

    fn any_fulfillment() -> FulfillmentOutcome {
        match kani::any::<u8>() % 3 {
            0 => FulfillmentOutcome::Unknown,
            1 => FulfillmentOutcome::Confirmed,
            _ => FulfillmentOutcome::NotExecuted,
        }
    }

    fn any_state_kind() -> AttemptStateKind {
        match kani::any::<u8>() % 11 {
            0 => AttemptStateKind::ProbeSent,
            1 => AttemptStateKind::Admitted,
            2 => AttemptStateKind::AbortedLocal,
            3 => AttemptStateKind::OutcomeUnknown,
            4 => AttemptStateKind::HttpSuccessValidated,
            5 => AttemptStateKind::PaymentSettledUnfulfilled,
            6 => AttemptStateKind::PaymentExpiredUnexecuted,
            7 => AttemptStateKind::ExecutionConfirmed,
            8 => AttemptStateKind::NotExecuted,
            9 => AttemptStateKind::QuarantinedUnpaidSuccess,
            _ => AttemptStateKind::Disputed,
        }
    }

    #[kani::proof]
    fn o01_o06_replacement_and_settlement_invariants() {
        let st = OrthogonalState {
            state: any_state_kind(),
            payment: any_payment(),
            fulfillment: any_fulfillment(),
            closed: kani::any(),
        };

        if matches!(st.payment, PaymentOutcome::Settled) {
            assert!(st.can_replace().is_err());
            assert!(st.apply_operator_not_executed().is_err());
        }

        if matches!(st.state, AttemptStateKind::QuarantinedUnpaidSuccess) {
            assert!(st.can_replace().is_err());
            assert!(st.apply_operator_not_executed().is_err());
            if !st.closed {
                assert!(st.can_close().is_ok());
                assert!(st.apply_operator_executed().is_ok());
            }
        }

        if st.can_replace().is_ok() {
            assert!(!st.closed);
            assert_eq!(st.payment, PaymentOutcome::ExpiredUnsettled);
            assert_eq!(st.fulfillment, FulfillmentOutcome::NotExecuted);
            assert_eq!(st.state, AttemptStateKind::NotExecuted);
        }

        if !matches!(st.payment, PaymentOutcome::ExpiredUnsettled) {
            assert!(st.apply_operator_not_executed().is_err());
        }

        if st.closed {
            assert!(st.can_replace().is_err());
            assert!(st.can_close().is_err());
            assert!(st.apply_operator_executed().is_err());
            assert!(st.apply_operator_not_executed().is_err());
        }

        kani::cover!(st.can_replace().is_ok());
        kani::cover!(matches!(
            st.state,
            AttemptStateKind::PaymentSettledUnfulfilled
        ));
        kani::cover!(matches!(
            st.state,
            AttemptStateKind::QuarantinedUnpaidSuccess
        ));
    }

    #[kani::proof]
    fn orphan_recovery_never_loses_uncertainty_or_quarantine() {
        let adm = OrthogonalState::new_admitted().apply_orphan_recovery();
        assert_eq!(adm.state, AttemptStateKind::OutcomeUnknown);
        assert!(adm.can_replace().is_err());

        let probe = OrthogonalState::new_probe_sent().apply_orphan_recovery();
        assert_eq!(probe.state, AttemptStateKind::QuarantinedUnpaidSuccess);
        assert!(probe.can_replace().is_err());
        assert!(probe.apply_operator_not_executed().is_err());
    }

    #[kani::proof]
    fn chain_reconciliation_transitions_are_sound_and_detect_contradictions() {
        let st = OrthogonalState {
            state: any_state_kind(),
            payment: any_payment(),
            fulfillment: any_fulfillment(),
            closed: kani::any(),
        };

        if let Ok(next_settled) = st.apply_chain_settled() {
            assert!(next_settled.can_replace().is_err());
            assert!(next_settled.apply_operator_not_executed().is_err());
            if matches!(st.payment, PaymentOutcome::ExpiredUnsettled)
                || matches!(st.fulfillment, FulfillmentOutcome::NotExecuted)
            {
                assert_eq!(next_settled.state, AttemptStateKind::Disputed);
            } else {
                assert_eq!(next_settled.payment, PaymentOutcome::Settled);
            }
        }

        if let Ok(next_exp) = st.apply_chain_expired_unsettled() {
            if matches!(st.payment, PaymentOutcome::Settled) {
                assert_eq!(next_exp.state, AttemptStateKind::Disputed);
            } else if matches!(st.fulfillment, FulfillmentOutcome::Unknown) {
                assert_eq!(next_exp.payment, PaymentOutcome::ExpiredUnsettled);
                assert!(next_exp.can_replace().is_err());
            }
        }
    }

    #[kani::proof]
    fn total_cost_addition_never_underestimates_quote_or_fee_bound() {
        let amount: u64 = kani::any();
        let fee_bound: u64 = kani::any();
        let max_amount: u64 = kani::any();
        match checked_total_debit(amount, fee_bound) {
            Ok(total) => {
                assert!(total <= i64::MAX as u64);
                assert!(total >= amount);
                assert!(total >= fee_bound);
                if total <= max_amount {
                    assert!(amount <= max_amount);
                    assert!(fee_bound <= max_amount);
                }
            }
            Err(_) => {
                assert!(u128::from(amount) + u128::from(fee_bound) > i64::MAX as u128);
            }
        }
        kani::cover!(checked_total_debit(amount, fee_bound).is_ok());
        kani::cover!(checked_total_debit(amount, fee_bound).is_err());
    }

    #[kani::proof]
    fn closeout_precedence_and_honesty_invariants() {
        let s = WorkSummary {
            is_closed: kani::any(),
            is_tombstoned: false,
            total_attempts: kani::any(),
            current_rev_local_aborts: kani::any(),
            revision_count: kani::any(),
            max_attempts_per_work: 8,
            max_revisions_per_work: 4,
            max_local_aborts_per_revision: 3,
            has_in_flight: kani::any(),
            has_disputed: kani::any(),
            has_quarantined: kani::any(),
            has_settled_unfulfilled: kani::any(),
            has_expired_unexecuted: kani::any(),
            has_outcome_unknown: kani::any(),
            has_execution_confirmed: kani::any(),
            has_http_success: kani::any(),
            current_rev_has_not_executed: kani::any(),
            current_rev_has_local_abort: kani::any(),
        };
        let d = derive_work_disposition(s);
        let b = derive_action_basis(s);

        if s.has_in_flight {
            assert_eq!(d, WorkDisposition::InFlight);
            assert_eq!(b, ActionBasis::Admitted);
        } else if s.has_disputed {
            assert_eq!(d, WorkDisposition::Disputed);
            assert_eq!(b, ActionBasis::Unresolved);
        } else if s.is_closed {
            assert_eq!(b, ActionBasis::Settled);
            if s.has_settled_unfulfilled
                || s.has_quarantined
                || s.has_outcome_unknown
                || s.has_expired_unexecuted
                || s.has_execution_confirmed
                || s.has_http_success
            {
                assert_eq!(d, WorkDisposition::Closed);
            } else if s.current_rev_has_not_executed || s.current_rev_has_local_abort {
                assert_eq!(d, WorkDisposition::NotExecutedClosed);
            } else {
                assert_eq!(d, WorkDisposition::Closed);
            }
        }
        kani::cover!(d == WorkDisposition::Closed && s.has_settled_unfulfilled);
        kani::cover!(d == WorkDisposition::Closed && s.has_quarantined);
        kani::cover!(d == WorkDisposition::NotExecutedClosed);
        kani::cover!(d == WorkDisposition::Disputed && s.is_closed);
    }

    #[kani::proof]
    fn health_action_bucket_matches_work_disposition() {
        let rev: u32 = kani::any();
        kani::assume(rev < 10);
        let s = WorkSummary {
            is_closed: kani::any(),
            is_tombstoned: false,
            total_attempts: kani::any(),
            current_rev_local_aborts: kani::any(),
            revision_count: rev + 1,
            max_attempts_per_work: 8,
            max_revisions_per_work: 4,
            max_local_aborts_per_revision: 3,
            has_in_flight: kani::any(),
            has_disputed: kani::any(),
            has_quarantined: kani::any(),
            has_settled_unfulfilled: kani::any(),
            has_expired_unexecuted: kani::any(),
            has_outcome_unknown: kani::any(),
            has_execution_confirmed: kani::any(),
            has_http_success: kani::any(),
            current_rev_has_not_executed: kani::any(),
            current_rev_has_local_abort: kani::any(),
        };
        let d = derive_work_disposition(s);
        let b = derive_action_basis(s);
        let bucket = classify_health_action_bucket(
            b,
            rev,
            s.total_attempts,
            s.current_rev_local_aborts,
            s.max_attempts_per_work,
            s.max_revisions_per_work,
            s.max_local_aborts_per_revision,
        );
        match d {
            WorkDisposition::InFlight => assert_eq!(bucket, Some(HealthActionBucket::InFlight)),
            WorkDisposition::Disputed
            | WorkDisposition::QuarantinedUnpaidSuccess
            | WorkDisposition::PaymentSettledUnfulfilled
            | WorkDisposition::PaymentExpiredUnexecuted
            | WorkDisposition::OutcomeUnknown => {
                assert_eq!(bucket, Some(HealthActionBucket::UnresolvedWorks));
            }
            WorkDisposition::ReplacementRequired => {
                assert_eq!(bucket, Some(HealthActionBucket::ReplacementRequired));
            }
            WorkDisposition::BlockedCapacity | WorkDisposition::LocalAbortLimit => {
                assert_eq!(bucket, Some(HealthActionBucket::BlockedWorks));
            }
            WorkDisposition::HttpSuccessValidated
            | WorkDisposition::ExecutionConfirmed
            | WorkDisposition::Closed
            | WorkDisposition::NotExecutedClosed => {
                assert_eq!(bucket, None);
            }
            WorkDisposition::Eligible => {
                if s.current_rev_has_local_abort {
                    assert_eq!(bucket, Some(HealthActionBucket::RetryableWorks));
                } else {
                    assert_eq!(bucket, None);
                }
            }
        }
        kani::cover!(bucket == Some(HealthActionBucket::ReplacementRequired));
        kani::cover!(bucket == Some(HealthActionBucket::BlockedWorks));
        kani::cover!(bucket == Some(HealthActionBucket::RetryableWorks));
    }
}
