//! The routes of `/api/zones`: where the router mounts them, which paths they take, and what the
//! OpenAPI document says about them.

use axum::Router;
use axum::routing::{get, post, put};
use utoipa::OpenApi as _;

use crate::ApiState;

/// The paths of these routes, for the test that asserts the schema covers them.
pub(super) const PATHS: &[&str] = &[
    "/api/zones",
    "/api/zones/{id}",
    "/api/zones/{id}/check",
    "/api/zones/{id}/records",
    "/api/zones/{id}/records/import",
    "/api/zones/{id}/export",
    "/api/zones/{id}/signing",
    "/api/zones/{id}/signing/keys/import",
    "/api/zones/{id}/signing/rollover",
    "/api/zones/{id}/signing/rollover/finish",
    "/api/zones/{id}/signing/rollover/cancel",
    "/api/zones/{id}/signing/rollover/confirm",
    "/api/zones/{id}/import",
    "/api/zones/{id}/freeze",
    "/api/zones/{id}/thaw",
    "/api/zones/{id}/checkpoint",
    "/api/zones/{id}/convert",
    "/api/zones/{id}/convert/check",
    "/api/zones/{id}/refresh",
    "/api/zones/{id}/catalog/release",
];

/// Mounts the routes of `/api/zones` on the router.
pub(super) fn mount(router: Router<ApiState>) -> Router<ApiState> {
    router
        .route(
            "/zones",
            get(crate::zones::list).post(crate::zone_changes::create),
        )
        .route(
            "/zones/{id}",
            get(crate::zones::one)
                .patch(crate::zone_changes::patch)
                .delete(crate::zone_changes::delete),
        )
        .route("/zones/{id}/check", post(crate::dry_run::check_zone))
        .route(
            "/zones/{id}/records",
            get(crate::zones::records).post(crate::zone_records::change),
        )
        .route(
            "/zones/{id}/records/import",
            post(crate::zone_records::import::merge),
        )
        .route("/zones/{id}/export", get(crate::zones::export))
        .route(
            "/zones/{id}/signing",
            get(crate::zone_signing::show).put(crate::zone_signing::change::turn_on),
        )
        .route(
            "/zones/{id}/signing/rollover",
            post(crate::zone_signing::rollover::start),
        )
        .route(
            "/zones/{id}/signing/rollover/finish",
            post(crate::zone_signing::rollover::finish),
        )
        .route(
            "/zones/{id}/signing/rollover/cancel",
            post(crate::zone_signing::rollover::cancel),
        )
        .route(
            "/zones/{id}/signing/rollover/confirm",
            post(crate::zone_signing::rollover::confirm),
        )
        // One master file, which no other route takes.
        .route(
            "/zones/{id}/import",
            put(crate::zone_import::import)
                .layer(axum::extract::DefaultBodyLimit::max(crate::IMPORT_BODY)),
        )
        .route("/zones/{id}/freeze", post(crate::zone_freeze::freeze))
        .route("/zones/{id}/thaw", post(crate::zone_freeze::thaw))
        .route(
            "/zones/{id}/checkpoint",
            post(crate::zone_checkpoint::checkpoint),
        )
        .route("/zones/{id}/convert", post(crate::zone_convert::convert))
        .route(
            "/zones/{id}/convert/check",
            post(crate::zone_convert::check),
        )
        .route("/zones/{id}/refresh", post(crate::zone_refresh::refresh))
        .route(
            "/zones/{id}/catalog/release",
            post(crate::zone_consumer::release::release),
        )
}

/// What the document says about the routes of `/api/zones`, and about the types that only they
/// name. The document of the API takes it in whole.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        crate::zones::list,
        crate::zones::one,
        crate::zone_changes::create,
        crate::zone_changes::patch,
        crate::dry_run::check_zone,
        crate::zone_changes::delete,
        crate::zone_import::import,
        crate::zones::records,
        crate::zone_records::change,
        crate::zone_records::import::merge,
        crate::zones::export,
        crate::zone_signing::show,
        crate::zone_signing::change::turn_on,
        crate::zone_signing::import::import,
        crate::zone_signing::rollover::start,
        crate::zone_signing::rollover::finish,
        crate::zone_signing::rollover::cancel,
        crate::zone_signing::rollover::confirm,
        crate::zone_freeze::freeze,
        crate::zone_freeze::thaw,
        crate::zone_checkpoint::checkpoint,
        crate::zone_convert::convert,
        crate::zone_convert::check,
        crate::zone_refresh::refresh,
        crate::zone_consumer::release::release,
    ),
    components(schemas(
        crate::zones::ZoneRow,
        crate::zone_signing::ZoneSigning,
        crate::zone_signing::change::SigningAsked,
        crate::zone_signing::change::AskedAlgorithm,
        crate::zone_signing::change::AskedDenial,
        crate::zone_signing::change::SigningTurnedOn,
        crate::zone_signing::change::SigningKeyDone,
        crate::zone_signing::change::SigningKeyOutcome,
        crate::zone_signing::rollover::RolloverStartAsked,
        crate::zone_signing::rollover::AskedRole,
        crate::zone_signing::rollover::RolloverStartedRow,
        crate::zone_signing::rollover::StartedDsRow,
        crate::zone_signing::rollover::RolloverChoiceAsked,
        crate::zone_signing::rollover::RolloverConfirmAsked,
        crate::zone_signing::rollover::AskedFact,
        crate::zone_signing::rollover::RolloverSaidRow,
        crate::zone_signing::SigningState,
        crate::zone_signing::SigningStopCode,
        crate::zone_signing::KeyFaultCode,
        crate::zone_signing::SigningHoldRow,
        crate::zone_signing::ZoneKeyRow,
        crate::zone_signing::DsRow,
        crate::zone_signing::DsStateCode,
        crate::zone_signing::DsWaitRow,
        crate::zone_signing::DsWaitCode,
        crate::zone_signing::LastLookRow,
        crate::zone_signing::UnconfirmedRow,
        crate::zone_signing::ServerDoubtCode,
        crate::zone_signing::ServerOriginCode,
        crate::zone_signing::RolloverRow,
        crate::zone_signing::RolloverStageCode,
        crate::zone_signing::RolloverGoalCode,
        crate::zone_signing::RolloverNextCode,
        crate::zone_signing::RolloverActionCode,
        crate::zone_signing::RolloverLookCode,
        crate::zone_signing::RolloverWaitRow,
        crate::zone_signing::RolloverWaitCode,
        crate::zone_signing::RolloverMissingRow,
        crate::zone_signing::RolloverSideCode,
        crate::zone_signing::RolloverMissingCode,
        crate::zone_signing::RolloverFactRow,
        crate::zone_signing::RolloverFactCode,
        crate::zone_signing::ParentEditsRow,
        crate::zone_signing::ParentStepRow,
        crate::zone_signing::ParentActionCode,
        crate::zone_signing::SigningWarningRow,
        crate::zone_signing::SigningWarningCode,
        crate::zone_signing::RenewalRow,
        crate::zone_signing::RenewalFaultCode,
        crate::zone_changes::NewZone,
        crate::zone_convert::ConvertZone,
        crate::zone_convert::Converted,
        crate::zone_convert::ConvertChecked,
        crate::zone_freeze::Frozen,
        crate::zone_freeze::Thawed,
        crate::zone_freeze::ThawAsked,
        crate::zone_checkpoint::Checkpointed,
        crate::zone_checkpoint::CheckpointResult,
        crate::zone_checkpoint::CheckpointText,
        crate::zone_records::RecordProblem,
        crate::zone_records::RecordRefusal,
        crate::zone_records::RecordsChanged,
        crate::zone_records::import::RecordsImported,
        crate::zone_records::ChangeResult,
        crate::zone_records::LineOutcome,
        crate::zone_records::RecordList,
        crate::zone_records::RecordOutcomes,
        crate::zone_records::request::RecordChange,
        crate::zone_records::request::SetTtl,
        crate::zone_records::request::ReplaceItem,
        crate::zone_records::request::NoteItem,
        crate::zones::ZoneKind,
        crate::zones::ZoneEdits,
        crate::zones::WitnessStopCode,
        crate::zones::StubRow,
        crate::zones::StubKind,
        crate::zones::StubState,
        crate::zones::StubTimersRow,
        crate::zones::StubServerRow,
        crate::zone_secondary::SecondaryRow,
        crate::zone_secondary::ForwardRuleRow,
        crate::zone_secondary::CopyBoundsRow,
        crate::zone_secondary::CopyRow,
        crate::zone_secondary::CopyTimersRow,
        crate::zone_secondary::CopyLastTryRow,
        crate::zone_secondary::CopyTryOutcome,
        crate::zone_secondary::CopyTransfer,
        crate::zone_secondary::SecondaryState,
        crate::zone_local_root::LocalRootField,
        crate::zone_local_root::LocalRootBrief,
        crate::zone_local_root::LocalRootRow,
        crate::zone_local_root::LocalRootReason,
        crate::zone_local_root::LocalRootSources,
        crate::zone_local_root::LocalRootWithdrawn,
        crate::zones::ReplicationRow,
        crate::zones::NsTtlRow,
        crate::zones::TransferRow,
        crate::zones::TransferRuleRow,
        crate::zone_consumer::ProfileTransferRow,
        crate::zone_consumer::ProfileRuleRow,
        crate::zones::AnameRow,
        crate::zones::AnameState,
        crate::zones::RecordsPage,
        crate::zones::RecordLine,
        crate::zone_refresh::RefreshAsked,
        crate::zone_refresh::RefreshBody,
        crate::zones::LastTryRow,
        crate::zones::TryOutcome,
        crate::zone_consumer::ConsumerRow,
        crate::zone_consumer::ConsumerState,
        crate::zone_consumer::MemberSettingsRow,
        crate::zone_consumer::ProfileRow,
        crate::zone_consumer::ConsumerMemberRow,
        crate::zone_consumer::RefusedRow,
        crate::zone_consumer::HeldRow,
        crate::zone_consumer::LastSyncRow,
        crate::zone_consumer::MemberRow,
        crate::zone_consumer::release::ReleaseBody,
        crate::zone_consumer::release::Released,
        crate::zone_consumer::release::CatalogMoved,
    ))
)]
struct ZonesDoc;

/// Adds what `ZonesDoc` says to the document, before the modifiers that read its paths run.
pub struct AddZones;

impl utoipa::Modify for AddZones {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi.merge(ZonesDoc::openapi());
    }
}

#[cfg(test)]
#[path = "zones_tests.rs"]
mod tests;
