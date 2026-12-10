use super::{LimitError, LimitResource, Rejection, RequestedLimits};

const MAXIMA: [(LimitResource, u64); 4] = [
    (LimitResource::Instructions, rdex::facts::PROBE_MAX_STEPS_CEILING),
    (LimitResource::WallMs, 120_000),
    (LimitResource::ApiCalls, 100_000),
    (LimitResource::HostPayloadBytes, rdex::facts::MAX_GUEST_COMMIT),
];

fn one(resource: LimitResource, value: u64) -> RequestedLimits {
    let mut request = RequestedLimits::default();
    *match resource {
        LimitResource::Instructions => &mut request.instructions,
        LimitResource::WallMs => &mut request.wall_ms,
        LimitResource::ApiCalls => &mut request.api_calls,
        LimitResource::HostPayloadBytes => &mut request.host_payload_bytes,
    } = Some(value);
    request
}

#[test]
fn omitted_values_keep_all_existing_command_line_defaults() {
    let allowed = RequestedLimits::default().validate().unwrap();
    assert_eq!(allowed.instructions(), 1_000_000);
    assert_eq!(allowed.wall_ms(), 5_000);
    assert_eq!(allowed.api_calls(), 1_024);
    assert_eq!(allowed.host_payload_bytes(), 512 * 1024 * 1024);
}

#[test]
fn legitimate_narrowing_and_exact_ceilings_are_preserved_not_clamped() {
    let narrowed = RequestedLimits {
        instructions: Some(11),
        wall_ms: Some(12),
        api_calls: Some(13),
        host_payload_bytes: Some(14),
    }
    .validate()
    .unwrap();
    assert_eq!(narrowed.instructions(), 11);
    assert_eq!(narrowed.wall_ms(), 12);
    assert_eq!(narrowed.api_calls(), 13);
    assert_eq!(narrowed.host_payload_bytes(), 14);

    let defaults = RequestedLimits::default().validate().unwrap();
    assert_eq!(defaults.instructions(), LimitResource::Instructions.default_value());
    assert_eq!(defaults.wall_ms(), LimitResource::WallMs.default_value());
    assert_eq!(defaults.api_calls(), LimitResource::ApiCalls.default_value());
    assert_eq!(defaults.host_payload_bytes(), LimitResource::HostPayloadBytes.default_value());
    for (resource, maximum) in MAXIMA {
        let at_ceiling = one(resource, maximum).validate().unwrap();
        let value = match resource {
            LimitResource::Instructions => at_ceiling.instructions(),
            LimitResource::WallMs => at_ceiling.wall_ms(),
            LimitResource::ApiCalls => at_ceiling.api_calls(),
            LimitResource::HostPayloadBytes => at_ceiling.host_payload_bytes(),
        };
        assert_eq!(value, maximum, "{resource}: the exact ceiling is kept, not clamped");
        assert!(one(resource, 1).validate().is_ok());
    }
}

#[test]
fn zero_and_over_ceiling_are_typed_for_every_resource() {
    for (resource, ceiling) in MAXIMA {
        assert_eq!(
            one(resource, 0).validate(),
            Err(LimitError { resource, requested: 0, ceiling, kind: Rejection::Zero }),
        );
        for requested in [ceiling + 1, u64::MAX] {
            assert_eq!(
                one(resource, requested).validate(),
                Err(LimitError { resource, requested, ceiling, kind: Rejection::AboveCeiling }),
            );
        }
    }
}

#[test]
fn invalid_dimension_does_not_issue_a_partial_budget() {
    let refused = RequestedLimits {
        instructions: Some(500),
        wall_ms: Some(120_001),
        api_calls: Some(0),
        host_payload_bytes: Some(1_000),
    }
    .validate()
    .unwrap_err();
    assert_eq!(refused.resource, LimitResource::WallMs);
    assert_eq!(refused.to_string(), "wall_ms: requested 120001 exceeds the host ceiling 120000");
}
