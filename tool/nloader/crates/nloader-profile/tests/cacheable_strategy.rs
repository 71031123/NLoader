use nloader_profile::{CacheableStrategy, ExecutionServices};

#[test]
fn legacy_execution_services_keep_native_strategy() {
    let services: ExecutionServices = toml::from_str("cacheable = 4096").unwrap();
    assert_eq!(services.cacheable_strategy, CacheableStrategy::Native);
    assert_eq!(services.cacheable, Some(4096));
}

#[test]
fn derived_strategy_round_trips_without_a_native_entry() {
    let services: ExecutionServices =
        toml::from_str("cacheable_strategy = 'z63_translate_mair_v1'").unwrap();
    assert_eq!(
        services.cacheable_strategy,
        CacheableStrategy::Z63TranslateMairV1
    );
    assert_eq!(services.cacheable, None);
    let encoded = toml::to_string(&services).unwrap();
    assert_eq!(
        toml::from_str::<ExecutionServices>(&encoded).unwrap(),
        services
    );
}

#[test]
fn unknown_strategy_is_rejected_instead_of_defaulting_to_native() {
    assert!(toml::from_str::<ExecutionServices>("cacheable_strategy = 'unsupported'").is_err());
}
