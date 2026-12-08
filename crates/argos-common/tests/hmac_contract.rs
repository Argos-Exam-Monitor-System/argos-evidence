use argos_common::{
    Classification, EventHmacInput, EventSigner, GENESIS_HMAC, IntegrityError, canonical_message,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
struct Vector {
    chave_base64: String,
    casos: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    evento: EventHmacInput,
    hmac_anterior: String,
    mensagem_canonica: String,
    hmac: String,
}

fn vector() -> Result<Vector, serde_json::Error> {
    serde_json::from_str(include_str!("../../../docs/vetor-hmac.json"))
}

#[test]
fn reproduces_the_three_official_messages_and_hmacs_in_sequence() {
    let vector = vector().unwrap();
    let signer = EventSigner::from_base64(&vector.chave_base64).unwrap();
    assert_eq!(vector.casos.len(), 3);
    let mut previous = GENESIS_HMAC.to_owned();
    for (index, case) in vector.casos.iter().enumerate() {
        assert_eq!(case.evento.sequence, Some(index as i64 + 1));
        assert_eq!(case.hmac_anterior, previous);
        assert_eq!(
            canonical_message(&previous, &case.evento).unwrap(),
            case.mensagem_canonica
        );
        previous = signer.sign(&previous, &case.evento).unwrap();
        assert_eq!(previous, case.hmac);
    }
}

#[test]
fn protects_every_field_including_evidence_and_previous_hmac() {
    let vector = vector().unwrap();
    let case = &vector.casos[1];
    let signer = EventSigner::from_base64(&vector.chave_base64).unwrap();
    let original = serde_json::to_value(&case.evento).unwrap();
    let changes = [
        ("id", json!("00000000-0000-4000-8000-000000000001")),
        (
            "connection_id",
            json!("00000000-0000-4000-8000-000000000002"),
        ),
        ("sequence", json!(42)),
        ("occurred_at", json!("2026-12-03T13:05:04Z")),
        ("type", json!("process_ended")),
        ("classification", json!("record")),
        ("blacklist_item", json!("Outro item sintético")),
        ("blacklist_version", json!(99)),
        ("data", json!({"name":"changed.exe"})),
        ("evidence_id", json!("00000000-0000-4000-8000-000000000003")),
        ("evidence_sha256", json!("0".repeat(64))),
    ];
    for (field, value) in changes {
        let mut altered = original.clone();
        altered[field] = value;
        let altered: EventHmacInput = serde_json::from_value(altered).unwrap();
        assert_ne!(
            signer.sign(&case.hmac_anterior, &altered).unwrap(),
            case.hmac,
            "campo {field}"
        );
    }
    assert_ne!(signer.sign(GENESIS_HMAC, &case.evento).unwrap(), case.hmac);
}

#[test]
fn absent_fields_are_empty_and_empty_data_is_distinct_from_absent_data() {
    let absent = EventHmacInput::default();
    assert_eq!(
        canonical_message(GENESIS_HMAC, &absent).unwrap(),
        GENESIS_HMAC.to_owned() + &"\n".repeat(11)
    );
    let empty: EventHmacInput = serde_json::from_value(json!({"data":{}})).unwrap();
    assert_eq!(
        canonical_message(GENESIS_HMAC, &empty)
            .unwrap()
            .split('\n')
            .nth(9),
        Some("{}")
    );
    let null: EventHmacInput = serde_json::from_value(json!({"data":null})).unwrap();
    assert_eq!(
        canonical_message(GENESIS_HMAC, &null).unwrap(),
        canonical_message(GENESIS_HMAC, &absent).unwrap()
    );
}

#[test]
fn normalizes_uuid_utc_fraction_and_classification_like_java() {
    let event: EventHmacInput = serde_json::from_value(json!({
        "id":"1A2B3C4D-5E6F-4A7B-8C9D-0E1F2A3B4C01",
        "occurred_at":"2026-12-03T10:05:03.999999-03:00", "classification":"alert"
    }))
    .unwrap();
    let message = canonical_message(GENESIS_HMAC, &event).unwrap();
    let fields: Vec<_> = message.split('\n').collect();
    assert_eq!(fields[1], "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c01");
    assert_eq!(fields[4], "2026-12-03T13:05:03Z");
    assert_eq!(fields[6], "alert");
    assert_eq!(
        serde_json::to_string(&Classification::Record).unwrap(),
        "\"record\""
    );
    assert_eq!(
        serde_json::to_string(&Classification::Alert).unwrap(),
        "\"alert\""
    );
}

fn data_field(value: Value) -> Result<String, Box<dyn std::error::Error>> {
    let event: EventHmacInput = serde_json::from_value(json!({"data":value}))?;
    Ok(canonical_message(GENESIS_HMAC, &event)?
        .split('\n')
        .nth(9)
        .ok_or("Campo data ausente na mensagem canônica")?
        .to_owned())
}

#[test]
fn canonical_json_orders_nested_keys_and_uses_utf16_order() {
    assert_eq!(
        data_field(json!({"alpha":{"b":2,"a":1},"Zeta":[{"b":2,"a":1}]})).unwrap(),
        r#"{"Zeta":[{"a":1,"b":2}],"alpha":{"a":1,"b":2}}"#
    );
    assert_eq!(
        data_field(json!({"\u{fb33}":1,"😀":2,"€":3})).unwrap(),
        "{\"€\":3,\"😀\":2,\"דּ\":1}"
    );
}

#[test]
fn canonical_json_matches_java_ieee754_and_ecmascript_numbers() {
    assert_eq!(
        data_field(json!({"n":9_007_199_254_740_993_u64,"negative_zero":-0.0,
        "nested":[{"n":9_007_199_254_740_993_u64}],"large":1e30,"small":1e-27}))
        .unwrap(),
        r#"{"large":1e+30,"n":9007199254740992,"negative_zero":0,"nested":[{"n":9007199254740992}],"small":1e-27}"#
    );
}

#[test]
fn canonical_json_preserves_unicode_and_minimal_escapes() {
    assert_eq!(
        data_field(
            json!({"title":"Prova — Avaliação \"final\"\t📝\u{0008}\u{000c}\r\n\u{0001}\u{001f}\u{007f}\\/"})
        ).unwrap(),
        "{\"title\":\"Prova — Avaliação \\\"final\\\"\\t📝\\b\\f\\r\\n\\u0001\\u001f\u{007f}\\\\/\"}"
    );
}

#[test]
fn validates_previous_hmac_and_base64_without_echoing_key_material() {
    for invalid in ["", "not-base64!", "QUJD$", "===="] {
        let error = EventSigner::from_base64(invalid).unwrap_err();
        assert_eq!(error, IntegrityError::InvalidKey);
        if !invalid.is_empty() {
            assert!(!format!("{error:?} {error}").contains(invalid));
        }
    }
    let vector = vector().unwrap();
    let signer = EventSigner::from_base64(&vector.chave_base64).unwrap();
    let without_padding =
        EventSigner::from_base64(vector.chave_base64.trim_end_matches('=')).unwrap();
    let case = &vector.casos[0];
    assert_eq!(
        signer.sign(GENESIS_HMAC, &case.evento).unwrap(),
        without_padding.sign(GENESIS_HMAC, &case.evento).unwrap()
    );
    assert!(!format!("{signer:?}").contains(&vector.chave_base64));
    for invalid in ["", "0", &"A".repeat(64), &"g".repeat(64)] {
        assert_eq!(
            signer.sign(invalid, &case.evento).unwrap_err(),
            IntegrityError::InvalidPreviousHmac
        );
    }
}

#[test]
fn signing_does_not_carry_state_between_events_or_mutate_the_input() {
    let vector = vector().unwrap();
    let signer = EventSigner::from_base64(&vector.chave_base64).unwrap();
    let case = &vector.casos[1];
    let before = serde_json::to_value(&case.evento).unwrap();
    assert_eq!(
        signer.sign(&case.hmac_anterior, &case.evento).unwrap(),
        case.hmac
    );
    signer.sign(GENESIS_HMAC, &vector.casos[0].evento).unwrap();
    assert_eq!(
        signer.sign(&case.hmac_anterior, &case.evento).unwrap(),
        case.hmac
    );
    assert_eq!(serde_json::to_value(&case.evento).unwrap(), before);
}
