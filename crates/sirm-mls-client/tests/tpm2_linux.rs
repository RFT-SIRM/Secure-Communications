#![cfg(all(target_os = "linux", feature = "tpm2-tss-linux"))]

use std::str::FromStr;

use sirm_mls_client::anchor::{tpm2_linux::LinuxTpm2NvCounter, MonotonicCounter};
use tss_esapi::{
    handles::{NvIndexHandle, NvIndexTpmHandle, TpmHandle},
    tcti_ldr::TctiNameConf,
    Context,
};

fn test_index() -> u32 {
    let value = std::env::var("SIRM_TEST_TPM2_NV_INDEX")
        .expect("SIRM_TEST_TPM2_NV_INDEX must identify the provisioned simulator index");
    if let Some(hex) = value.strip_prefix("0x") {
        u32::from_str_radix(hex, 16).expect("valid hexadecimal TPM NV index")
    } else {
        u32::from_str(&value).expect("valid decimal TPM NV index")
    }
}

fn test_index_auth() -> Vec<u8> {
    let encoded = std::env::var("SIRM_TEST_TPM2_NV_AUTH")
        .expect("SIRM_TEST_TPM2_NV_AUTH must contain the simulator index auth");
    let hex = encoded
        .strip_prefix("hex:0x")
        .expect("simulator index auth must use tpm2-tools hex:0x encoding");
    assert_eq!(
        hex.len(),
        64,
        "simulator index auth must encode exactly 32 bytes"
    );
    assert!(
        hex.is_ascii(),
        "simulator index auth must be ASCII hexadecimal"
    );

    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII hexadecimal pair");
            u8::from_str_radix(pair, 16).expect("valid hexadecimal auth byte")
        })
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn read_simulator_nv_name(index: u32) -> Vec<u8> {
    let tcti = TctiNameConf::from_environment_variable()
        .expect("TCTI must be configured for the TPM simulator");
    let mut context = Context::new(tcti).expect("connect to the TPM simulator");
    let tpm_index = NvIndexTpmHandle::new(index).expect("valid TPM NV index handle");
    let object_handle = context
        .tr_from_tpm_public(TpmHandle::NvIndex(tpm_index))
        .expect("load the pre-provisioned NV index");
    let index_handle = NvIndexHandle::from(object_handle);
    let (_public, name) = context
        .nv_read_public(index_handle)
        .expect("read the pre-provisioned NV public area");
    name.value().to_vec()
}

#[test]
fn linux_tpm2_counter_transport_advances_a_provisioned_swtpm_counter() {
    let index = test_index();
    let index_auth = test_index_auth();
    let expected_name = read_simulator_nv_name(index);
    let actual_name_hex = hex_encode(&expected_name);
    println!("TPM2_NV_NAME_HEX={actual_name_hex}");

    if let Ok(pinned_name_hex) = std::env::var("SIRM_TEST_TPM2_EXPECTED_NAME_HEX") {
        assert_eq!(
            actual_name_hex, pinned_name_hex,
            "redefining the same NV index on one TPM must preserve its NV Name"
        );
    }

    // SHA-256 limits an NV index authValue to 32 bytes, even though
    // the generic TSS Auth wrapper can represent larger values.
    let oversized_auth = vec![b'A'; 33];
    let oversized_auth_result =
        LinuxTpm2NvCounter::connect_from_environment(index, &expected_name, &oversized_auth);
    assert!(oversized_auth_result.is_err());

    // Refuse to attach when the profile's separately pinned NV Name is wrong.
    let mut wrong_name = expected_name.clone();
    let last_name_byte = wrong_name.len() - 1;
    wrong_name[last_name_byte] ^= 0x01;
    assert!(
        LinuxTpm2NvCounter::connect_from_environment(index, &wrong_name, &index_auth,).is_err()
    );

    let transport =
        LinuxTpm2NvCounter::connect_from_environment(index, &expected_name, &index_auth)
            .expect("attach to the correctly pinned simulator counter");
    assert_eq!(transport.nv_index(), index);

    let mut counter = MonotonicCounter::new(transport);
    let before = counter.read().expect("read simulator counter");
    if let Ok(minimum) = std::env::var("SIRM_TEST_TPM2_MIN_GENERATION") {
        let minimum = minimum
            .parse::<u64>()
            .expect("SIRM_TEST_TPM2_MIN_GENERATION must be a u64");
        assert!(
            before > minimum,
            "a newly defined counter with the same Name must start above every previous value on this TPM"
        );
    }
    let receipt = counter
        .advance_exactly_one(before)
        .expect("advance exactly one counter generation");

    assert_eq!(receipt.generation, before + 1);
    let after = counter.read().expect("read counter after increment");
    assert_eq!(after, before + 1);

    // Reading through a second attachment confirms the state is in the TPM
    // NV area and not merely cached inside one ESAPI context.
    let second_transport =
        LinuxTpm2NvCounter::connect_from_environment(index, &expected_name, &index_auth)
            .expect("reattach to the same simulator counter");
    let mut second_counter = MonotonicCounter::new(second_transport);
    assert_eq!(
        second_counter
            .read()
            .expect("read from a second TSS context"),
        before + 1
    );
}
