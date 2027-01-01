#![cfg(all(target_os = "linux", feature = "tpm2-tss-linux"))]

use std::str::FromStr;

use sirm_mls_client::anchor::{
    tpm2_linux::LinuxTpm2NvCounter, MonotonicCounter, NvCounterTransport,
};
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
    std::env::var("SIRM_TEST_TPM2_NV_AUTH")
        .expect("SIRM_TEST_TPM2_NV_AUTH must contain the simulator index auth")
        .into_bytes()
}

fn read_simulator_nv_name(index: u32) -> Vec<u8> {
    let tcti = TctiNameConf::from_environment_variable()
        .expect("TCTI must be configured for the TPM simulator");
    let mut context = Context::new(tcti).expect("connect to the TPM simulator");
    let tpm_index =
        NvIndexTpmHandle::new(index).expect("valid TPM NV index handle");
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

    // Refuse to attach when the profile's separately pinned NV Name is wrong.
    let mut wrong_name = expected_name.clone();
    wrong_name[wrong_name.len() - 1] ^= 0x01;
    assert!(LinuxTpm2NvCounter::connect_from_environment(
        index,
        &wrong_name,
        &index_auth,
    )
    .is_err());

    let transport =
        LinuxTpm2NvCounter::connect_from_environment(index, &expected_name, &index_auth)
            .expect("attach to the correctly pinned simulator counter");
    assert_eq!(transport.nv_index(), index);

    let mut counter = MonotonicCounter::new(transport);
    let before = counter.read().expect("read simulator counter");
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
        second_counter.read().expect("read from a second TSS context"),
        before + 1
    );

    // Keep the trait import intentional: this integration test exercises the
    // same interface consumed by the generic failure-resolution state machine.
    let _transport_contract: &dyn NvCounterTransport = &counter.into_transport();
}
