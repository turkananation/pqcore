//! Backend registry selection tests.

use pqcore_hw_backend::backend::{Backend, BackendKind, HardwareRequired};

#[test]
fn software_backend_is_always_available() {
    let selected = Backend::select(BackendKind::Software);
    assert_eq!(selected.map(Backend::kind), Ok(BackendKind::Software));
}

#[test]
fn hardware_backends_never_fall_back() {
    for kind in [
        BackendKind::Verilator,
        BackendKind::Fpga,
        BackendKind::Silicon,
    ] {
        match Backend::select(kind) {
            Ok(backend) => assert_eq!(backend.kind(), kind),
            Err(error) => assert_eq!(error.kind(), kind),
        }
    }
}

#[test]
fn hardware_backends_return_the_typed_error() {
    for kind in [
        BackendKind::Verilator,
        BackendKind::Fpga,
        BackendKind::Silicon,
    ] {
        let error = Backend::select(kind).err();
        assert_eq!(error.map(HardwareRequired::kind), Some(kind));
    }
}

#[test]
fn software_is_compiled_and_has_a_stable_name() {
    assert!(BackendKind::Software.is_compiled());
    assert_eq!(BackendKind::Software.name(), "software");
    assert_eq!(
        BackendKind::ALL.map(BackendKind::name),
        ["software", "verilator", "fpga", "silicon"]
    );
}

#[test]
fn error_display_names_the_requested_backend() {
    let error = HardwareRequired::new(BackendKind::Fpga);
    assert_eq!(error.kind(), BackendKind::Fpga);
    let text = error.to_string();
    assert!(text.contains("fpga"));
}

#[cfg(feature = "verilator")]
#[test]
fn verilator_stub_reports_its_kind() {
    use pqcore_hw_backend::backend::stubs::verilator::VerilatorStub;

    assert_eq!(VerilatorStub::kind(), BackendKind::Verilator);
    assert_eq!(VerilatorStub::new(), VerilatorStub);
}

#[cfg(feature = "fpga")]
#[test]
fn fpga_stub_reports_its_kind() {
    use pqcore_hw_backend::backend::stubs::fpga::FpgaStub;

    assert_eq!(FpgaStub::kind(), BackendKind::Fpga);
    assert_eq!(FpgaStub::new(), FpgaStub);
}

#[cfg(feature = "silicon")]
#[test]
fn silicon_stub_reports_its_kind() {
    use pqcore_hw_backend::backend::stubs::silicon::SiliconStub;

    assert_eq!(SiliconStub::kind(), BackendKind::Silicon);
    assert_eq!(SiliconStub::new(), SiliconStub);
}
