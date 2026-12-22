// Verilator MMIO testbench for the PQForge CSR stub.
//
// Exercises the register contract from pqforge_hal/register_schema.toml:
// reset values, ABI version and hardware ID, read/write registers, tamper
// write-one-to-clear, the zeroize magic strobe and ring doorbells.

#include <cstdint>
#include <cstdio>

#include "Vpqforge_csr.h"
#include "verilated.h"

namespace {

class Harness {
public:
    Vpqforge_csr dut;
    int checks = 0;
    int failures = 0;

    Harness() {
        dut.rst_n = 0;
        dut.mmio_valid = 0;
        dut.mmio_write = 0;
        dut.mmio_addr = 0;
        dut.mmio_wdata = 0;
        dut.acc_ready = 0;
        dut.acc_busy = 0;
        dut.acc_done = 0;
        dut.acc_fault = 0;
        dut.key_vault_locked = 0;
        dut.tamper_sources = 0;
        tick();
        tick();
        dut.rst_n = 1;
        tick();
    }

    void tick() {
        dut.clk = 0;
        dut.eval();
        dut.clk = 1;
        dut.eval();
        dut.clk = 0;
        dut.eval();
    }

    void check(const char* what, std::uint32_t actual, std::uint32_t expected) {
        ++checks;
        if (actual != expected) {
            ++failures;
            std::printf("FAIL %-40s got 0x%08x expected 0x%08x\n", what, actual, expected);
        }
    }

    void drive(std::uint32_t addr, bool write, std::uint32_t data) {
        dut.mmio_valid = 1;
        dut.mmio_write = write ? 1 : 0;
        dut.mmio_addr = static_cast<std::uint16_t>(addr);
        dut.mmio_wdata = data;
    }

    void idle() {
        dut.mmio_valid = 0;
        dut.mmio_write = 0;
        dut.mmio_addr = 0;
        dut.mmio_wdata = 0;
    }

    std::uint32_t read(std::uint32_t addr) {
        drive(addr, false, 0);
        tick();
        check("read rvalid", dut.mmio_rvalid, 1);
        const std::uint32_t value = dut.mmio_rdata;
        idle();
        tick();
        check("read rvalid drops", dut.mmio_rvalid, 0);
        return value;
    }

    void write(std::uint32_t addr, std::uint32_t data) {
        drive(addr, true, data);
        tick();
        idle();
        tick();
    }

    void set_acc(std::uint32_t ready, std::uint32_t busy, std::uint32_t done,
                 std::uint32_t fault, std::uint32_t locked) {
        dut.acc_ready = ready ? 1 : 0;
        dut.acc_busy = busy ? 1 : 0;
        dut.acc_done = done ? 1 : 0;
        dut.acc_fault = fault ? 1 : 0;
        dut.key_vault_locked = locked ? 1 : 0;
    }
};

// CSR window offsets (register_schema.toml).
constexpr std::uint32_t kCtrl = 0x000;
constexpr std::uint32_t kStatus = 0x004;
constexpr std::uint32_t kIrq = 0x008;
constexpr std::uint32_t kIrqEnable = 0x00C;
constexpr std::uint32_t kCommand = 0x010;
constexpr std::uint32_t kError = 0x014;
constexpr std::uint32_t kSequence = 0x018;
constexpr std::uint32_t kDescriptorAddr = 0x01C;
constexpr std::uint32_t kCompletionAddr = 0x020;
constexpr std::uint32_t kTamperStatus = 0x024;
constexpr std::uint32_t kZeroizeTrigger = 0x028;
constexpr std::uint32_t kFaultInject = 0x030;
constexpr std::uint32_t kH2dHead = 0x034;
constexpr std::uint32_t kH2dTail = 0x038;
constexpr std::uint32_t kCapabilities = 0x0F8;
constexpr std::uint32_t kVersion = 0x0FC;

constexpr std::uint32_t kZeroizeMagic = 0xDEAD55AA;
constexpr std::uint32_t kHardwareId = 0x5046;
constexpr std::uint32_t kAbiVersion = 1;

} // namespace

int main(int argc, char** argv) {
    Verilated::commandArgs(argc, argv);
    Harness h;

    // Reset values.
    h.set_acc(1, 0, 0, 0, 0);
    h.check("CTRL reset", h.read(kCtrl), 0);
    h.check("STATUS reset (READY)", h.read(kStatus), 0x1);
    h.check("IRQ reset", h.read(kIrq), 0);
    h.check("IRQ_ENABLE reset", h.read(kIrqEnable), 0);
    h.check("COMMAND reset", h.read(kCommand), 0);
    h.check("ERROR reset", h.read(kError), 0);
    h.check("SEQUENCE reset", h.read(kSequence), 0);
    h.check("DESCRIPTOR_ADDR reset", h.read(kDescriptorAddr), 0);
    h.check("COMPLETION_ADDR reset", h.read(kCompletionAddr), 0);
    h.check("TAMPER_STATUS reset", h.read(kTamperStatus), 0);
    h.check("H2D_HEAD reset", h.read(kH2dHead), 0);
    h.check("H2D_TAIL reset", h.read(kH2dTail), 0);
    h.check("unmapped read", h.read(0x040), 0);

    // ABI version and hardware ID from the read-only VERSION register.
    const std::uint32_t version = h.read(kVersion);
    h.check("VERSION hardware id", version >> 16, kHardwareId);
    h.check("VERSION abi", version & 0xFFFF, kAbiVersion);
    h.check("CAPABILITIES", h.read(kCapabilities), 0x1F);

    // VERSION is read-only.
    h.write(kVersion, 0xDEADBEEF);
    h.check("VERSION unchanged", h.read(kVersion), (kHardwareId << 16) | kAbiVersion);

    // Read/write registers.
    h.write(kCommand, 0x11223344);
    h.check("COMMAND readback", h.read(kCommand), 0x11223344);
    h.write(kError, 0x0000000A);
    h.check("ERROR readback", h.read(kError), 0x0000000A);
    h.write(kSequence, 7);
    h.check("SEQUENCE readback", h.read(kSequence), 7);
    h.write(kDescriptorAddr, 0x30000800);
    h.check("DESCRIPTOR_ADDR readback", h.read(kDescriptorAddr), 0x30000800);
    h.write(kCompletionAddr, 0x30001800);
    h.check("COMPLETION_ADDR readback", h.read(kCompletionAddr), 0x30001800);
    h.write(kIrqEnable, 0x5);
    h.check("IRQ_ENABLE readback", h.read(kIrqEnable), 0x5);

    // Ring doorbells: register readback and side-effect outputs.
    h.write(kH2dHead, 3);
    h.write(kH2dTail, 1);
    h.check("H2D_HEAD readback", h.read(kH2dHead), 3);
    h.check("H2D_TAIL readback", h.read(kH2dTail), 1);
    h.check("H2D_HEAD output", h.dut.h2d_head_doorbell, 3);
    h.check("H2D_TAIL output", h.dut.h2d_tail_doorbell, 1);

    // CTRL stores START and IRQ_ENABLE only.
    h.write(kCtrl, 0x5);
    h.check("CTRL START|IRQ_ENABLE", h.read(kCtrl), 0x5);

    // STATUS reflects accelerator inputs.
    h.set_acc(1, 1, 1, 1, 1);
    h.check("STATUS live bits", h.read(kStatus), 0x1F);
    h.set_acc(1, 0, 0, 0, 0);

    // Tamper latch: hardware sets, software clears with write-one.
    h.dut.tamper_sources = 0x2;
    h.tick();
    h.check("TAMPER set by source", h.read(kTamperStatus), 0x2);
    h.dut.tamper_sources = 0;
    h.write(kTamperStatus, 0x2);
    h.check("TAMPER cleared by w1c", h.read(kTamperStatus), 0);

    // Zeroize: a non-magic write is ignored.
    h.write(kCommand, 0xA5A5A5A5);
    h.drive(kZeroizeTrigger, true, 0x12345678);
    h.tick();
    h.check("non-magic zeroize strobe", h.dut.zeroize_strobe, 0);
    h.idle();
    h.tick();
    h.check("non-magic zeroize keeps COMMAND", h.read(kCommand), 0xA5A5A5A5);

    // Zeroize: the magic write pulses the strobe once and clears state.
    h.write(kSequence, 9);
    h.write(kH2dHead, 5);
    h.dut.tamper_sources = 0x4;
    h.tick();
    h.dut.tamper_sources = 0;
    h.drive(kZeroizeTrigger, true, kZeroizeMagic);
    h.tick();
    h.check("magic zeroize strobe", h.dut.zeroize_strobe, 1);
    h.idle();
    h.tick();
    h.check("zeroize strobe is one cycle", h.dut.zeroize_strobe, 0);
    h.check("zeroize clears COMMAND", h.read(kCommand), 0);
    h.check("zeroize clears SEQUENCE", h.read(kSequence), 0);
    h.check("zeroize clears H2D_HEAD", h.read(kH2dHead), 0);
    h.check("zeroize clears TAMPER", h.read(kTamperStatus), 0);

    // Zeroize can also be requested through CTRL.ZEROIZE (bit 3).
    h.write(kCommand, 0x55);
    h.drive(kCtrl, true, 0x8);
    h.tick();
    h.check("CTRL.ZEROIZE strobe", h.dut.zeroize_strobe, 1);
    h.idle();
    h.tick();
    h.check("CTRL.ZEROIZE clears COMMAND", h.read(kCommand), 0);

    // Fault injection is refused by default (production lock).
    h.write(kFaultInject, 0x4649554C);
    h.write(kFaultInject, 0x1F);
    h.check("fault inject locked", h.read(kFaultInject), 0);

    if (h.failures == 0) {
        std::printf("PASS: %d MMIO checks\n", h.checks);
        return 0;
    }
    std::printf("FAIL: %d of %d checks failed\n", h.failures, h.checks);
    return 1;
}
