// PQForge accelerator CSR/mailbox register stub.
//
// Implements the CSR window (4 KiB at accelerator offset 0x0000) of the
// register contract in pqforge_hal/register_schema.toml. Every schema-defined
// CSR register is decoded at its exact byte offset. The bus is a simple
// 32-bit, word-aligned MMIO slave with one-cycle read latency.
//
// Local bring-up extension (NOT yet in register_schema.toml):
//   0x0F8 CAPABILITIES  read-only capability bits (see CAP_* below).
//
// This is a register stub, not an accelerator: it contains no datapath, no
// key storage and no cryptographic logic. No silicon, timing or side-channel
// property is claimed.

module pqforge_csr #(
    parameter logic [15:0] HARDWARE_ID = 16'h5046,
    parameter logic [15:0] ABI_VERSION = 16'h0001,
    parameter bit PRODUCTION_LOCKED = 1'b1
) (
    input  logic        clk,
    input  logic        rst_n,

    // MMIO slave: byte address inside the 4 KiB CSR window.
    input  logic        mmio_valid,
    input  logic        mmio_write,
    input  logic [11:0] mmio_addr,
    input  logic [31:0] mmio_wdata,
    output logic        mmio_ready,
    output logic        mmio_rvalid,
    output logic [31:0] mmio_rdata,

    // Accelerator-side status.
    input  logic        acc_ready,
    input  logic        acc_busy,
    input  logic        acc_done,
    input  logic        acc_fault,
    input  logic        key_vault_locked,
    input  logic [5:0]  tamper_sources,

    // Side effects consumed by the rest of the accelerator.
    output logic        zeroize_strobe,
    output logic [31:0] h2d_head_doorbell,
    output logic [31:0] h2d_tail_doorbell,
    output logic [31:0] watchdog_kick
);

    // ---------------------------------------------------------------------
    // Register map (CSR window, byte offsets).
    // ---------------------------------------------------------------------
    localparam logic [11:0] ADDR_CTRL             = 12'h000;
    localparam logic [11:0] ADDR_STATUS           = 12'h004;
    localparam logic [11:0] ADDR_IRQ              = 12'h008;
    localparam logic [11:0] ADDR_IRQ_ENABLE       = 12'h00C;
    localparam logic [11:0] ADDR_COMMAND          = 12'h010;
    localparam logic [11:0] ADDR_ERROR            = 12'h014;
    localparam logic [11:0] ADDR_SEQUENCE         = 12'h018;
    localparam logic [11:0] ADDR_DESCRIPTOR_ADDR  = 12'h01C;
    localparam logic [11:0] ADDR_COMPLETION_ADDR  = 12'h020;
    localparam logic [11:0] ADDR_TAMPER_STATUS    = 12'h024;
    localparam logic [11:0] ADDR_ZEROIZE_TRIGGER  = 12'h028;
    localparam logic [11:0] ADDR_WATCHDOG_KICK    = 12'h02C;
    localparam logic [11:0] ADDR_FAULT_INJECT     = 12'h030;
    localparam logic [11:0] ADDR_H2D_HEAD         = 12'h034;
    localparam logic [11:0] ADDR_H2D_TAIL         = 12'h038;
    localparam logic [11:0] ADDR_CAPABILITIES     = 12'h0F8;
    localparam logic [11:0] ADDR_VERSION          = 12'h0FC;

    // CSR_CTRL bit positions (register_schema.toml).
    localparam int CTRL_START      = 0;
    localparam int CTRL_RESET      = 1;
    localparam int CTRL_IRQ_ENABLE = 2;
    localparam int CTRL_ZEROIZE    = 3;

    // Capability bits returned at ADDR_CAPABILITIES. Mailbox and D2H-ring
    // bits are intentionally absent: this stub only implements the CSR
    // window.
    localparam int CAP_CSR      = 0;
    localparam int CAP_H2D_RING = 1;
    localparam int CAP_ZEROIZE  = 2;
    localparam int CAP_TAMPER   = 3;
    localparam int CAP_WATCHDOG = 4;
    localparam logic [31:0] CAPABILITIES =
        (32'h1 << CAP_CSR) | (32'h1 << CAP_H2D_RING) | (32'h1 << CAP_ZEROIZE) |
        (32'h1 << CAP_TAMPER) | (32'h1 << CAP_WATCHDOG);

    // Policy constants (register_schema.toml).
    localparam logic [31:0] ZEROIZE_TRIGGER_MAGIC    = 32'hDEAD_55AA;
    localparam logic [31:0] FAULT_INJECT_UNLOCK_MAGIC = 32'h4649_554C;
    localparam logic [31:0] WATCHDOG_KICK_SEQ0       = 32'h5A5A_A5A5;
    localparam logic [31:0] WATCHDOG_KICK_SEQ1       = 32'hA5A5_5A5A;
    localparam logic [5:0]  TAMPER_SOURCE_MASK       = 6'h3F;

    // ---------------------------------------------------------------------
    // Registers.
    // ---------------------------------------------------------------------
    logic [31:0] ctrl_q;
    logic [31:0] irq_q;
    logic [31:0] irq_enable_q;
    logic [31:0] command_q;
    logic [31:0] error_q;
    logic [31:0] sequence_q;
    logic [31:0] descriptor_addr_q;
    logic [31:0] completion_addr_q;
    logic [5:0]  tamper_q;
    logic [31:0] fault_inject_q;
    logic        fault_inject_armed_q;
    logic [31:0] h2d_head_q;
    logic [31:0] h2d_tail_q;
    logic [31:0] watchdog_kick_q;

    // ---------------------------------------------------------------------
    // Bus decode.
    // ---------------------------------------------------------------------
    assign mmio_ready = 1'b1;

    logic zeroize_write;
    logic reset_write;

    assign zeroize_write = mmio_valid && mmio_write &&
        (((mmio_addr == ADDR_ZEROIZE_TRIGGER) && (mmio_wdata == ZEROIZE_TRIGGER_MAGIC)) ||
         ((mmio_addr == ADDR_CTRL) && mmio_wdata[CTRL_ZEROIZE]));

    assign reset_write = mmio_valid && mmio_write &&
        (mmio_addr == ADDR_CTRL) && mmio_wdata[CTRL_RESET];

    assign h2d_head_doorbell = h2d_head_q;
    assign h2d_tail_doorbell = h2d_tail_q;
    assign watchdog_kick     = watchdog_kick_q;

    // ---------------------------------------------------------------------
    // Read data (combinational; qualified by mmio_rvalid).
    // ---------------------------------------------------------------------
    logic [31:0] status_value;
    logic [31:0] read_data;

    assign status_value = {
        27'h0,
        key_vault_locked,
        acc_fault,
        acc_done,
        acc_busy,
        acc_ready
    };

    always_comb begin
        read_data = 32'h0;
        case (mmio_addr)
            ADDR_CTRL:            read_data = ctrl_q;
            ADDR_STATUS:          read_data = status_value;
            ADDR_IRQ:             read_data = irq_q;
            ADDR_IRQ_ENABLE:      read_data = irq_enable_q;
            ADDR_COMMAND:         read_data = command_q;
            ADDR_ERROR:           read_data = error_q;
            ADDR_SEQUENCE:        read_data = sequence_q;
            ADDR_DESCRIPTOR_ADDR: read_data = descriptor_addr_q;
            ADDR_COMPLETION_ADDR: read_data = completion_addr_q;
            ADDR_TAMPER_STATUS:   read_data = {26'h0, tamper_q};
            ADDR_FAULT_INJECT:    read_data = fault_inject_q;
            ADDR_H2D_HEAD:        read_data = h2d_head_q;
            ADDR_H2D_TAIL:        read_data = h2d_tail_q;
            ADDR_CAPABILITIES:    read_data = CAPABILITIES;
            ADDR_VERSION:         read_data = {HARDWARE_ID, ABI_VERSION};
            // Write-only and unmapped offsets read as zero.
            default:              read_data = 32'h0;
        endcase
    end

    // ---------------------------------------------------------------------
    // Main register file.
    // ---------------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            ctrl_q              <= 32'h0;
            irq_q               <= 32'h0;
            irq_enable_q        <= 32'h0;
            command_q           <= 32'h0;
            error_q             <= 32'h0;
            sequence_q          <= 32'h0;
            descriptor_addr_q   <= 32'h0;
            completion_addr_q   <= 32'h0;
            fault_inject_q      <= 32'h0;
            fault_inject_armed_q <= 1'b0;
            h2d_head_q          <= 32'h0;
            h2d_tail_q          <= 32'h0;
            watchdog_kick_q     <= 32'h0;
            zeroize_strobe      <= 1'b0;
            mmio_rvalid         <= 1'b0;
            mmio_rdata          <= 32'h0;
        end else begin
            // Registered one-cycle strobe: asserted the cycle after the
            // accepted zeroize write.
            zeroize_strobe <= zeroize_write;

            // Default read response: one cycle, qualified by rvalid.
            mmio_rvalid <= mmio_valid && !mmio_write;
            mmio_rdata  <= read_data;

            if (zeroize_write) begin
                ctrl_q              <= 32'h0;
                irq_q               <= 32'h0;
                irq_enable_q        <= 32'h0;
                command_q           <= 32'h0;
                error_q             <= 32'h0;
                sequence_q          <= 32'h0;
                descriptor_addr_q   <= 32'h0;
                completion_addr_q   <= 32'h0;
                fault_inject_q      <= 32'h0;
                fault_inject_armed_q <= 1'b0;
                h2d_head_q          <= 32'h0;
                h2d_tail_q          <= 32'h0;
                watchdog_kick_q     <= 32'h0;
            end else if (reset_write) begin
                ctrl_q              <= 32'h0;
                irq_q               <= 32'h0;
                irq_enable_q        <= 32'h0;
                command_q           <= 32'h0;
                error_q             <= 32'h0;
                sequence_q          <= 32'h0;
                descriptor_addr_q   <= 32'h0;
                completion_addr_q   <= 32'h0;
                fault_inject_q      <= 32'h0;
                fault_inject_armed_q <= 1'b0;
                h2d_head_q          <= 32'h0;
                h2d_tail_q          <= 32'h0;
                watchdog_kick_q     <= 32'h0;
            end else if (mmio_valid && mmio_write) begin
                case (mmio_addr)
                    ADDR_CTRL: begin
                        // RESET and ZEROIZE are self-clearing strobes.
                        ctrl_q[CTRL_START]      <= mmio_wdata[CTRL_START];
                        ctrl_q[CTRL_IRQ_ENABLE] <= mmio_wdata[CTRL_IRQ_ENABLE];
                    end
                    ADDR_IRQ: begin
                        irq_q <= irq_q & ~mmio_wdata;
                    end
                    ADDR_IRQ_ENABLE: begin
                        irq_enable_q <= mmio_wdata;
                    end
                    ADDR_COMMAND: begin
                        command_q <= mmio_wdata;
                    end
                    ADDR_ERROR: begin
                        error_q <= mmio_wdata;
                    end
                    ADDR_SEQUENCE: begin
                        sequence_q <= mmio_wdata;
                    end
                    ADDR_DESCRIPTOR_ADDR: begin
                        descriptor_addr_q <= mmio_wdata;
                    end
                    ADDR_COMPLETION_ADDR: begin
                        completion_addr_q <= mmio_wdata;
                    end
                    ADDR_WATCHDOG_KICK: begin
                        // Only the documented alternating sequence is kept.
                        if ((mmio_wdata == WATCHDOG_KICK_SEQ0) ||
                            (mmio_wdata == WATCHDOG_KICK_SEQ1)) begin
                            watchdog_kick_q <= mmio_wdata;
                        end
                    end
                    ADDR_FAULT_INJECT: begin
                        if (!PRODUCTION_LOCKED) begin
                            if (mmio_wdata == FAULT_INJECT_UNLOCK_MAGIC) begin
                                fault_inject_armed_q <= 1'b1;
                            end else if (fault_inject_armed_q) begin
                                fault_inject_q <= mmio_wdata & 32'h1F;
                            end
                        end
                    end
                    ADDR_H2D_HEAD: begin
                        h2d_head_q <= mmio_wdata;
                    end
                    ADDR_H2D_TAIL: begin
                        h2d_tail_q <= mmio_wdata;
                    end
                    default: begin
                        // Read-only, write-only or unmapped: no state change.
                    end
                endcase
            end
        end
    end

    // ---------------------------------------------------------------------
    // Tamper latch: hardware sets sources, software clears with write-one.
    // A live source cannot be cleared.
    // ---------------------------------------------------------------------
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            tamper_q <= 6'h0;
        end else if (zeroize_write) begin
            tamper_q <= 6'h0;
        end else if (mmio_valid && mmio_write && (mmio_addr == ADDR_TAMPER_STATUS)) begin
            tamper_q <= ((tamper_q & ~mmio_wdata[5:0]) | tamper_sources) & TAMPER_SOURCE_MASK;
        end else begin
            tamper_q <= (tamper_q | tamper_sources) & TAMPER_SOURCE_MASK;
        end
    end

endmodule
