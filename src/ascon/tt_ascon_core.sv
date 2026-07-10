/*
 * Copyright (c) 2026 hydrastro
 * SPDX-License-Identifier: Apache-2.0
 *
 * Ascon-AEAD128 core (NIST SP 800-232), minimum-area column-serial permutation.
 *
 * Fixed-message interface: 128-bit key, 128-bit nonce, one 16-byte plaintext
 * block, empty associated data -> 16-byte ciphertext + 128-bit tag. The
 * computation follows NIST SP 800-232 exactly (verified against the reference
 * model / official ascon-c KATs):
 *
 *   1. Load state IV || K || N (little-endian words), apply p12,
 *      then x3 ^= K0, x4 ^= K1 (initialization key addition).
 *   2. Domain separation after (empty) associated data: x4 ^= 0x80000000_00000000.
 *   3. Plaintext block: x0 ^= P0, x1 ^= P1; C = (x0,x1); apply p8.
 *      Padding block (message length == rate): x0 ^= 0x01. (No p8 after the
 *      last block.)
 *   4. Finalization: x2 ^= K0, x3 ^= K1; apply p12; T = (x3 ^ K0, x4 ^ K1).
 *
 * All bytes use the standard little-endian convention: byte 0 of key/nonce/
 * plaintext/ciphertext/tag maps to bits [7:0] of the corresponding 64-bit word.
 */
`default_nettype none

module tt_ascon_core (
    input  wire        clk,
    input  wire        rst_n,

    input  wire        strobe_i,
    input  wire [3:0]  cmd_i,
    input  wire [7:0]  data_i,

    output reg  [7:0]  data_o,
    output wire        ready_o,
    output reg         done_o,
    output reg         tag_ok_o,
    output wire        busy_o
);

  // Command opcodes (unchanged from the original interface).
  //   CMD_RESET      = f
  //   CMD_LOAD_KEY   = 1, send 16 bytes
  //   CMD_LOAD_NONCE = 2, send 16 bytes
  //   CMD_PT         = 4, send 16 bytes plaintext
  //   CMD_FINAL      = 6, starts AEAD computation
  //   CMD_READ       = 7, read 32 output bytes: CT[0..15], TAG[0..15]
  // Command opcodes used by this core. (0x0 = NOP/no-strobe; 0x3 AD and 0x5 CT
  // are reserved for the full-coverage extension and intentionally omitted here.)
  localparam [3:0]
    CMD_LOAD_KEY   = 4'h1,
    CMD_LOAD_NONCE = 4'h2,
    CMD_PT         = 4'h4,
    CMD_FINAL      = 4'h6,
    CMD_READ       = 4'h7,
    CMD_RESET      = 4'hf;

  localparam [4:0]
    S_IDLE       = 5'd0,
    S_INIT_START = 5'd1,
    S_INIT_WAIT  = 5'd2,
    S_INIT_KEY   = 5'd3,
    S_PT_BLOCK   = 5'd4,
    S_P8_START   = 5'd5,
    S_P8_WAIT    = 5'd6,
    S_PAD_BLOCK  = 5'd7,
    S_FINAL_KEY  = 5'd8,
    S_P12_START  = 5'd9,
    S_P12_WAIT   = 5'd10,
    S_TAG        = 5'd11,
    S_DONE       = 5'd12;

  reg [4:0] state_fsm_q;

  // State words: x0 = [63:0], x1 = [127:64], x2 = [191:128], x3 = [255:192],
  // x4 = [319:256]. Rate (128-bit) is (x0, x1) = state_q[127:0].
  reg [319:0] state_q;
  reg [127:0] key_q;      // little-endian: K0 = key_q[63:0], K1 = key_q[127:64]
  reg [127:0] nonce_q;    // little-endian: N0 = nonce_q[63:0], N1 = nonce_q[127:64]
  reg [127:0] pt_q;       // little-endian: P0 = pt_q[63:0],   P1 = pt_q[127:64]
  reg [127:0] ct_q;
  reg [127:0] tag_q;

  reg [4:0] key_idx_q;
  reg [4:0] nonce_idx_q;
  reg [4:0] pt_idx_q;
  reg [5:0] out_idx_q;

  reg perm_start_q;
  reg [3:0] perm_rounds_q;
  wire [319:0] perm_state_o;
  wire perm_busy;
  wire perm_done;

  wire core_busy = (state_fsm_q != S_IDLE) && (state_fsm_q != S_DONE);

  assign ready_o = !core_busy;
  assign busy_o  = core_busy | perm_busy;

  tt_ascon_perm u_perm (
    .clk      (clk),
    .rst_n    (rst_n),
    .start_i  (perm_start_q),
    .rounds_i (perm_rounds_q),
    .state_i  (state_q),
    .state_o  (perm_state_o),
    .busy_o   (perm_busy),
    .done_o   (perm_done)
  );

  // Little-endian byte store: byte 0 -> bits [7:0], byte 15 -> bits [127:120].
  function [127:0] store_byte_128;
    input [127:0] old_value;
    input [4:0]   index;
    input [7:0]   byte_value;
    reg   [127:0] tmp;
    begin
      tmp = old_value;
      tmp[8*index +: 8] = byte_value;
      store_byte_128 = tmp;
    end
  endfunction

  // Little-endian byte read: byte 0 <- bits [7:0].
  function [7:0] read_byte_128;
    input [127:0] value;
    input [4:0]   index;
    begin
      read_byte_128 = value[8*index +: 8];
    end
  endfunction

  // Initial 320-bit state = IV || K || N with little-endian word packing:
  //   x0 = IV, x1 = K0, x2 = K1, x3 = N0, x4 = N1.
  function [319:0] initial_state;
    input [127:0] key;
    input [127:0] nonce;
    begin
      initial_state = {
        nonce[127:64],          // x4 = N1
        nonce[ 63: 0],          // x3 = N0
        key  [127:64],          // x2 = K1
        key  [ 63: 0],          // x1 = K0
        64'h00001000808c0001    // x0 = IV
      };
    end
  endfunction

  wire [127:0] s_rate  = state_q[127:0];      // (x1, x0)
  wire [127:0] ct_next = s_rate ^ pt_q;       // (x1 ^ P1, x0 ^ P0)

  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      state_fsm_q   <= S_IDLE;
      state_q       <= 320'd0;
      key_q         <= 128'd0;
      nonce_q       <= 128'd0;
      pt_q          <= 128'd0;
      ct_q          <= 128'd0;
      tag_q         <= 128'd0;
      key_idx_q     <= 5'd0;
      nonce_idx_q   <= 5'd0;
      pt_idx_q      <= 5'd0;
      out_idx_q     <= 6'd0;
      perm_start_q  <= 1'b0;
      perm_rounds_q <= 4'd0;
      data_o        <= 8'd0;
      done_o        <= 1'b0;
      tag_ok_o      <= 1'b0;
    end else begin
      done_o       <= 1'b0;
      perm_start_q <= 1'b0;

      case (state_fsm_q)
        S_IDLE: begin
          if (strobe_i) begin
            case (cmd_i)
              CMD_RESET: begin
                state_q     <= 320'd0;
                key_q       <= 128'd0;
                nonce_q     <= 128'd0;
                pt_q        <= 128'd0;
                ct_q        <= 128'd0;
                tag_q       <= 128'd0;
                key_idx_q   <= 5'd0;
                nonce_idx_q <= 5'd0;
                pt_idx_q    <= 5'd0;
                out_idx_q   <= 6'd0;
                data_o      <= 8'd0;
                tag_ok_o    <= 1'b0;
                done_o      <= 1'b1;
              end

              CMD_LOAD_KEY: begin
                key_q <= store_byte_128(key_q, key_idx_q, data_i);
                if (key_idx_q != 5'd15) key_idx_q <= key_idx_q + 5'd1;
                done_o <= 1'b1;
              end

              CMD_LOAD_NONCE: begin
                nonce_q <= store_byte_128(nonce_q, nonce_idx_q, data_i);
                if (nonce_idx_q != 5'd15) nonce_idx_q <= nonce_idx_q + 5'd1;
                done_o <= 1'b1;
              end

              CMD_PT: begin
                pt_q <= store_byte_128(pt_q, pt_idx_q, data_i);
                if (pt_idx_q != 5'd15) pt_idx_q <= pt_idx_q + 5'd1;
                done_o <= 1'b1;
              end

              CMD_FINAL: begin
                state_q     <= initial_state(key_q, nonce_q);
                state_fsm_q <= S_INIT_START;
              end

              CMD_READ: begin
                if (out_idx_q < 6'd16) begin
                  data_o <= read_byte_128(ct_q, out_idx_q[4:0]);
                end else if (out_idx_q < 6'd32) begin
                  data_o <= read_byte_128(tag_q, out_idx_q[4:0] - 5'd16);
                end else begin
                  data_o <= 8'h00;
                end
                if (out_idx_q != 6'd32) out_idx_q <= out_idx_q + 6'd1;
                done_o <= 1'b1;
              end

              default: begin
                done_o <= 1'b1;
              end
            endcase
          end
        end

        // ---- Initialization: p12 over IV||K||N ----
        S_INIT_START: begin
          perm_rounds_q <= 4'd12;
          perm_start_q  <= 1'b1;
          state_fsm_q   <= S_INIT_WAIT;
        end

        S_INIT_WAIT: begin
          if (perm_done) begin
            state_q     <= perm_state_o;
            state_fsm_q <= S_INIT_KEY;
          end
        end

        // Initialization key addition (x3 ^= K0, x4 ^= K1) and, since the
        // associated data is empty, the domain-separation bit (x4 ^= 1<<127
        // in state terms, i.e. the MSB of word x4).
        S_INIT_KEY: begin
          state_q[255:192] <= state_q[255:192] ^ key_q[ 63:  0];                  // x3 ^= K0
          state_q[319:256] <= state_q[319:256] ^ key_q[127: 64]
                              ^ 64'h8000000000000000;                             // x4 ^= K1, domain sep
          state_fsm_q <= S_PT_BLOCK;
        end

        // ---- Plaintext block: absorb, emit ciphertext ----
        S_PT_BLOCK: begin
          ct_q           <= ct_next;      // C0 = x0 ^ P0, C1 = x1 ^ P1
          state_q[127:0] <= ct_next;      // rate becomes the ciphertext
          state_fsm_q    <= S_P8_START;
        end

        S_P8_START: begin
          perm_rounds_q <= 4'd8;
          perm_start_q  <= 1'b1;
          state_fsm_q   <= S_P8_WAIT;
        end

        S_P8_WAIT: begin
          if (perm_done) begin
            state_q     <= perm_state_o;
            state_fsm_q <= S_PAD_BLOCK;
          end
        end

        // Padding block for a rate-aligned message: x0 ^= 0x01. No permutation
        // follows the final block.
        S_PAD_BLOCK: begin
          state_q[63:0] <= state_q[63:0] ^ 64'h0000000000000001;
          state_fsm_q   <= S_FINAL_KEY;
        end

        // ---- Finalization: key addition into x2, x3, then p12 ----
        S_FINAL_KEY: begin
          state_q[191:128] <= state_q[191:128] ^ key_q[ 63:  0];   // x2 ^= K0
          state_q[255:192] <= state_q[255:192] ^ key_q[127: 64];   // x3 ^= K1
          state_fsm_q <= S_P12_START;
        end

        S_P12_START: begin
          perm_rounds_q <= 4'd12;
          perm_start_q  <= 1'b1;
          state_fsm_q   <= S_P12_WAIT;
        end

        S_P12_WAIT: begin
          if (perm_done) begin
            state_q     <= perm_state_o;
            state_fsm_q <= S_TAG;
          end
        end

        // Tag = (x3 ^ K0) || (x4 ^ K1), little-endian into the output register.
        S_TAG: begin
          tag_q <= {
            state_q[319:256] ^ key_q[127: 64],   // high 64 bits: T1 = x4 ^ K1
            state_q[255:192] ^ key_q[ 63:  0]    // low  64 bits: T0 = x3 ^ K0
          };
          tag_ok_o    <= 1'b1;
          out_idx_q   <= 6'd0;
          state_fsm_q <= S_DONE;
        end

        S_DONE: begin
          done_o      <= 1'b1;
          state_fsm_q <= S_IDLE;
        end

        default: begin
          state_fsm_q <= S_IDLE;
        end
      endcase
    end
  end

endmodule

`default_nettype wire
