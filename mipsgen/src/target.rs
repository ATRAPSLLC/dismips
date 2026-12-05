//! What the generator knows about the MIPS target beyond TableGen's output:
//! facts that live in LLVM's hand-written `MipsDisassembler.cpp`.

/// The opcodes the hand-written custom decoders set with `MI.setOpcode`,
/// whatever opcode the table named (the R6 POP-group splitters, and
/// `DecodeDEXT`/`DecodeDINS`, which always produce `DEXT`/`DINS`).
pub const CUSTOM_DECODER_OPCODES: &[&str] = &[
    "BEQC",
    "BEQC_MMR6",
    "BEQZALC",
    "BEQZALC_MMR6",
    "BGEC",
    "BGEC_MMR6",
    "BGEUC",
    "BGEUC_MMR6",
    "BGEZALC",
    "BGEZALC_MMR6",
    "BGEZC",
    "BGEZC_MMR6",
    "BGTZ",
    "BGTZALC",
    "BGTZALC_MMR6",
    "BGTZC",
    "BGTZC_MMR6",
    "BLEZALC",
    "BLEZALC_MMR6",
    "BLEZC",
    "BLEZC_MMR6",
    "BLTC",
    "BLTC_MMR6",
    "BLTUC",
    "BLTUC_MMR6",
    "BLTZALC",
    "BLTZALC_MMR6",
    "BLTZC",
    "BLTZC_MMR6",
    "BNEC",
    "BNEC_MMR6",
    "BNEZALC",
    "BNEZALC_MMR6",
    "BNVC",
    "BNVC_MMR6",
    "BOVC",
    "BOVC_MMR6",
    "DEXT",
    "DINS",
];

/// The custom decoders that always replace the opcode their table named, so
/// that opcode is never the result of a decode.
pub const REWRITING_DECODERS: &[&str] = &[
    "DecodeAddiGroupBranch",
    "DecodeBgtzGroupBranch",
    "DecodeBgtzGroupBranchMMR6",
    "DecodeBgtzlGroupBranch",
    "DecodeBlezGroupBranch",
    "DecodeBlezGroupBranchMMR6",
    "DecodeBlezlGroupBranch",
    "DecodeDEXT",
    "DecodeDINS",
    "DecodeDaddiGroupBranch",
    "DecodePOP35GroupBranchMMR6",
    "DecodePOP37GroupBranchMMR6",
    "DecodePOP65GroupBranchMMR6",
    "DecodePOP75GroupBranchMMR6",
];

/// The tables `MipsDisassembler::getInstruction` consults, in the order it
/// consults them, then the supplement's (`gen/supplement.json`), which the
/// decoder tries before LLVM's. Tables the emitter generates but
/// `getInstruction` never calls (`16` and `32` of the empty namespace,
/// `MipsDSP32`, `MicroMipsDSP32`, the `_Ambiguous` and `_BranchZero`
/// tables) decode nothing.
pub const CHAIN: &[&str] = &[
    "MicroMipsR616",
    "MicroMips16",
    "MicroMipsR632",
    "MicroMips32",
    "MicroMipsFP6432",
    "COP3_32",
    "Mips32r6_64r6_GP6432",
    "Mips32r6_64r6_PTR6432",
    "Mips32r6_64r632",
    "Mips32_64_PTR6432",
    "CnMips32",
    "CnMipsP32",
    "Mips6432",
    "MipsFP6432",
    "Mips32",
    "Supplement32",
    "SupplementMicroMips32",
];

/// The C++ decoder templates and their template parameters' defaults, in
/// parameter order; an empty default is a parameter without one.
pub const TEMPLATE_DEFAULTS: &[(&str, &[&str])] = &[
    ("DecodeSImmWithOffsetAndScale", &["", "0", "1"]),
    ("DecodeUImmWithOffsetAndScale", &["", "", ""]),
    ("DecodeUImmWithOffset", &["", ""]),
];

/// The opcodes the hand-written custom decoders compare `MI.getOpcode()`
/// against. The `llvm` constants module carries each, whether or not a
/// chain table names it, so the port reads like the C++.
pub const CUSTOM_DECODER_REFERENCES: &[&str] = &[
    "DEXT",
    "DEXTM",
    "DEXTU",
    "DINS",
    "DINSM",
    "DINSU",
    "LBU16_MM",
    "LD_B",
    "LD_D",
    "LD_H",
    "LD_W",
    "LHU16_MM",
    "LW16_MM",
    "LWM16_MMR6",
    "LWM32_MM",
    "LWP_MM",
    "SB16_MM",
    "SB16_MMR6",
    "SC",
    "SC64",
    "SCD",
    "SCD_R6",
    "SCE",
    "SCE_MM",
    "SC_MM",
    "SC_MMR6",
    "SC_R6",
    "SH16_MM",
    "SH16_MMR6",
    "ST_B",
    "ST_D",
    "ST_H",
    "ST_W",
    "SW16_MM",
    "SW16_MMR6",
    "SWM16_MMR6",
    "SWM32_MM",
    "SWP_MM",
];
