// The reference decoder: LLVM's own MIPS disassembler, through libLLVM.
//
// The -mattr list is normalized as llvm-mc does it.
//
// Usage:
//   oracle <triple> <cpu> <mattr> lines [options]          < hex, one per line
//   oracle <triple> <cpu> <mattr> range <first> <count> [options]
//
// `lines` reads lines of hex bytes in memory order (`27bdffe0`) and prints one
// canonical line for each. `range` decodes the 32-bit words first..first+count
// (as a big-endian byte stream for big-endian triples, little-endian
// otherwise) and prints one line per word. The canonical line is
//
//   <hex unit> <status> <size> <opcode> <operand>,...
//
// with status `ok` or `fail`, the opcode as LLVM names it (`-` on failure),
// and each operand as `r:<register name>` or `i:<immediate>`. The options:
//
//   text      append a tab and the printer's text: the instruction line
//             without its leading tab, with `\t`, `\n` and `\\` escaped, and
//             without the `.set` lines LLVM wraps `rdhwr` in
//   hex       setPrintImmHex(true)
//   addr      setPrintBranchImmAsAddress(true)
//   noalias   MipsInstPrinter::printInstruction instead of printInst (no
//             aliases; LLVM itself has no switch for this)
//   at=<n>    the address the instruction is printed at (default 0)
//
// An instruction with fewer MC operands than its descriptor has untied ones,
// which LLVM's printer cannot print, has the text `!unprintable`.

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/MC/MCAsmInfo.h"
#include "llvm/MC/MCContext.h"
#include "llvm/MC/MCDisassembler/MCDisassembler.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstPrinter.h"
#include "llvm/MC/MCInstrDesc.h"
#include "llvm/MC/MCInstrInfo.h"
#include "llvm/MC/MCRegisterInfo.h"
#include "llvm/MC/MCSubtargetInfo.h"
#include "llvm/MC/MCTargetOptions.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/TargetParser/SubtargetFeature.h"
#include "llvm/TargetParser/Triple.h"

// From llvm/lib/Target/Mips/MCTargetDesc of the pinned checkout.
#include "MipsInstPrinter.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

using namespace llvm;

namespace {

struct Oracle {
  std::unique_ptr<MCRegisterInfo> MRI;
  std::unique_ptr<MCAsmInfo> MAI;
  std::unique_ptr<MCSubtargetInfo> STI;
  std::unique_ptr<MCInstrInfo> MII;
  std::unique_ptr<MCContext> Ctx;
  std::unique_ptr<MCDisassembler> DisAsm;
  std::unique_ptr<MCInstPrinter> Printer;
  bool BigEndian = true;
  bool Text = false;
  bool NoAlias = false;
  uint64_t At = 0;
};

void escapeInto(StringRef S, std::string &Out) {
  for (char C : S) {
    if (C == '\t')
      Out += "\\t";
    else if (C == '\n')
      Out += "\\n";
    else if (C == '\\')
      Out += "\\\\";
    else
      Out += C;
  }
}

void line(Oracle &O, ArrayRef<uint8_t> Bytes, std::string &Out) {
  char Buf[64];
  Out.clear();
  for (uint8_t B : Bytes) {
    snprintf(Buf, sizeof Buf, "%02x", B);
    Out += Buf;
  }
  MCInst Inst;
  uint64_t Size = 0;
  auto Status = O.DisAsm->getInstruction(Inst, Size, Bytes, 0, nulls());
  if (Status != MCDisassembler::Success) {
    snprintf(Buf, sizeof Buf, " fail %llu -", (unsigned long long)Size);
    Out += Buf;
    return;
  }
  snprintf(Buf, sizeof Buf, " ok %llu ", (unsigned long long)Size);
  Out += Buf;
  Out += O.MII->getName(Inst.getOpcode()).str();
  Out += ' ';
  for (unsigned I = 0; I < Inst.getNumOperands(); ++I) {
    const MCOperand &Op = Inst.getOperand(I);
    if (I)
      Out += ',';
    if (Op.isReg()) {
      Out += "r:";
      Out += O.MRI->getName(Op.getReg());
    } else if (Op.isImm()) {
      snprintf(Buf, sizeof Buf, "i:%lld", (long long)Op.getImm());
      Out += Buf;
    } else {
      Out += "?";
    }
  }
  // An MCInst with fewer operands than its descriptor's untied ones makes
  // the printer read past the end (RDHWR_MM: LLVM's decoder drops `sel`),
  // which crashes. (Tied operands, such as LWL's `$src`, are never printed
  // and are often not decoded.)
  if (O.Text) {
    const MCInstrDesc &Desc = O.MII->get(Inst.getOpcode());
    unsigned Untied = 0;
    for (unsigned I = 0; I < Desc.getNumOperands(); ++I)
      if (Desc.getOperandConstraint(I, MCOI::TIED_TO) == -1)
        ++Untied;
    if (Inst.getNumOperands() < Untied) {
      Out += "\t!unprintable";
      return;
    }
  }
  if (O.Text) {
    std::string S;
    raw_string_ostream OS(S);
    if (O.NoAlias)
      static_cast<MipsInstPrinter &>(*O.Printer)
          .printInstruction(&Inst, O.At, *O.STI, OS);
    else
      O.Printer->printInst(&Inst, O.At, "", *O.STI, OS);
    OS.flush();
    StringRef T(S);
    StringRef Name = O.MII->getName(Inst.getOpcode());
    if (!O.NoAlias && (Name == "RDHWR" || Name == "RDHWR64") &&
        T.starts_with("\t.set\tpush\n\t.set\tmips32r2\n") &&
        T.ends_with("\n\t.set\tpop"))
      T = T.drop_front(strlen("\t.set\tpush\n\t.set\tmips32r2\n"))
              .drop_back(strlen("\n\t.set\tpop"));
    if (T.starts_with("\t"))
      T = T.drop_front(1);
    Out += '\t';
    escapeInto(T, Out);
  }
}

int hexval(char C) {
  if (C >= '0' && C <= '9')
    return C - '0';
  if (C >= 'a' && C <= 'f')
    return C - 'a' + 10;
  if (C >= 'A' && C <= 'F')
    return C - 'A' + 10;
  return -1;
}

} // namespace

int main(int argc, char **argv) {
  if (argc < 5) {
    fprintf(stderr, "usage: oracle <triple> <cpu> <mattr> lines|range ...\n");
    return 2;
  }
  LLVMInitializeMipsTargetInfo();
  LLVMInitializeMipsTargetMC();
  LLVMInitializeMipsDisassembler();

  Triple TT(argv[1]);
  std::string Err;
  const Target *T = TargetRegistry::lookupTarget(TT, Err);
  if (!T) {
    fprintf(stderr, "oracle: %s\n", Err.c_str());
    return 2;
  }
  Oracle O;
  O.BigEndian = !TT.isLittleEndian();
  O.MRI.reset(T->createMCRegInfo(TT));
  MCTargetOptions Options;
  O.MAI.reset(T->createMCAsmInfo(*O.MRI, TT, Options));
  // As llvm-mc builds it: each comma-separated -mattr entry lowercased,
  // with `+` added where it has no sign (SubtargetFeatures::AddFeature).
  SubtargetFeatures Features;
  SmallVector<StringRef, 8> Attrs;
  StringRef(argv[3]).split(Attrs, ',', -1, false);
  for (StringRef Attr : Attrs)
    Features.AddFeature(Attr);
  O.STI.reset(T->createMCSubtargetInfo(TT, argv[2], Features.getString()));
  O.MII.reset(T->createMCInstrInfo());
  O.Ctx = std::make_unique<MCContext>(TT, *O.MAI, *O.MRI, *O.STI);
  O.DisAsm.reset(T->createMCDisassembler(*O.STI, *O.Ctx));
  O.Printer.reset(T->createMCInstPrinter(TT, 0, *O.MAI, *O.MII, *O.MRI));
  if (!O.DisAsm || !O.Printer) {
    fprintf(stderr, "oracle: no disassembler or printer\n");
    return 2;
  }

  std::string Mode = argv[4];
  int FirstOption = Mode == "range" ? 7 : 5;
  for (int I = FirstOption; I < argc; ++I) {
    std::string A = argv[I];
    if (A == "text")
      O.Text = true;
    else if (A == "hex")
      O.Printer->setPrintImmHex(true);
    else if (A == "addr")
      O.Printer->setPrintBranchImmAsAddress(true);
    else if (A == "noalias")
      O.NoAlias = true;
    else if (A.rfind("at=", 0) == 0)
      O.At = strtoull(A.c_str() + 3, nullptr, 0);
    else {
      fprintf(stderr, "oracle: unknown option %s\n", A.c_str());
      return 2;
    }
  }
  std::string Out;
  std::vector<uint8_t> Bytes;
  if (Mode == "lines") {
    std::string L;
    while (std::getline(std::cin, L)) {
      Bytes.clear();
      for (size_t I = 0; I + 1 < L.size(); I += 2) {
        int Hi = hexval(L[I]), Lo = hexval(L[I + 1]);
        if (Hi < 0 || Lo < 0)
          break;
        Bytes.push_back(uint8_t(Hi << 4 | Lo));
      }
      line(O, Bytes, Out);
      Out += '\n';
      fwrite(Out.data(), 1, Out.size(), stdout);
    }
    return 0;
  }
  if (Mode == "range" && argc >= 7) {
    uint64_t First = strtoull(argv[5], nullptr, 0);
    uint64_t Count = strtoull(argv[6], nullptr, 0);
    uint8_t W[4];
    for (uint64_t N = 0; N < Count; ++N) {
      uint32_t V = uint32_t(First + N);
      if (O.BigEndian) {
        W[0] = V >> 24; W[1] = V >> 16; W[2] = V >> 8; W[3] = V;
      } else {
        W[0] = V; W[1] = V >> 8; W[2] = V >> 16; W[3] = V >> 24;
      }
      line(O, ArrayRef<uint8_t>(W, 4), Out);
      Out += '\n';
      fwrite(Out.data(), 1, Out.size(), stdout);
    }
    return 0;
  }
  fprintf(stderr, "oracle: unknown mode %s\n", Mode.c_str());
  return 2;
}
