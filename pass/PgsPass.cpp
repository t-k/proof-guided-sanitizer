#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Config/llvm-config.h"
#include "llvm/Passes/PassBuilder.h"
#if __has_include("llvm/Plugins/PassPlugin.h")
#include "llvm/Plugins/PassPlugin.h"
#else
#include "llvm/Passes/PassPlugin.h"
#endif
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/Cloning.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace llvm;

static cl::opt<std::string> PgsCertPath(
    "pgs-cert",
    cl::desc("Path to Proof-Guided Sanitizer certificate JSON"),
    cl::init(""));

static cl::opt<std::string> PgsSourceFile(
    "pgs-source-file",
    cl::desc("Override source file path for SHA-256 verification"),
    cl::init(""));

static cl::opt<std::string> PgsTuSha256(
    "pgs-tu-sha256",
    cl::desc("Preprocessed translation-unit SHA-256 computed by pgs-cc"),
    cl::init(""));

static cl::opt<std::string> PgsKeyFile(
    "pgs-key-file",
    cl::desc("Optional HMAC-SHA256 key file to verify <pgs-cert>.sig"),
    cl::init(""));

static cl::opt<std::string> PgsStatsPath(
    "pgs-stats",
    cl::desc("Optional path to write JSON audit stats"),
    cl::init(""));

static cl::opt<bool> PgsStrict(
    "pgs-strict",
    cl::desc("Fail compilation if certificate is missing or hash mismatches"),
    cl::init(false));

namespace {

struct RegionCheck {
    unsigned PtrParam = 0;
    std::string ParamName;
    std::string LenKind; // "param" | "const" | "param_plus_const"
    unsigned LenParam = 0;
    uint64_t LenConst = 0;
    uint64_t ElemSize = 1;
    uint64_t Align = 1;
    bool IsWrite = false;
    bool AllowNullWhenEmpty = false;
    bool AllowNull = false;
};

struct DisjointPair {
    unsigned ARegion = 0;
    unsigned BRegion = 0;
};

struct ScalarPrecond {
    unsigned LhsParam = 0;
    std::string Op; // "eq","ne","ult","ule","ugt","uge","slt","sle","sgt","sge"
    std::string RhsKind; // "const" | "param" | "param_offset"
    int64_t RhsOffset = 0;
    bool IsSigned = false;
    int64_t RhsConst = 0;
    unsigned RhsParam = 0;
    std::string Text;
};

struct MemberRegionCheck {
    unsigned BaseParam = 0;
    uint64_t PtrFieldOffset = 0;
    std::string FieldName;
    std::string LenKind; // "param" | "const" | "member"
    unsigned LenParam = 0;
    uint64_t LenConst = 0;
    unsigned LenBaseParam = 0;
    uint64_t LenFieldOffset = 0;
    unsigned LenFieldBits = 64;
    bool LenFieldSigned = false;
    uint64_t ElemSize = 1;
    uint64_t Align = 1;
    bool IsWrite = false;
    bool AllowNullWhenEmpty = true;
};

struct FuncCert {
    std::string Name;
    bool Verified = false;
    bool RequiresOpt2 = false;
    unsigned ParamCount = 0;
    StringSet<> ProvenClasses;
    std::vector<RegionCheck> Regions;
    std::vector<MemberRegionCheck> MemberRegions;
    std::vector<DisjointPair> DisjointPairs;
    std::vector<ScalarPrecond> ScalarPreconds;
};

struct FileCert {
    std::string Sha256;
    std::string TuSha256;
    StringMap<FuncCert> Functions;
};

struct PgsStats {
    unsigned VerifiedFunctions = 0;
    unsigned UnverifiedFunctions = 0;
    unsigned AsanElidedFunctions = 0;
    unsigned UbsanChecksRemoved = 0;
    unsigned UbsanChecksKept = 0;
    unsigned BoundaryRegionChecks = 0;
    unsigned BoundaryDisjointChecks = 0;
    unsigned BoundaryScalarChecks = 0;
    unsigned InternalDirectCalls = 0;
};

std::string toLowerHex(ArrayRef<uint8_t> Bytes) {
    static const char Hex[] = "0123456789abcdef";
    std::string Out;
    Out.reserve(Bytes.size() * 2);
    for (uint8_t B : Bytes) {
        Out.push_back(Hex[(B >> 4) & 0xF]);
        Out.push_back(Hex[B & 0xF]);
    }
    return Out;
}

ArrayRef<uint8_t> bytesOf(StringRef S) {
    return ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(S.data()), S.size());
}

std::string computeHmacSha256Hex(StringRef Key, StringRef Data) {
    constexpr size_t BlockSize = 64;
    uint8_t KeyBlock[BlockSize] = {0};
    if (Key.size() > BlockSize) {
        auto KH = SHA256::hash(bytesOf(Key));
        std::memcpy(KeyBlock, KH.data(), KH.size());
    } else {
        std::memcpy(KeyBlock, Key.data(), Key.size());
    }
    uint8_t Ipad[BlockSize];
    uint8_t Opad[BlockSize];
    for (size_t i = 0; i < BlockSize; ++i) {
        Ipad[i] = KeyBlock[i] ^ 0x36;
        Opad[i] = KeyBlock[i] ^ 0x5c;
    }
    SHA256 Inner;
    Inner.update(ArrayRef<uint8_t>(Ipad, BlockSize));
    Inner.update(bytesOf(Data));
    auto InnerHash = Inner.final();

    SHA256 Outer;
    Outer.update(ArrayRef<uint8_t>(Opad, BlockSize));
    Outer.update(InnerHash);
    auto OuterHash = Outer.final();
    return toLowerHex(OuterHash);
}

bool constantTimeHexEqual(StringRef A, StringRef B) {
    if (A.size() != B.size())
        return false;
    uint8_t Diff = 0;
    for (size_t i = 0; i < A.size(); ++i)
        Diff |= static_cast<uint8_t>(A[i] ^ B[i]);
    return Diff == 0;
}

bool verifyCertHmac(StringRef CertPath, StringRef CertBytes, StringRef KeyFile,
                    std::string &ErrMsg) {
    auto KeyBuf = MemoryBuffer::getFile(KeyFile);
    if (!KeyBuf) {
        ErrMsg = "could not read HMAC key file: " + KeyFile.str();
        return false;
    }
    StringRef Key = (*KeyBuf)->getBuffer().trim();
    if (Key.empty()) {
        ErrMsg = "HMAC key file is empty";
        return false;
    }
    std::string SigPath = (CertPath + ".sig").str();
    auto SigBuf = MemoryBuffer::getFile(SigPath);
    if (!SigBuf) {
        ErrMsg = "missing detached signature file: " + SigPath;
        return false;
    }
    StringRef ExpectedSig = (*SigBuf)->getBuffer().trim();
    std::string ActualSig = computeHmacSha256Hex(Key, CertBytes);
    if (!constantTimeHexEqual(ExpectedSig, ActualSig)) {
        ErrMsg = "HMAC-SHA256 signature mismatch for certificate: " + CertPath.str();
        return false;
    }
    return true;
}

bool computeFileSha256(StringRef Path, std::string &OutHex) {
    auto BufOrErr = MemoryBuffer::getFile(Path);
    if (!BufOrErr)
        return false;
    auto Digest = SHA256::hash(bytesOf((*BufOrErr)->getBuffer()));
    OutHex = toLowerHex(Digest);
    return true;
}

bool parseFuncCert(StringRef Name, const json::Object &Obj, FuncCert &Out) {
    Out.Name = Name.str();
    auto Status = Obj.getString("status");
    if (!Status)
        return false;
    if (*Status == "unverified") {
        Out.Verified = false;
        return true;
    }
    if (*Status != "verified")
        return false;
    auto ParamCount = Obj.getInteger("param_count");
    if (!ParamCount || *ParamCount < 0 || *ParamCount > UINT32_MAX)
        return false;
    Out.ParamCount = static_cast<unsigned>(*ParamCount);

    const json::Array *Classes = Obj.getArray("proven_classes");
    if (!Classes)
        return false;
    static const StringSet<> KnownClasses = {
        "memory_safety",
        "arithmetic_ub",
        "bounds_ub",
        "null_alignment_ub",
        "pointer_overflow_ub",
        "unreachable_ub",
    };
    for (const json::Value &V : *Classes) {
        auto S = V.getAsString();
        if (!S || !KnownClasses.contains(*S))
            return false;
        Out.ProvenClasses.insert(*S);
    }

    // Strict schema: regions, disjoint_pairs, scalar_preconds MUST be present arrays.
    const json::Array *Regions = Obj.getArray("regions");
    const json::Array *Pairs = Obj.getArray("disjoint_pairs");
    const json::Array *Preconds = Obj.getArray("scalar_preconds");
    if (!Regions || !Pairs || !Preconds)
        return false;

    for (const json::Value &RV : *Regions) {
        const json::Object *RO = RV.getAsObject();
        if (!RO)
            return false;
        RegionCheck RC;
        auto PtrP = RO->getInteger("ptr_param");
        auto PName = RO->getString("param_name");
        auto LKind = RO->getString("len_kind");
        auto ESize = RO->getInteger("elem_size");
        auto Align = RO->getInteger("align");
        auto IsW = RO->getBoolean("is_write");
        auto AllowNull = RO->getBoolean("allow_null_when_empty");
        if (!PtrP || !PName || !LKind || !ESize || !Align || !IsW || !AllowNull)
            return false;
        if (*PtrP < 0 || *PtrP > UINT32_MAX || *ESize <= 0 || *Align <= 0 ||
            ((*Align & (*Align - 1)) != 0))
            return false;
        RC.PtrParam = static_cast<unsigned>(*PtrP);
        RC.ParamName = PName->str();
        RC.LenKind = LKind->str();
        RC.ElemSize = static_cast<uint64_t>(*ESize);
        RC.Align = static_cast<uint64_t>(*Align);
        RC.IsWrite = *IsW;
        RC.AllowNullWhenEmpty = *AllowNull;
        if (RO->get("allow_null")) {
            auto AN = RO->getBoolean("allow_null");
            if (!AN)
                return false;
            RC.AllowNull = *AN;
            if (RC.AllowNull && !RC.AllowNullWhenEmpty)
                return false;
        } else {
            RC.AllowNull = false;
        }
        if (RC.LenKind == "param" || RC.LenKind == "param_plus_const") {
            auto LP = RO->getInteger("len_param");
            if (!LP || *LP < 0 || *LP > UINT32_MAX)
                return false;
            RC.LenParam = static_cast<unsigned>(*LP);
        } else if (RC.LenKind != "const") {
            return false;
        }
        if (RC.LenKind == "const" || RC.LenKind == "param_plus_const") {
            auto LC = RO->getInteger("len_const");
            if (!LC || *LC < 0)
                return false;
            RC.LenConst = static_cast<uint64_t>(*LC);
        }
        Out.Regions.push_back(std::move(RC));
    }

    // If member_regions key exists, it MUST be a valid array (fail-closed on wrong type).
    if (Obj.get("member_regions") && !Obj.getArray("member_regions"))
        return false;
    if (const json::Array *MRegions = Obj.getArray("member_regions")) {
        for (const json::Value &MV : *MRegions) {
            const json::Object *MO = MV.getAsObject();
            if (!MO)
                return false;
            MemberRegionCheck MC;
            auto BaseP = MO->getInteger("base_param");
            auto PtrOff = MO->getInteger("ptr_field_offset");
            auto FName = MO->getString("field_name");
            auto LKind = MO->getString("len_kind");
            auto ESize = MO->getInteger("elem_size");
            auto Align = MO->getInteger("align");
            auto IsW = MO->getBoolean("is_write");
            auto AllowNull = MO->getBoolean("allow_null_when_empty");
            if (!BaseP || !PtrOff || !FName || !LKind || !ESize || !Align || !IsW || !AllowNull)
                return false;
            if (*BaseP < 0 || *PtrOff < 0 || *ESize <= 0 || *Align <= 0 || ((*Align & (*Align - 1)) != 0))
                return false;
            MC.BaseParam = static_cast<unsigned>(*BaseP);
            MC.PtrFieldOffset = static_cast<uint64_t>(*PtrOff);
            MC.FieldName = FName->str();
            MC.LenKind = LKind->str();
            MC.ElemSize = static_cast<uint64_t>(*ESize);
            MC.Align = static_cast<uint64_t>(*Align);
            MC.IsWrite = *IsW;
            MC.AllowNullWhenEmpty = *AllowNull;
            if (MC.LenKind == "param") {
                auto LP = MO->getInteger("len_param");
                if (!LP || *LP < 0)
                    return false;
                MC.LenParam = static_cast<unsigned>(*LP);
            } else if (MC.LenKind == "const") {
                auto LC = MO->getInteger("len_const");
                if (!LC || *LC < 0)
                    return false;
                MC.LenConst = static_cast<uint64_t>(*LC);
            } else if (MC.LenKind == "member") {
                auto LBP = MO->getInteger("len_base_param");
                auto LOff = MO->getInteger("len_field_offset");
                auto LBits = MO->getInteger("len_field_bits");
                auto LSgn = MO->getBoolean("len_field_signed");
                if (!LBP || !LOff || !LBits || !LSgn || *LBP < 0 || *LOff < 0)
                    return false;
                if (*LBits != 8 && *LBits != 16 && *LBits != 32 && *LBits != 64)
                    return false;
                MC.LenBaseParam = static_cast<unsigned>(*LBP);
                MC.LenFieldOffset = static_cast<uint64_t>(*LOff);
                MC.LenFieldBits = static_cast<unsigned>(*LBits);
                MC.LenFieldSigned = *LSgn;
            } else {
                return false;
            }
            Out.MemberRegions.push_back(std::move(MC));
        }
    }

    for (const json::Value &PV : *Pairs) {
        const json::Object *PO = PV.getAsObject();
        if (!PO)
            return false;
        auto A = PO->getInteger("a_region");
        auto B = PO->getInteger("b_region");
        if (!A || !B || *A < 0 || *B < 0)
            return false;
        if (static_cast<size_t>(*A) >= Out.Regions.size() ||
            static_cast<size_t>(*B) >= Out.Regions.size())
            return false;
        Out.DisjointPairs.push_back(
            {static_cast<unsigned>(*A), static_cast<unsigned>(*B)});
    }

    for (const json::Value &SV : *Preconds) {
        const json::Object *SO = SV.getAsObject();
        if (!SO)
            return false;
        ScalarPrecond SP;
        auto Lhs = SO->getInteger("lhs_param");
        auto Op = SO->getString("op");
        auto RKind = SO->getString("rhs_kind");
        auto Text = SO->getString("text");
        if (!Lhs || *Lhs < 0 || *Lhs > UINT32_MAX || !Op || !RKind || !Text)
            return false;
        SP.LhsParam = static_cast<unsigned>(*Lhs);
        SP.Op = Op->str();
        SP.RhsKind = RKind->str();
        SP.Text = Text->str();
        if (SP.RhsKind == "const") {
            auto RC = SO->getInteger("rhs_const");
            if (!RC)
                return false;
            SP.RhsConst = *RC;
        } else if (SP.RhsKind == "param" || SP.RhsKind == "param_offset") {
            auto RP = SO->getInteger("rhs_param");
            if (!RP || *RP < 0 || *RP > UINT32_MAX)
                return false;
            SP.RhsParam = static_cast<unsigned>(*RP);
            if (SP.RhsKind == "param_offset") {
                auto Offset = SO->getInteger("rhs_offset");
                auto Signed = SO->getBoolean("signed");
                if (!Offset || *Offset == INT64_MIN || !Signed)
                    return false;
                SP.RhsOffset = *Offset;
                SP.IsSigned = *Signed;
            }
        } else {
            return false;
        }
        Out.ScalarPreconds.push_back(std::move(SP));
    }

    if (auto Eq = Obj.getString("equiv_proved")) {
        if (!Eq->empty())
            Out.RequiresOpt2 = true;
    }

    Out.Verified = true;
    return true;
}

bool isHex64(StringRef S) {
    if (S.size() != 64)
        return false;
    for (unsigned char C : S) {
        if (!((C >= '0' && C <= '9') || (C >= 'a' && C <= 'f') || (C >= 'A' && C <= 'F')))
            return false;
    }
    return true;
}

bool loadFileCert(StringRef CertPath, StringRef RealSourcePath,
                  StringRef KeyFile, FileCert &Out, std::string &ErrMsg) {
    auto BufOrErr = MemoryBuffer::getFile(CertPath);
    if (!BufOrErr) {
        ErrMsg = "could not open certificate: " + CertPath.str();
        return false;
    }
    // Copy into an owned immutable buffer so HMAC verification and JSON parsing
    // operate on the exact same bytes (no mmap TOCTOU).
    std::string CertBytes = (*BufOrErr)->getBuffer().str();
    if (!KeyFile.empty()) {
        if (!verifyCertHmac(CertPath, CertBytes, KeyFile, ErrMsg))
            return false;
    }
    auto Parsed = json::parse(CertBytes);
    if (!Parsed) {
        ErrMsg = "invalid JSON in certificate: " + toString(Parsed.takeError());
        return false;
    }
    const json::Object *Root = Parsed->getAsObject();
    if (!Root) {
        ErrMsg = "certificate root is not a JSON object";
        return false;
    }
    auto Version = Root->getInteger("schema_version");
    if (!Version) {
        ErrMsg = "unsupported certificate schema_version";
        return false;
    }
    if (*Version == 1 || *Version == 2 || *Version == 3) {
        ErrMsg = "outdated certificate schema_version " + std::to_string(*Version) +
                 " (schema_version 4 with hardened soundness checks and tu_sha256 is required); regenerate with pgs-verify";
        return false;
    }
    if (*Version != 4) {
        ErrMsg = "unsupported certificate schema_version";
        return false;
    }
    const json::Object *Files = Root->getObject("files");
    if (!Files) {
        ErrMsg = "certificate missing 'files' object";
        return false;
    }

    const json::Object *FileObj = Files->getObject(RealSourcePath);
    if (!FileObj) {
        // Also try matching by normalized real_path of keys in cert.
        for (const auto &KV : *Files) {
            SmallString<256> KeyReal;
            if (!sys::fs::real_path(StringRef(KV.first), KeyReal) &&
                StringRef(KeyReal) == RealSourcePath) {
                FileObj = KV.second.getAsObject();
                break;
            }
        }
    }
    if (!FileObj) {
        ErrMsg = "source file not found in certificate: " + RealSourcePath.str();
        return false;
    }

    auto Sha = FileObj->getString("sha256");
    if (!Sha || !isHex64(*Sha)) {
        ErrMsg = "missing or malformed sha256 in certificate";
        return false;
    }
    Out.Sha256 = Sha->str();

    auto TuSha = FileObj->getString("tu_sha256");
    if (!TuSha || !isHex64(*TuSha)) {
        ErrMsg = "schema_version 4 certificate requires a valid 64-hex tu_sha256";
        return false;
    }
    Out.TuSha256 = TuSha->str();

    const json::Object *Funcs = FileObj->getObject("functions");
    if (!Funcs) {
        ErrMsg = "certificate file entry missing 'functions'";
        return false;
    }

    for (const auto &KV : *Funcs) {
        const json::Object *FO = KV.second.getAsObject();
        if (!FO) {
            ErrMsg = "invalid function entry for " + KV.first.str();
            return false;
        }
        FuncCert FC;
        if (!parseFuncCert(KV.first, *FO, FC)) {
            ErrMsg = "malformed function certificate for " + KV.first.str();
            return false;
        }
        Out.Functions[KV.first] = std::move(FC);
    }

    return true;
}

StringSet<> buildAllowedUbsanHandlers(const StringSet<> &ProvenClasses) {
    StringSet<> Allowed;
    auto addPair = [&](StringRef Base) {
        Allowed.insert(Base);
        Allowed.insert((Base + "_abort").str());
    };
    if (ProvenClasses.contains("arithmetic_ub")) {
        addPair("__ubsan_handle_add_overflow");
        addPair("__ubsan_handle_sub_overflow");
        addPair("__ubsan_handle_mul_overflow");
        addPair("__ubsan_handle_negate_overflow");
        addPair("__ubsan_handle_divrem_overflow");
        addPair("__ubsan_handle_shift_out_of_bounds");
    }
    if (ProvenClasses.contains("bounds_ub")) {
        addPair("__ubsan_handle_out_of_bounds");
    }
    if (ProvenClasses.contains("null_alignment_ub")) {
        addPair("__ubsan_handle_type_mismatch_v1");
        addPair("__ubsan_handle_nonnull_arg");
        addPair("__ubsan_handle_nonnull_return_v1");
    }
    if (ProvenClasses.contains("pointer_overflow_ub")) {
        addPair("__ubsan_handle_pointer_overflow");
    }
    if (ProvenClasses.contains("unreachable_ub")) {
        Allowed.insert("__ubsan_handle_missing_return");
        Allowed.insert("__ubsan_handle_builtin_unreachable");
    }
    return Allowed;
}

bool isSafeHandlerBlock(const BasicBlock &BB, const CallBase *HandlerCall) {
    for (const Instruction &I : BB) {
        if (&I == HandlerCall)
            continue;
#if LLVM_VERSION_MAJOR >= 23
        if (isa<UnreachableInst>(&I) || isa<UncondBrInst>(&I) || isa<CondBrInst>(&I))
            continue;
#else
        if (isa<UnreachableInst>(&I) || isa<BranchInst>(&I))
            continue;
#endif
        // Allow pure casts/GEPs/computations that prepare handler arguments.
        if (I.mayHaveSideEffects() || I.mayReadFromMemory())
            return false;
    }
    return true;
}

bool isAllowedTypeMismatchSite(const CallBase *CB) {
    // Clang TypeMismatchData layout: { SourceLocation, TypeDescriptor*, i8 LogAlign, i8 TypeCheckKind }
    // TypeCheckKind: 0=load, 1=store, 3=member access (all proven by PAL+boundary).
    // Kinds 4..10 (C++ downcast/vptr/constructor/dynamic) MUST NEVER be elided!
    if (CB->arg_size() < 1)
        return false;
    const Value *DataArg = CB->getArgOperand(0)->stripPointerCasts();
    const auto *GV = dyn_cast<GlobalVariable>(DataArg);
    if (!GV || !GV->hasInitializer())
        return false;
    const auto *CS = dyn_cast<ConstantStruct>(GV->getInitializer());
    if (!CS || CS->getNumOperands() < 4)
        return false;
    const auto *KindCI = dyn_cast<ConstantInt>(CS->getOperand(3));
    if (!KindCI)
        return false;
    uint64_t Kind = KindCI->getZExtValue();
    return Kind == 0 || Kind == 1 || Kind == 3;
}

void eliminateProvenUbsanChecks(Function &F,
                                const StringSet<> &AllowedHandlers,
                                PgsStats &Stats) {
    SmallVector<std::pair<BasicBlock *, CallBase *>, 16> Targets;

    for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
            auto *CB = dyn_cast<CallBase>(&I);
            if (!CB)
                continue;
            Function *Callee = CB->getCalledFunction();
            if (!Callee)
                continue;
            StringRef Name = Callee->getName();
            if (!Name.starts_with("__ubsan_handle_"))
                continue;
            bool SiteAllowed = AllowedHandlers.contains(Name);
            if (SiteAllowed && Name.starts_with("__ubsan_handle_type_mismatch_v1")) {
                SiteAllowed = isAllowedTypeMismatchSite(CB);
            }
            if (SiteAllowed) {
                Targets.push_back({&BB, CB});
            } else {
                Stats.UbsanChecksKept++;
            }
        }
    }

    SmallPtrSet<BasicBlock *, 16> DeadHandlerBlocks;

    for (auto &[HandlerBB, HandlerCall] : Targets) {
        if (DeadHandlerBlocks.contains(HandlerBB))
            continue;
        if (!isSafeHandlerBlock(*HandlerBB, HandlerCall)) {
            Stats.UbsanChecksKept++;
            continue;
        }

        // Determine if this is an abort handler (ends in unreachable)
        // or recoverable handler (ends in unconditional branch to ContBB).
        BasicBlock *RecoverContBB = nullptr;
        Instruction *Term = HandlerBB->getTerminator();
#if LLVM_VERSION_MAJOR >= 23
        if (auto *UBI = dyn_cast<UncondBrInst>(Term)) {
            RecoverContBB = UBI->getSuccessor();
        } else if (!isa<UnreachableInst>(Term)) {
            Stats.UbsanChecksKept++;
            continue;
        }
#else
        if (auto *BI = dyn_cast<BranchInst>(Term)) {
            if (BI->isUnconditional())
                RecoverContBB = BI->getSuccessor(0);
            else {
                Stats.UbsanChecksKept++;
                continue;
            }
        } else if (!isa<UnreachableInst>(Term)) {
            Stats.UbsanChecksKept++;
            continue;
        }
#endif

        SmallVector<BasicBlock *, 4> Preds(predecessors(HandlerBB));
        bool AnyRewritten = false;
        for (BasicBlock *Pred : Preds) {
            Instruction *PredTerm = Pred->getTerminator();
            BasicBlock *Succ0 = nullptr;
            BasicBlock *Succ1 = nullptr;
#if LLVM_VERSION_MAJOR >= 23
            auto *CBI = dyn_cast<CondBrInst>(PredTerm);
            if (!CBI)
                continue;
            Succ0 = CBI->getSuccessor(0);
            Succ1 = CBI->getSuccessor(1);
#else
            auto *BI = dyn_cast<BranchInst>(PredTerm);
            if (!BI || !BI->isConditional())
                continue;
            Succ0 = BI->getSuccessor(0);
            Succ1 = BI->getSuccessor(1);
#endif
            BasicBlock *OtherSucc = nullptr;
            if (Succ0 == HandlerBB && Succ1 != HandlerBB) {
                OtherSucc = Succ1;
            } else if (Succ1 == HandlerBB && Succ0 != HandlerBB) {
                OtherSucc = Succ0;
            } else {
                continue;
            }
            if (RecoverContBB && RecoverContBB != OtherSucc)
                continue;

            // Update PHI nodes in HandlerBB before removing the incoming edge!
            HandlerBB->removePredecessor(Pred);
            // Replace conditional branch with unconditional branch to safe path.
            IRBuilder<> Builder(PredTerm);
            Builder.CreateBr(OtherSucc);
            PredTerm->eraseFromParent();
            AnyRewritten = true;
            Stats.UbsanChecksRemoved++;
        }

        if (AnyRewritten) {
            DeadHandlerBlocks.insert(HandlerBB);
        } else {
            Stats.UbsanChecksKept++;
        }
    }
}

CmpInst::Predicate parseCmpOp(StringRef Op) {
    if (Op == "eq") return CmpInst::ICMP_EQ;
    if (Op == "ne") return CmpInst::ICMP_NE;
    if (Op == "ult") return CmpInst::ICMP_ULT;
    if (Op == "ule") return CmpInst::ICMP_ULE;
    if (Op == "ugt") return CmpInst::ICMP_UGT;
    if (Op == "uge") return CmpInst::ICMP_UGE;
    if (Op == "slt") return CmpInst::ICMP_SLT;
    if (Op == "sle") return CmpInst::ICMP_SLE;
    if (Op == "sgt") return CmpInst::ICMP_SGT;
    if (Op == "sge") return CmpInst::ICMP_SGE;
    return CmpInst::BAD_ICMP_PREDICATE;
}

Value *buildRegionCount(IRBuilder<> &Builder, Function &F,
                        const RegionCheck &RC, IntegerType *SizeT,
                        FunctionCallee ReportPrecondFn, Value *FuncNameStr) {
    if (RC.LenKind == "const")
        return ConstantInt::get(SizeT, RC.LenConst);
    Value *Arg = Builder.CreateZExtOrTrunc(F.getArg(RC.LenParam), SizeT);
    if (RC.LenKind != "param_plus_const")
        return Arg;
    Value *Sum = Builder.CreateBinaryIntrinsic(Intrinsic::uadd_with_overflow, Arg,
                                               ConstantInt::get(SizeT, RC.LenConst));
    BasicBlock *Fail = BasicBlock::Create(F.getContext(), "pgs.offset.fail", &F);
    BasicBlock *Ok = BasicBlock::Create(F.getContext(), "pgs.offset.ok", &F);
    Builder.CreateCondBr(Builder.CreateExtractValue(Sum, 1), Fail, Ok);
    Builder.SetInsertPoint(Fail);
    Value *Expr = Builder.CreateGlobalString(RC.ParamName + "._length offset overflow");
    Builder.CreateCall(ReportPrecondFn, {FuncNameStr, Expr});
    Builder.CreateUnreachable();
    Builder.SetInsertPoint(Ok);
    return Builder.CreateExtractValue(Sum, 0);
}

bool constFitsIntType(int64_t Val, unsigned BitWidth, bool IsSigned) {
    if (BitWidth == 0 || BitWidth > 64)
        return false;
    if (IsSigned) {
        if (BitWidth == 64)
            return true;
        int64_t MinV = -(int64_t(1) << (BitWidth - 1));
        int64_t MaxV = (int64_t(1) << (BitWidth - 1)) - 1;
        return Val >= MinV && Val <= MaxV;
    }
    if (Val < 0)
        return false;
    if (BitWidth == 64)
        return true;
    uint64_t MaxU = (uint64_t(1) << BitWidth) - 1;
    return static_cast<uint64_t>(Val) <= MaxU;
}

bool validateWrapperInputs(const Function &F, const FuncCert &Cert) {
    if (F.arg_size() != Cert.ParamCount)
        return false;

    // Fail-closed: reject C++ functions containing exception handling instructions.
    for (const BasicBlock &BB : F) {
        for (const Instruction &I : BB) {
            if (isa<InvokeInst>(&I) || isa<LandingPadInst>(&I) ||
                isa<CatchSwitchInst>(&I) || isa<CatchPadInst>(&I))
                return false;
        }
    }

    // Track which pointer parameters are covered by at least one RegionCheck
    // and their minimum guaranteed non-null single-struct byte size.
    const DataLayout &DL = F.getParent()->getDataLayout();
    unsigned PtrBits = DL.getPointerSizeInBits();
    uint64_t PtrBytes = DL.getPointerSize();
    SmallVector<bool, 8> PtrCovered(F.arg_size(), false);
    SmallVector<uint64_t, 8> PtrMinBytes(F.arg_size(), 0);
    for (const RegionCheck &RC : Cert.Regions) {
        if (RC.PtrParam >= F.arg_size())
            return false;
        if (!F.getArg(RC.PtrParam)->getType()->isPointerTy())
            return false;
        PtrCovered[RC.PtrParam] = true;
        if (RC.LenKind == "const" && RC.LenConst >= 1 &&
            !RC.AllowNull && !RC.AllowNullWhenEmpty) {
            PtrMinBytes[RC.PtrParam] = std::max(PtrMinBytes[RC.PtrParam], RC.ElemSize);
        }
        if (RC.LenKind == "param" || RC.LenKind == "param_plus_const") {
            if (RC.LenParam >= F.arg_size() || !isUIntN(PtrBits, RC.LenConst))
                return false;
            Type *LenTy = F.getArg(RC.LenParam)->getType();
            if (!LenTy->isIntegerTy() || LenTy->getIntegerBitWidth() > PtrBits)
                return false;
        }
    }

    // Validate struct-member region checks: base struct pointer (and len base struct) MUST
    // be non-null checked first and field offsets MUST fit within the verified struct size!
    for (const MemberRegionCheck &MC : Cert.MemberRegions) {
        if (MC.BaseParam >= F.arg_size() || !PtrCovered[MC.BaseParam])
            return false;
        if (MC.PtrFieldOffset + PtrBytes > PtrMinBytes[MC.BaseParam])
            return false;
        if (MC.LenKind == "param") {
            if (MC.LenParam >= F.arg_size())
                return false;
            Type *LenTy = F.getArg(MC.LenParam)->getType();
            if (!LenTy->isIntegerTy() || LenTy->getIntegerBitWidth() > PtrBits)
                return false;
        } else if (MC.LenKind == "member") {
            if (MC.LenBaseParam >= F.arg_size() || !PtrCovered[MC.LenBaseParam])
                return false;
            if (MC.LenFieldOffset + (MC.LenFieldBits / 8) > PtrMinBytes[MC.LenBaseParam])
                return false;
            if (MC.LenFieldBits > PtrBits)
                return false;
        }
    }

    // Fail-closed: if memory_safety is claimed, EVERY pointer parameter must have a region check.
    if (Cert.ProvenClasses.contains("memory_safety")) {
        for (unsigned i = 0; i < F.arg_size(); ++i) {
            if (F.getArg(i)->getType()->isPointerTy() && !PtrCovered[i])
                return false;
        }
    }

    for (const ScalarPrecond &SP : Cert.ScalarPreconds) {
        if (SP.LhsParam >= F.arg_size() ||
            !F.getArg(SP.LhsParam)->getType()->isIntegerTy())
            return false;
        CmpInst::Predicate Pred = parseCmpOp(SP.Op);
        if (Pred == CmpInst::BAD_ICMP_PREDICATE)
            return false;
        unsigned LhsBits = F.getArg(SP.LhsParam)->getType()->getIntegerBitWidth();
        if (SP.RhsKind == "const") {
            if (SP.RhsConst < 0 && !CmpInst::isSigned(Pred) &&
                Pred != CmpInst::ICMP_EQ && Pred != CmpInst::ICMP_NE)
                return false;
            bool IsSigned = CmpInst::isSigned(Pred) || SP.RhsConst < 0;
            if (!constFitsIntType(SP.RhsConst, LhsBits, IsSigned))
                return false;
        } else {
            if (SP.RhsParam >= F.arg_size() ||
                !F.getArg(SP.RhsParam)->getType()->isIntegerTy())
                return false;
            if (SP.RhsKind == "param_offset" &&
                (LhsBits > 64 || F.getArg(SP.RhsParam)->getType()->getIntegerBitWidth() > 64 ||
                 (CmpInst::isRelational(Pred) && CmpInst::isSigned(Pred) != SP.IsSigned)))
                return false;
        }
    }
    return true;
}

bool emitBoundaryWrapper(Function &WrapperF,
                         Function &VerifiedF,
                         const FuncCert &Cert,
                         PgsStats &Stats) {
    Module &M = *WrapperF.getParent();
    LLVMContext &Ctx = M.getContext();
    const DataLayout &DL = M.getDataLayout();
    IntegerType *SizeT = DL.getIntPtrType(Ctx);
    IntegerType *I32Ty = Type::getInt32Ty(Ctx);
    PointerType *PtrTy = PointerType::getUnqual(Ctx);
    Type *VoidTy = Type::getVoidTy(Ctx);

    FunctionCallee CheckRegionFn = M.getOrInsertFunction(
        "__pgs_check_region",
        FunctionType::get(VoidTy,
                          {PtrTy, SizeT, SizeT, SizeT, I32Ty, I32Ty, PtrTy, PtrTy},
                          false));
    FunctionCallee CheckDisjointFn = M.getOrInsertFunction(
        "__pgs_check_disjoint",
        FunctionType::get(VoidTy,
                          {PtrTy, SizeT, SizeT, PtrTy, SizeT, SizeT, PtrTy, PtrTy, PtrTy},
                          false));
    FunctionCallee ReportPrecondFn = M.getOrInsertFunction(
        "__pgs_report_precond_violation",
        FunctionType::get(VoidTy, {PtrTy, PtrTy}, false));

    FunctionCallee Check2RegionsDisjointFn = M.getOrInsertFunction(
        "__pgs_check_2regions_disjoint",
        FunctionType::get(VoidTy,
                          {PtrTy, SizeT, SizeT, SizeT, I32Ty, I32Ty,
                           PtrTy, SizeT, SizeT, SizeT, I32Ty, I32Ty,
                           PtrTy, PtrTy, PtrTy},
                          false));

    // Preserve original linkage, visibility, and calling convention across deleteBody()!
    GlobalValue::LinkageTypes SavedLinkage = WrapperF.getLinkage();
    GlobalValue::VisibilityTypes SavedVis = WrapperF.getVisibility();
    CallingConv::ID SavedCC = WrapperF.getCallingConv();

    WrapperF.deleteBody();
    WrapperF.setLinkage(SavedLinkage);
    WrapperF.setVisibility(SavedVis);
    WrapperF.setCallingConv(SavedCC);
    if (Cert.ProvenClasses.contains("memory_safety")) {
        WrapperF.removeFnAttr(Attribute::SanitizeAddress);
        WrapperF.removeFnAttr(Attribute::SanitizeHWAddress);
        if (WrapperF.hasFnAttribute(Attribute::AlwaysInline)) {
            WrapperF.removeFnAttr(Attribute::AlwaysInline);
            WrapperF.addFnAttr(Attribute::InlineHint);
        }
    }

    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "pgs.entry", &WrapperF);
    IRBuilder<> Builder(EntryBB);

    Value *FuncNameStr = Builder.CreateGlobalString(WrapperF.getName(), ".pgs.fn");

    // Fast-path fusion: 2 top-level regions + 1 disjoint pair + no member regions -> 1 call!
    if (Cert.Regions.size() == 2 && Cert.MemberRegions.empty() &&
        Cert.DisjointPairs.size() == 1 &&
        Cert.DisjointPairs[0].ARegion == 0 && Cert.DisjointPairs[0].BRegion == 1) {
        const RegionCheck &R0 = Cert.Regions[0];
        const RegionCheck &R1 = Cert.Regions[1];
        Value *C0 = buildRegionCount(Builder, WrapperF, R0, SizeT, ReportPrecondFn, FuncNameStr);
        Value *C1 = buildRegionCount(Builder, WrapperF, R1, SizeT, ReportPrecondFn, FuncNameStr);
        Value *N0 = Builder.CreateGlobalString(R0.ParamName, ".pgs.p0");
        Value *N1 = Builder.CreateGlobalString(R1.ParamName, ".pgs.p1");
        auto nullPolicyOf = [](const RegionCheck &RC) -> int {
            return RC.AllowNull ? 2 : (RC.AllowNullWhenEmpty ? 1 : 0);
        };
        Builder.CreateCall(
            Check2RegionsDisjointFn,
            {WrapperF.getArg(R0.PtrParam), C0, ConstantInt::get(SizeT, R0.ElemSize),
             ConstantInt::get(SizeT, R0.Align), ConstantInt::get(I32Ty, R0.IsWrite ? 1 : 0),
             ConstantInt::get(I32Ty, nullPolicyOf(R0)),
             WrapperF.getArg(R1.PtrParam), C1, ConstantInt::get(SizeT, R1.ElemSize),
             ConstantInt::get(SizeT, R1.Align), ConstantInt::get(I32Ty, R1.IsWrite ? 1 : 0),
             ConstantInt::get(I32Ty, nullPolicyOf(R1)),
             FuncNameStr, N0, N1});
        Stats.BoundaryRegionChecks += 2;
        Stats.BoundaryDisjointChecks += 1;
    } else {
    // 1. Region checks
    SmallVector<Value *, 8> RegionCounts;
    RegionCounts.reserve(Cert.Regions.size());
    for (const RegionCheck &RC : Cert.Regions) {
        Value *PtrVal = WrapperF.getArg(RC.PtrParam);
        Value *CountVal = buildRegionCount(Builder, WrapperF, RC, SizeT, ReportPrecondFn, FuncNameStr);
        Value *EffectiveCount = CountVal;
        if (RC.AllowNull) {
            Value *IsNull = Builder.CreateICmpEQ(PtrVal, ConstantPointerNull::get(PtrTy));
            EffectiveCount = Builder.CreateSelect(IsNull, ConstantInt::get(SizeT, 0), CountVal);
        }
        RegionCounts.push_back(EffectiveCount);
        Value *ParamStr = Builder.CreateGlobalString(RC.ParamName, ".pgs.param");
        int NullPolicy = RC.AllowNull ? 2 : (RC.AllowNullWhenEmpty ? 1 : 0);
        Builder.CreateCall(
            CheckRegionFn,
            {PtrVal,
             CountVal,
             ConstantInt::get(SizeT, RC.ElemSize),
             ConstantInt::get(SizeT, RC.Align),
             ConstantInt::get(I32Ty, RC.IsWrite ? 1 : 0),
             ConstantInt::get(I32Ty, NullPolicy),
             FuncNameStr,
             ParamStr});
        Stats.BoundaryRegionChecks++;
    }

    // 1b. Struct-member region checks (safe to load fields because base structs were just checked;
    // use Align(1) so packed structs never cause unaligned load UB!)
    Type *I8Ty = Type::getInt8Ty(Ctx);
    SmallVector<Value *, 8> MemberPtrs;
    SmallVector<Value *, 8> MemberCounts;
    MemberPtrs.reserve(Cert.MemberRegions.size());
    MemberCounts.reserve(Cert.MemberRegions.size());
    for (const MemberRegionCheck &MC : Cert.MemberRegions) {
        Value *BasePtr = WrapperF.getArg(MC.BaseParam);
        Value *PtrSlot = Builder.CreateConstInBoundsGEP1_64(I8Ty, BasePtr, MC.PtrFieldOffset);
        Value *LoadedPtr = Builder.CreateAlignedLoad(PtrTy, PtrSlot, Align(1), "pgs.mptr");

        Value *CountVal = nullptr;
        if (MC.LenKind == "const") {
            CountVal = ConstantInt::get(SizeT, MC.LenConst);
        } else if (MC.LenKind == "param") {
            Value *Arg = WrapperF.getArg(MC.LenParam);
            CountVal = (Arg->getType() == SizeT) ? Arg : Builder.CreateZExtOrTrunc(Arg, SizeT);
        } else {
            Value *LenBase = WrapperF.getArg(MC.LenBaseParam);
            Value *LenSlot = Builder.CreateConstInBoundsGEP1_64(I8Ty, LenBase, MC.LenFieldOffset);
            IntegerType *FieldTy = IntegerType::get(Ctx, MC.LenFieldBits);
            Value *RawLen = Builder.CreateAlignedLoad(FieldTy, LenSlot, Align(1), "pgs.mlen");
            if (MC.LenFieldSigned) {
                Value *NonNeg = Builder.CreateICmpSGE(RawLen, ConstantInt::get(FieldTy, 0));
                BasicBlock *FailBB = BasicBlock::Create(Ctx, "pgs.mlen.neg", &WrapperF);
                BasicBlock *OkBB = BasicBlock::Create(Ctx, "pgs.mlen.ok", &WrapperF);
                Builder.CreateCondBr(NonNeg, OkBB, FailBB);
                Builder.SetInsertPoint(FailBB);
                Value *ExprStr = Builder.CreateGlobalString(MC.FieldName + " negative length", ".pgs.expr");
                Builder.CreateCall(ReportPrecondFn, {FuncNameStr, ExprStr});
                Builder.CreateUnreachable();
                Builder.SetInsertPoint(OkBB);
            }
            CountVal = (FieldTy == SizeT) ? RawLen : Builder.CreateZExt(RawLen, SizeT);
        }

        MemberPtrs.push_back(LoadedPtr);
        MemberCounts.push_back(CountVal);

        Value *FieldStr = Builder.CreateGlobalString(MC.FieldName, ".pgs.mparam");
        Builder.CreateCall(
            CheckRegionFn,
            {LoadedPtr,
             CountVal,
             ConstantInt::get(SizeT, MC.ElemSize),
             ConstantInt::get(SizeT, MC.Align),
             ConstantInt::get(I32Ty, MC.IsWrite ? 1 : 0),
             ConstantInt::get(I32Ty, MC.AllowNullWhenEmpty ? 1 : 0),
             FuncNameStr,
             FieldStr});
        Stats.BoundaryRegionChecks++;
    }

    // 1c. Pairwise disjointness involving member regions (against all top-level regions
    // including base struct itself, and against all other member regions when writable!)
    for (size_t mi = 0; mi < Cert.MemberRegions.size(); ++mi) {
        const MemberRegionCheck &MA = Cert.MemberRegions[mi];
        Value *NA = Builder.CreateGlobalString(MA.FieldName, ".pgs.mp1");
        for (size_t ri = 0; ri < Cert.Regions.size(); ++ri) {
            const RegionCheck &RB = Cert.Regions[ri];
            if (!MA.IsWrite && !RB.IsWrite)
                continue;
            Value *NB = Builder.CreateGlobalString(RB.ParamName, ".pgs.mp2");
            Builder.CreateCall(
                CheckDisjointFn,
                {MemberPtrs[mi], MemberCounts[mi], ConstantInt::get(SizeT, MA.ElemSize),
                 WrapperF.getArg(RB.PtrParam), RegionCounts[ri], ConstantInt::get(SizeT, RB.ElemSize),
                 FuncNameStr, NA, NB});
            Stats.BoundaryDisjointChecks++;
        }
        for (size_t mj = mi + 1; mj < Cert.MemberRegions.size(); ++mj) {
            const MemberRegionCheck &MB = Cert.MemberRegions[mj];
            if (!MA.IsWrite && !MB.IsWrite)
                continue;
            Value *NB = Builder.CreateGlobalString(MB.FieldName, ".pgs.mp2");
            Builder.CreateCall(
                CheckDisjointFn,
                {MemberPtrs[mi], MemberCounts[mi], ConstantInt::get(SizeT, MA.ElemSize),
                 MemberPtrs[mj], MemberCounts[mj], ConstantInt::get(SizeT, MB.ElemSize),
                 FuncNameStr, NA, NB});
            Stats.BoundaryDisjointChecks++;
        }
    }

    // 2. Pairwise disjointness checks
    for (const DisjointPair &DP : Cert.DisjointPairs) {
        const RegionCheck &RA = Cert.Regions[DP.ARegion];
        const RegionCheck &RB = Cert.Regions[DP.BRegion];
        Value *P1 = WrapperF.getArg(RA.PtrParam);
        Value *P2 = WrapperF.getArg(RB.PtrParam);
        Value *C1 = RegionCounts[DP.ARegion];
        Value *C2 = RegionCounts[DP.BRegion];
        Value *N1 = Builder.CreateGlobalString(RA.ParamName, ".pgs.p1");
        Value *N2 = Builder.CreateGlobalString(RB.ParamName, ".pgs.p2");
        Builder.CreateCall(
            CheckDisjointFn,
            {P1, C1, ConstantInt::get(SizeT, RA.ElemSize),
             P2, C2, ConstantInt::get(SizeT, RB.ElemSize),
             FuncNameStr, N1, N2});
        Stats.BoundaryDisjointChecks++;
    }
    } // end else (non-fused path)

    // 3. Scalar precondition checks
    for (const ScalarPrecond &SP : Cert.ScalarPreconds) {
        Value *Lhs = WrapperF.getArg(SP.LhsParam);
        CmpInst::Predicate Pred = parseCmpOp(SP.Op);
        bool IsSigned = CmpInst::isSigned(Pred);

        Value *Rhs = nullptr;
        if (SP.RhsKind == "const") {
            Rhs = ConstantInt::get(Lhs->getType(), static_cast<uint64_t>(SP.RhsConst),
                                   IsSigned);
        } else {
            Value *RawRhs = WrapperF.getArg(SP.RhsParam);
            if (SP.RhsKind == "param_offset") {
                IntegerType *WideTy = Type::getInt128Ty(Ctx);
                Lhs = Builder.CreateIntCast(Lhs, WideTy, SP.IsSigned);
                Value *WideRhs = Builder.CreateIntCast(RawRhs, WideTy, SP.IsSigned);
                Rhs = Builder.CreateAdd(WideRhs, ConstantInt::getSigned(WideTy, SP.RhsOffset),
                                        "pgs.rhs.off");
                // Even unsigned operands can yield a negative mathematical difference.
                Pred = ICmpInst::getSignedPredicate(Pred);
            } else if (RawRhs->getType() == Lhs->getType()) {
                Rhs = RawRhs;
            } else {
                unsigned MaxBits = std::max(
                    Lhs->getType()->getIntegerBitWidth(),
                    RawRhs->getType()->getIntegerBitWidth());
                IntegerType *WideTy = IntegerType::get(Ctx, MaxBits);
                Lhs = IsSigned ? Builder.CreateSExt(Lhs, WideTy)
                               : Builder.CreateZExt(Lhs, WideTy);
                Rhs = IsSigned ? Builder.CreateSExt(RawRhs, WideTy)
                               : Builder.CreateZExt(RawRhs, WideTy);
            }
        }

        Value *Cond = Builder.CreateICmp(Pred, Lhs, Rhs, "pgs.precond");
        BasicBlock *FailBB = BasicBlock::Create(Ctx, "pgs.precond.fail", &WrapperF);
        BasicBlock *ContBB = BasicBlock::Create(Ctx, "pgs.precond.ok", &WrapperF);
        Builder.CreateCondBr(Cond, ContBB, FailBB);

        Builder.SetInsertPoint(FailBB);
        Value *ExprStr = Builder.CreateGlobalString(SP.Text, ".pgs.expr");
        Builder.CreateCall(ReportPrecondFn, {FuncNameStr, ExprStr});
        Builder.CreateUnreachable();

        Builder.SetInsertPoint(ContBB);
        Stats.BoundaryScalarChecks++;
    }

    // 4. Tail-call verified internal implementation
    SmallVector<Value *, 8> CallArgs;
    for (Argument &Arg : WrapperF.args())
        CallArgs.push_back(&Arg);

    CallInst *Call = Builder.CreateCall(&VerifiedF, CallArgs);
    Call->setCallingConv(VerifiedF.getCallingConv());
    Call->setTailCallKind(CallInst::TCK_Tail);
    if (WrapperF.getReturnType()->isVoidTy())
        Builder.CreateRetVoid();
    else
        Builder.CreateRet(Call);

    return true;
}

void writeStatsJson(StringRef Path, StringRef SourcePath, const PgsStats &S) {
    std::error_code EC;
    raw_fd_ostream OS(Path, EC, sys::fs::OF_Text);
    if (EC)
        return;
    json::Object Obj;
    Obj["source_file"] = SourcePath;
    Obj["verified_functions"] = static_cast<int64_t>(S.VerifiedFunctions);
    Obj["unverified_functions"] = static_cast<int64_t>(S.UnverifiedFunctions);
    Obj["asan_elided_functions"] = static_cast<int64_t>(S.AsanElidedFunctions);
    Obj["ubsan_checks_removed"] = static_cast<int64_t>(S.UbsanChecksRemoved);
    Obj["ubsan_checks_kept"] = static_cast<int64_t>(S.UbsanChecksKept);
    Obj["boundary_region_checks"] = static_cast<int64_t>(S.BoundaryRegionChecks);
    Obj["boundary_disjoint_checks"] = static_cast<int64_t>(S.BoundaryDisjointChecks);
    Obj["boundary_scalar_checks"] = static_cast<int64_t>(S.BoundaryScalarChecks);
    Obj["internal_direct_calls"] = static_cast<int64_t>(S.InternalDirectCalls);
    OS << formatv("{0:2}\n", json::Value(std::move(Obj)));
}

static std::string sanitizeDiagnosticHint(StringRef Raw) {
    constexpr size_t MaxHintLen = 512;
    std::string Out;
    Out.reserve(std::min(Raw.size(), MaxHintLen));
    bool PrevSpace = true;
    bool Truncated = false;
    for (unsigned char C : Raw) {
        if (C < 0x20 || C == 0x7F || C == ' ') {
            if (!PrevSpace) {
                if (Out.size() >= MaxHintLen) {
                    Truncated = true;
                    break;
                }
                Out.push_back(' ');
                PrevSpace = true;
            }
        } else {
            if (Out.size() >= MaxHintLen) {
                Truncated = true;
                break;
            }
            Out.push_back(static_cast<char>(C));
            PrevSpace = false;
        }
    }
    while (!Out.empty() && Out.back() == ' ')
        Out.pop_back();
    if (Truncated && Out.size() > MaxHintLen - 3) {
        size_t Cut = MaxHintLen - 3;
        // Back up to a valid UTF-8 codepoint boundary so multi-byte paths are never split.
        while (Cut > 0 && (static_cast<unsigned char>(Out[Cut]) & 0xC0) == 0x80)
            --Cut;
        Out.resize(Cut);
        while (!Out.empty() && Out.back() == ' ')
            Out.pop_back();
        Out += "...";
    }
    return Out;
}

class ProofGuidedSanitizerPass
    : public PassInfoMixin<ProofGuidedSanitizerPass> {
    bool IsOptAtLeastO2;

public:
    explicit ProofGuidedSanitizerPass(bool OptAtLeastO2 = true)
        : IsOptAtLeastO2(OptAtLeastO2) {}

    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        bool StrictMode = PgsStrict;
        if (!StrictMode) {
            if (const char *Env = std::getenv("PGS_STRICT")) {
                if (StringRef(Env) == "1" || StringRef(Env) == "true")
                    StrictMode = true;
            }
        }

        std::string CertFile = PgsCertPath;
        if (CertFile.empty()) {
            if (const char *Env = std::getenv("PGS_CERT"))
                CertFile = Env;
        }
        if (CertFile.empty()) {
            if (StrictMode)
                report_fatal_error("PGS: -pgs-cert not specified in strict mode");
            return PreservedAnalyses::all();
        }

        std::string SrcFile = PgsSourceFile;
        if (SrcFile.empty()) {
            if (const char *Env = std::getenv("PGS_SOURCE_FILE"))
                SrcFile = Env;
        }
        if (SrcFile.empty())
            SrcFile = M.getSourceFileName();
        SmallString<256> RealSrc;
        if (sys::fs::real_path(SrcFile, RealSrc)) {
            if (StrictMode)
                report_fatal_error(Twine("PGS: cannot resolve source file: ") + SrcFile);
            return PreservedAnalyses::all();
        }

        std::string KeyFile = PgsKeyFile;
        if (KeyFile.empty()) {
            if (const char *Env = std::getenv("PGS_KEY_FILE"))
                KeyFile = Env;
        }

        FileCert FCert;
        std::string ErrMsg;
        if (!loadFileCert(CertFile, RealSrc, KeyFile, FCert, ErrMsg)) {
            if (StrictMode)
                report_fatal_error(Twine("PGS: ") + ErrMsg);
            errs() << "PGS warning (fail-closed, keeping full ASan+UBSan): "
                   << ErrMsg << "\n";
            return PreservedAnalyses::all();
        }

        // Verify preprocessed TU SHA-256 when provided/required, plus raw source SHA-256.
        std::string ProvidedTuSha = PgsTuSha256;
        if (ProvidedTuSha.empty()) {
            if (const char *Env = std::getenv("PGS_TU_SHA256"))
                ProvidedTuSha = Env;
        }
        if (!FCert.TuSha256.empty()) {
            if (ProvidedTuSha.empty() || ProvidedTuSha != FCert.TuSha256) {
                std::string Msg = "TU SHA-256 mismatch for " + std::string(RealSrc) +
                                  " (expected " + FCert.TuSha256 + ", actual " +
                                  (ProvidedTuSha.empty() ? "<none>" : ProvidedTuSha) + ")";
                std::string Hint;
                if (ProvidedTuSha.empty()) {
                    Hint = "compile via pgs-cc/pgs-cxx or pass PGS_TU_SHA256";
                } else if (const char *EnvHint = std::getenv("PGS_TU_MISMATCH_HINT")) {
                    Hint = sanitizeDiagnosticHint(EnvHint);
                }
                if (Hint.empty()) {
                    Hint = "check compiler flags (-std=..., -D..., -I..., ABI flags) or "
                           "header/source changes; pass matching flags to pgs-verify "
                           "(e.g. pgs-verify ... -- <cflags>)";
                }
                Msg += "; hint: " + Hint;
                if (StrictMode)
                    report_fatal_error(Twine("PGS: ") + Msg);
                errs() << "PGS warning (fail-closed, keeping full ASan+UBSan): "
                       << Msg << "\n";
                return PreservedAnalyses::all();
            }
        } else {
            std::string ActualSha;
            if (!computeFileSha256(RealSrc, ActualSha) || ActualSha != FCert.Sha256) {
                std::string Msg = "SHA-256 mismatch for " + std::string(RealSrc) +
                                  " (expected " + FCert.Sha256 + ", actual " + ActualSha + ")";
                if (StrictMode)
                    report_fatal_error(Twine("PGS: ") + Msg);
                errs() << "PGS warning (fail-closed, keeping full ASan+UBSan): "
                       << Msg << "\n";
                return PreservedAnalyses::all();
            }
        }

        PgsStats Stats;
        DenseMap<Function *, Function *> VerifiedMap;
        SmallVector<std::pair<Function *, const FuncCert *>, 8> Worklist;

        // Pre-validate EVERY candidate function BEFORE cloning or rewriting any IR.
        for (Function &F : M) {
            if (F.isDeclaration())
                continue;
            auto It = FCert.Functions.find(F.getName());
            if (It == FCert.Functions.end() || !It->second.Verified) {
                Stats.UnverifiedFunctions++;
                continue;
            }
            const FuncCert &FC = It->second;
            if (FC.RequiresOpt2 && !IsOptAtLeastO2) {
                Stats.UnverifiedFunctions++;
                continue;
            }
            if (!validateWrapperInputs(F, FC)) {
                if (StrictMode)
                    report_fatal_error(Twine("PGS: certificate validation failed for ") +
                                       F.getName());
                errs() << "PGS warning: certificate validation failed for " << F.getName()
                       << " (fail-closed)\n";
                Stats.UnverifiedFunctions++;
                continue;
            }
            Worklist.push_back({&F, &FC});
        }

        // Phase 1: Clone verified functions and strip proven checks inside clones.
        bool AnyAsanElided = false;
        for (auto &[F, FC] : Worklist) {
            ValueToValueMapTy VMap;
            Function *VerifiedF = CloneFunction(F, VMap);
            VerifiedF->setName("__pgs_verified_" + F->getName());
            VerifiedF->setLinkage(GlobalValue::InternalLinkage);

            if (FC->ProvenClasses.contains("memory_safety")) {
                VerifiedF->removeFnAttr(Attribute::SanitizeAddress);
                VerifiedF->removeFnAttr(Attribute::SanitizeHWAddress);
                if (VerifiedF->hasFnAttribute(Attribute::AlwaysInline)) {
                    VerifiedF->removeFnAttr(Attribute::AlwaysInline);
                    VerifiedF->addFnAttr(Attribute::InlineHint);
                }
                AnyAsanElided = true;
                Stats.AsanElidedFunctions++;
            }

            StringSet<> AllowedHandlers = buildAllowedUbsanHandlers(FC->ProvenClasses);
            eliminateProvenUbsanChecks(*VerifiedF, AllowedHandlers, Stats);

            VerifiedMap[F] = VerifiedF;
            Stats.VerifiedFunctions++;
        }

        // If any function in this module elides ASan, demote AlwaysInline -> InlineHint on
        // functions that retain SanitizeAddress so LLVM's AlwaysInliner cannot force-inline an
        // ASan-instrumented callee into an ASan-elided caller (which would drop the callee's ASan).
        if (AnyAsanElided) {
            for (Function &F : M) {
                if (!F.isDeclaration() &&
                    (F.hasFnAttribute(Attribute::SanitizeAddress) ||
                     F.hasFnAttribute(Attribute::SanitizeHWAddress)) &&
                    F.hasFnAttribute(Attribute::AlwaysInline)) {
                    F.removeFnAttr(Attribute::AlwaysInline);
                    F.addFnAttr(Attribute::InlineHint);
                }
            }
        }

        // Phase 2: Rewrite verified-to-verified direct calls to internal entries
        // (only when caller and callee have matching memory_safety ASan-elision status).
        DenseMap<Function *, const FuncCert *> CertMap;
        for (auto &[F, FC] : Worklist)
            CertMap[F] = FC;
        for (auto &[OrigF, VerifiedF] : VerifiedMap) {
            bool CallerElidesAsan = CertMap[OrigF]->ProvenClasses.contains("memory_safety");
            for (BasicBlock &BB : *VerifiedF) {
                for (Instruction &I : BB) {
                    auto *CB = dyn_cast<CallBase>(&I);
                    if (!CB)
                        continue;
                    Function *Callee = CB->getCalledFunction();
                    if (!Callee)
                        continue;
                    auto It = VerifiedMap.find(Callee);
                    if (It != VerifiedMap.end()) {
                        bool CalleeElidesAsan = CertMap[Callee]->ProvenClasses.contains("memory_safety");
                        if (CallerElidesAsan == CalleeElidesAsan) {
                            CB->setCalledFunction(It->second);
                            Stats.InternalDirectCalls++;
                        }
                    }
                }
            }
        }

        // Phase 3: Replace public entry bodies with single-entry bulk boundary guard wrappers
        // and verify IR integrity on every transformed function.
        for (auto &[F, FC] : Worklist) {
            Function *VerifiedF = VerifiedMap[F];
            emitBoundaryWrapper(*F, *VerifiedF, *FC, Stats);
            if (verifyFunction(*VerifiedF, &errs()) || verifyFunction(*F, &errs())) {
                report_fatal_error(Twine("PGS internal error: LLVM IR verification failed for ") +
                                   F->getName());
            }
        }

        std::string StatsFile = PgsStatsPath;
        if (StatsFile.empty()) {
            if (const char *Env = std::getenv("PGS_STATS"))
                StatsFile = Env;
        }
        if (!StatsFile.empty())
            writeStatsJson(StatsFile, RealSrc, Stats);

        return VerifiedMap.empty() ? PreservedAnalyses::all()
                                   : PreservedAnalyses::none();
    }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo
llvmGetPassPluginInfo() {
    return {
        LLVM_PLUGIN_API_VERSION,
        "ProofGuidedSanitizer",
        "0.8.0",
        [](PassBuilder &PB) {
            PB.registerPipelineStartEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel Level) {
                    bool OptAtLeastO2 =
                        (Level != OptimizationLevel::O0 &&
                         Level != OptimizationLevel::O1);
                    MPM.addPass(ProofGuidedSanitizerPass(OptAtLeastO2));
                });
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                    if (Name == "pgs") {
                        MPM.addPass(ProofGuidedSanitizerPass());
                        return true;
                    }
                    return false;
                });
        }};
}
