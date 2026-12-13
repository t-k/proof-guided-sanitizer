#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Plugins/PassPlugin.h"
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
    std::string LenKind; // "param" | "const"
    unsigned LenParam = 0;
    uint64_t LenConst = 0;
    uint64_t ElemSize = 1;
    uint64_t Align = 1;
    bool IsWrite = false;
    bool AllowNullWhenEmpty = false;
};

struct DisjointPair {
    unsigned ARegion = 0;
    unsigned BRegion = 0;
};

struct ScalarPrecond {
    unsigned LhsParam = 0;
    std::string Op; // "eq","ne","ult","ule","ugt","uge","slt","sle","sgt","sge"
    std::string RhsKind; // "const" | "param"
    int64_t RhsConst = 0;
    unsigned RhsParam = 0;
    std::string Text;
};

struct FuncCert {
    std::string Name;
    bool Verified = false;
    unsigned ParamCount = 0;
    StringSet<> ProvenClasses;
    std::vector<RegionCheck> Regions;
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

bool computeFileSha256(StringRef Path, std::string &OutHex) {
    auto BufOrErr = MemoryBuffer::getFile(Path);
    if (!BufOrErr)
        return false;
    auto Digest = SHA256::hash(arrayRefFromStringRef((*BufOrErr)->getBuffer()));
    OutHex = toLowerHex(Digest);
    return true;
}

bool parseFuncCert(StringRef Name, const json::Object &Obj, FuncCert &Out) {
    Out.Name = Name.str();
    auto Status = Obj.getString("status");
    if (!Status || *Status != "verified") {
        Out.Verified = false;
        return true;
    }
    auto ParamCount = Obj.getInteger("param_count");
    if (!ParamCount || *ParamCount < 0)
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
        if (*PtrP < 0 || *ESize <= 0 || *Align <= 0 || ((*Align & (*Align - 1)) != 0))
            return false;
        RC.PtrParam = static_cast<unsigned>(*PtrP);
        RC.ParamName = PName->str();
        RC.LenKind = LKind->str();
        RC.ElemSize = static_cast<uint64_t>(*ESize);
        RC.Align = static_cast<uint64_t>(*Align);
        RC.IsWrite = *IsW;
        RC.AllowNullWhenEmpty = *AllowNull;
        if (RC.LenKind == "param") {
            auto LP = RO->getInteger("len_param");
            if (!LP || *LP < 0)
                return false;
            RC.LenParam = static_cast<unsigned>(*LP);
        } else if (RC.LenKind == "const") {
            auto LC = RO->getInteger("len_const");
            if (!LC || *LC < 0)
                return false;
            RC.LenConst = static_cast<uint64_t>(*LC);
        } else {
            return false;
        }
        Out.Regions.push_back(std::move(RC));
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
        if (!Lhs || *Lhs < 0 || !Op || !RKind || !Text)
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
        } else if (SP.RhsKind == "param") {
            auto RP = SO->getInteger("rhs_param");
            if (!RP || *RP < 0)
                return false;
            SP.RhsParam = static_cast<unsigned>(*RP);
        } else {
            return false;
        }
        Out.ScalarPreconds.push_back(std::move(SP));
    }

    Out.Verified = true;
    return true;
}

bool loadFileCert(StringRef CertPath, StringRef RealSourcePath, FileCert &Out,
                  std::string &ErrMsg) {
    auto BufOrErr = MemoryBuffer::getFile(CertPath);
    if (!BufOrErr) {
        ErrMsg = "could not open certificate: " + CertPath.str();
        return false;
    }
    auto Parsed = json::parse((*BufOrErr)->getBuffer());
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
    if (!Version || *Version != 1) {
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
    if (!Sha || Sha->size() != 64) {
        ErrMsg = "missing or malformed sha256 in certificate";
        return false;
    }
    Out.Sha256 = Sha->str();

    if (auto TuSha = FileObj->getString("tu_sha256")) {
        if (TuSha->size() != 64) {
            ErrMsg = "malformed tu_sha256 in certificate";
            return false;
        }
        Out.TuSha256 = TuSha->str();
    }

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
        if (isa<UnreachableInst>(&I) || isa<BranchInst>(&I))
            continue;
        // Allow pure casts/GEPs/computations that prepare handler arguments.
        if (I.mayHaveSideEffects() || I.mayReadFromMemory())
            return false;
    }
    return true;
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
            if (AllowedHandlers.contains(Name)) {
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
        if (auto *BI = dyn_cast<BranchInst>(HandlerBB->getTerminator())) {
            if (BI->isUnconditional())
                RecoverContBB = BI->getSuccessor(0);
            else {
                Stats.UbsanChecksKept++;
                continue;
            }
        } else if (!isa<UnreachableInst>(HandlerBB->getTerminator())) {
            Stats.UbsanChecksKept++;
            continue;
        }

        SmallVector<BasicBlock *, 4> Preds(predecessors(HandlerBB));
        bool AnyRewritten = false;
        for (BasicBlock *Pred : Preds) {
            auto *BI = dyn_cast<BranchInst>(Pred->getTerminator());
            if (!BI || !BI->isConditional())
                continue;
            BasicBlock *OtherSucc = nullptr;
            if (BI->getSuccessor(0) == HandlerBB &&
                BI->getSuccessor(1) != HandlerBB) {
                OtherSucc = BI->getSuccessor(1);
            } else if (BI->getSuccessor(1) == HandlerBB &&
                       BI->getSuccessor(0) != HandlerBB) {
                OtherSucc = BI->getSuccessor(0);
            } else {
                continue;
            }
            if (RecoverContBB && RecoverContBB != OtherSucc)
                continue;

            // Update PHI nodes in HandlerBB before removing the incoming edge!
            HandlerBB->removePredecessor(Pred);
            // Replace conditional branch with unconditional branch to safe path.
            IRBuilder<> Builder(BI);
            Builder.CreateBr(OtherSucc);
            BI->eraseFromParent();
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
                        const RegionCheck &RC, Type *SizeT) {
    if (RC.LenKind == "const") {
        return ConstantInt::get(SizeT, RC.LenConst);
    }
    Value *Arg = F.getArg(RC.LenParam);
    if (Arg->getType() == SizeT)
        return Arg;
    if (Arg->getType()->isIntegerTy())
        return Builder.CreateZExtOrTrunc(Arg, SizeT);
    return nullptr;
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

    // Track which pointer parameters are covered by at least one RegionCheck.
    SmallVector<bool, 8> PtrCovered(F.arg_size(), false);
    for (const RegionCheck &RC : Cert.Regions) {
        if (RC.PtrParam >= F.arg_size())
            return false;
        if (!F.getArg(RC.PtrParam)->getType()->isPointerTy())
            return false;
        PtrCovered[RC.PtrParam] = true;
        if (RC.LenKind == "param") {
            if (RC.LenParam >= F.arg_size())
                return false;
            if (!F.getArg(RC.LenParam)->getType()->isIntegerTy())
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
            bool IsSigned = CmpInst::isSigned(Pred) || SP.RhsConst < 0;
            if (!constFitsIntType(SP.RhsConst, LhsBits, IsSigned))
                return false;
        } else {
            if (SP.RhsParam >= F.arg_size() ||
                !F.getArg(SP.RhsParam)->getType()->isIntegerTy())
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

    // Preserve original linkage, visibility, and calling convention across deleteBody()!
    GlobalValue::LinkageTypes SavedLinkage = WrapperF.getLinkage();
    GlobalValue::VisibilityTypes SavedVis = WrapperF.getVisibility();
    CallingConv::ID SavedCC = WrapperF.getCallingConv();

    WrapperF.deleteBody();
    WrapperF.setLinkage(SavedLinkage);
    WrapperF.setVisibility(SavedVis);
    WrapperF.setCallingConv(SavedCC);
    WrapperF.removeFnAttr(Attribute::SanitizeAddress);
    WrapperF.removeFnAttr(Attribute::SanitizeHWAddress);

    BasicBlock *EntryBB = BasicBlock::Create(Ctx, "pgs.entry", &WrapperF);
    IRBuilder<> Builder(EntryBB);

    Value *FuncNameStr = Builder.CreateGlobalString(WrapperF.getName(), ".pgs.fn");

    // 1. Region checks
    SmallVector<Value *, 8> RegionCounts;
    RegionCounts.reserve(Cert.Regions.size());
    for (const RegionCheck &RC : Cert.Regions) {
        Value *PtrVal = WrapperF.getArg(RC.PtrParam);
        Value *CountVal = buildRegionCount(Builder, WrapperF, RC, SizeT);
        RegionCounts.push_back(CountVal);
        Value *ParamStr = Builder.CreateGlobalString(RC.ParamName, ".pgs.param");
        Builder.CreateCall(
            CheckRegionFn,
            {PtrVal,
             CountVal,
             ConstantInt::get(SizeT, RC.ElemSize),
             ConstantInt::get(SizeT, RC.Align),
             ConstantInt::get(I32Ty, RC.IsWrite ? 1 : 0),
             ConstantInt::get(I32Ty, RC.AllowNullWhenEmpty ? 1 : 0),
             FuncNameStr,
             ParamStr});
        Stats.BoundaryRegionChecks++;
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
            if (RawRhs->getType() == Lhs->getType()) {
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

class ProofGuidedSanitizerPass
    : public PassInfoMixin<ProofGuidedSanitizerPass> {
public:
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        std::string CertFile = PgsCertPath;
        if (CertFile.empty()) {
            if (const char *Env = std::getenv("PGS_CERT"))
                CertFile = Env;
        }
        if (CertFile.empty()) {
            if (PgsStrict)
                report_fatal_error("PGS: -pgs-cert not specified in strict mode");
            return PreservedAnalyses::all();
        }

        std::string SrcFile = PgsSourceFile.empty() ? M.getSourceFileName()
                                                    : std::string(PgsSourceFile);
        SmallString<256> RealSrc;
        if (sys::fs::real_path(SrcFile, RealSrc)) {
            if (PgsStrict)
                report_fatal_error(Twine("PGS: cannot resolve source file: ") + SrcFile);
            return PreservedAnalyses::all();
        }

        FileCert FCert;
        std::string ErrMsg;
        if (!loadFileCert(CertFile, RealSrc, FCert, ErrMsg)) {
            if (PgsStrict)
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
                if (PgsStrict)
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
                if (PgsStrict)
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
            if (!validateWrapperInputs(F, FC)) {
                errs() << "PGS warning: certificate validation failed for " << F.getName()
                       << " (fail-closed)\n";
                Stats.UnverifiedFunctions++;
                continue;
            }
            Worklist.push_back({&F, &FC});
        }

        // Phase 1: Clone verified functions and strip proven checks inside clones.
        for (auto &[F, FC] : Worklist) {
            ValueToValueMapTy VMap;
            Function *VerifiedF = CloneFunction(F, VMap);
            VerifiedF->setName("__pgs_verified_" + F->getName());
            VerifiedF->setLinkage(GlobalValue::InternalLinkage);

            if (FC->ProvenClasses.contains("memory_safety")) {
                VerifiedF->removeFnAttr(Attribute::SanitizeAddress);
                VerifiedF->removeFnAttr(Attribute::SanitizeHWAddress);
                Stats.AsanElidedFunctions++;
            }

            StringSet<> AllowedHandlers = buildAllowedUbsanHandlers(FC->ProvenClasses);
            eliminateProvenUbsanChecks(*VerifiedF, AllowedHandlers, Stats);

            VerifiedMap[F] = VerifiedF;
            Stats.VerifiedFunctions++;
        }

        // Phase 2: Rewrite verified-to-verified direct calls to internal entries.
        for (auto &[OrigF, VerifiedF] : VerifiedMap) {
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
                        CB->setCalledFunction(It->second);
                        Stats.InternalDirectCalls++;
                    }
                }
            }
        }

        // Phase 3: Replace public entry bodies with O(1) boundary guard wrappers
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
        "0.2.0",
        [](PassBuilder &PB) {
            PB.registerPipelineStartEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel) {
                    MPM.addPass(ProofGuidedSanitizerPass());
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
