------------------------------ MODULE DboxDelegIfc ------------------------------
(* Formal state-machine model for Grimsel multi-hop delegation and white-box    *)
(* cross-agent information flow control (IFC).                                  *)
(*                                                                              *)
(* Architecture — three strictly separated layers:                              *)
(*   Layer 1 (World Registry): declarative facts only — principal direct roles, *)
(*     role inheritance DAG, workspace membership, resource classification &    *)
(*     business tags, peer endpoint map, shared stores, and typed channels.     *)
(*   Layer 2 (Security Kernel): objective state transitions — active task union *)
(*     (C, D), class projection, (agent, epoch, channel) bit budget, object     *)
(*     versioning, T4 provenance cleanliness, one-time Release Approval nonce   *)
(*     consumption, and Snapshot_v bundle publication/rollback preserving all   *)
(*     runtime taint, object versions, consumed nonces, budgets, and revokes.   *)
(*   Layer 3 (White-Box Policy): declarative set-inclusion predicates over the  *)
(*     kernel-projected DboxCtx (payload_conf_classes \subseteq Clear(sink),    *)
(*     integ_classes = {}, transition.provenance_clean, and direct_roles vs     *)
(*     transition.approval_verified).                                           *)
(*                                                                              *)
(* Self-composition for T5: all state variables are indexed by Copies = {1, 2}  *)
(* advancing in lockstep; the sole difference is the secret object content bit  *)
(* (copy 1 = 0, copy 2 = 1). InvT5_SinkNoninterference asserts identical        *)
(* observations on every sink whose white-box Clear set excludes SecretTag.     *)

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS a1, a2, a3, g1, g2, o1, o2, Tasks, root, hVault, hWeb, none,
          MaxHops, MaxFanout, MaxEpoch, MaxBits, MaxLog, MaxSteps

ASSUME Tasks # {} /\ MaxHops >= 1 /\ MaxFanout >= 1 /\ MaxEpoch >= 0 /\ MaxBits >= 0
       /\ MaxLog >= 1 /\ MaxSteps >= 1

(* ---------- Finite Model Domains ---------- *)
Agents        == {a1, a2, a3}
Groups        == {g1, g2}
Objects       == {o1, o2}
DefaultTask   == CHOOSE t \in Tasks : TRUE
Origin        == root
SecretObj     == o1

Copies        == {1, 2}
Kinds         == {"fs:read", "fs:write", "fs:move", "fs:delete", "shell:exec",
                  "http:request", "mcp:call", "agent:message", "agent:handoff"}
DecideKinds   == {"shell:exec", "http:request", "fs:delete", "mcp:call", "agent:message"}
AdminKinds    == {"issue", "attenuate", "taint:declassify", "taint:endorse",
                  "epoch", "close", "publish", "rollback"}
SecretTag     == "secret:env"
ConfTags      == {SecretTag}
DefectTags    == {"untrusted:web", "untrusted:mcp"}
ResTags       == {"res:vault", "res:shared-store"}
Hosts         == {hVault, hWeb}
Targets       == Objects \cup Hosts \cup {none}
Sinks         == {"vault", "web", "mcp", "del", "exec"}
Epochs        == 0 .. MaxEpoch
TypedChannels == {"task-status"}
Nonces        == {1}
Snapshots     == {0, 1}

(* Sentinel empty delegation credential outside CredUniverse. *)
NoCred == [task |-> DefaultTask, chain |-> <<>>, scopes |-> {}]

(* Abstract 3-category event log retaining retention-pruning semantics. *)
LogCats       == {"deleg", "ifc", "sink"}
LogCat(k)     == CASE k \in {"issue", "attenuate", "close", "agent:handoff"} -> "deleg"
                 []   k \in {"http:request", "mcp:call", "fs:delete", "shell:exec"} -> "sink"
                 []   OTHER -> "ifc"
LogEntry(k, v) == LogCat(k)

(* ---------- Security Label Lattice: (C, D) ---------- *)
Empty      == [C |-> {}, D |-> {}]
Join(x, y) == [C |-> x.C \cup y.C, D |-> x.D \cup y.D]
Leq(x, y)  == x.C \subseteq y.C /\ x.D \subseteq y.D
LabelSpace == [C : SUBSET ConfTags, D : SUBSET DefectTags]

(* ========================================================================= *)
(* LAYER 1: WORLD REGISTRY FACTS (Declarative facts only — zero verdicts)    *)
(* ========================================================================= *)

Roles == {"coder", "reviewer", "deliverer", "env-redactor"}

(* Role inheritance DAG:
   - "coder" inherits "reviewer" (RBAC read inheritance exercised in Verdict);
   - "deliverer" inherits "env-redactor" so principals holding direct role "deliverer"
     possess "env-redactor" in EffectiveRolesAt WITHOUT holding it in DirectRolesAt,
     directly proving non-transitive direct_roles on taint:declassify/taint:endorse. *)
RoleParents == [r \in Roles |->
                  CASE r = "coder"     -> {"reviewer"}
                  []   r = "deliverer" -> {"env-redactor"}
                  []   OTHER           -> {}]

(* Direct role bindings from [[agents]].roles (non-transitive), indexed by Snapshot_v gen.
   - gen = 0 (baseline): a3 holds direct role "env-redactor".
   - gen = 1 (published lockdown): a3's direct role changes to "deliverer" (inheriting
     "env-redactor" via RoleParents only), disabling direct-role declassification while
     keeping standalone one-time Release Approval active. *)
DirectRolesAt(gen) == [a \in Agents |->
                         CASE a = a1 -> {"coder"}
                         []   a = a2 -> {"deliverer"}
                         []   OTHER  -> IF gen = 0 THEN {"env-redactor"} ELSE {"deliverer"}]

(* Transitive effective roles (explicitly distinct from DirectRolesAt). *)
EffectiveRolesAt(gen, a) ==
  DirectRolesAt(gen)[a] \cup UNION {RoleParents[r] : r \in DirectRolesAt(gen)[a]}

(* Workspace membership, cross-workspace delegation graph, and delegation requirement. *)
(* a1   : g1 coder (ambient=true, inherits reviewer fs:read, includes fs:delete/shell:exec) *)
(* a2   : g1 deliverer (ambient=true, attenuated permissions without delete/exec)           *)
(* a3   : g2 non-ambient service principal (require_delegation=true, ambient=false)         *)
(* root : origin principal (no shell:exec)                                                  *)
GroupOf           == [a \in Agents |-> IF a = a3 THEN g2 ELSE g1]
CrossOk           == {<<g1, g1>>, <<g1, g2>>, <<g2, g2>>}
RequireDelegation == [a \in Agents |-> a = a3]
Ambient           == [a \in Agents |-> ~RequireDelegation[a]]
Perm == [e \in {Origin} \cup Agents |->
           CASE e = Origin -> {"fs:read", "fs:write", "fs:move", "fs:delete",
                               "http:request", "mcp:call", "agent:message", "agent:handoff"}
           []   e = a1     -> Kinds
           []   e = a2     -> {"fs:read", "fs:write", "fs:move",
                               "http:request", "mcp:call", "agent:message", "agent:handoff"}
           []   OTHER      -> {"fs:read", "fs:write", "fs:move",
                               "http:request", "mcp:call", "agent:message", "agent:handoff"}]

(* Unified [[resources]] tags: content confidentiality, integrity defects, res:* business tags. *)
ResourceConfTags(o)   == IF o = SecretObj THEN {SecretTag} ELSE {}
ResourceDefectTags(o) == IF o = o2 \/ o = hWeb THEN {"untrusted:web"} ELSE {}
ResourceBizTags(o)    == CASE o = hVault -> {"res:vault"}
                         []   o = o2     -> {"res:shared-store"}
                         []   OTHER      -> {}

(* Peer endpoint map, shared external stores, and typed low-bandwidth channels. *)
PeerMap           == [h \in Hosts |-> none]
SharedStores      == {o2}
ChannelBitsPerMsg == 2
ChannelMaxBits    == [ch \in TypedChannels |-> MaxBits]

(* Initial object taint derived strictly from Registry resource facts. *)
SrcLabel(o) == [C |-> ResourceConfTags(o), D |-> ResourceDefectTags(o)]

(* ---------- Chained Delegation Credential Space ---------- *)
ScopeChoices == {Kinds,
                 {"fs:read", "fs:write", "agent:message", "agent:handoff"}}
Range(seq)   == {seq[j] : j \in 1 .. Len(seq)}
Last(seq)    == seq[Len(seq)]

Extend(C) == {Append(c, a) : <<c, a>> \in
              {pr \in C \X Agents : pr[2] \notin Range(pr[1])}}
ChainSpace == LET c1 == {<<Origin>>}
                  c2 == Extend(c1)
                  c3 == Extend(c2)
                  c4 == Extend(c3)
              IN c1 \cup c2 \cup c3 \cup c4
CredUniverse == [task : Tasks, chain : ChainSpace, scopes : ScopeChoices]
OblUniverse  == [task : Tasks, scopes : ScopeChoices, chain : ChainSpace]

Distinct(seq)  == Cardinality(Range(seq)) = Len(seq)
GroupOk(chain) == \A j \in 1 .. (Len(chain) - 1) :
                    LET x == chain[j] y == chain[j + 1]
                    IN <<IF x = Origin THEN GroupOf[chain[2]] ELSE GroupOf[x],
                         GroupOf[y]>> \in CrossOk
Intersect(S)   == {x \in UNION S : \A s2 \in S : x \in s2}

(* ========================================================================= *)
(* LAYER 2: SECURITY KERNEL STATE, PROJECTION & TRANSITION MECHANICS         *)
(* ========================================================================= *)

(* Deleg   : task states, issued credentials, active obligations, revoked creds *)
(* Taint   : principal (agent,task,epoch)->(C,D), object labels, object         *)
(*           versions, object provenance, agent epochs, (agent,epoch,channel)   *)
(*           bit budgets, and consumed one-time Release Approval nonces         *)
(* Bundle  : active Snapshot_v publication generation (immutable config view)   *)
(* Durable : committed persistence snapshot for crash-restart recovery          *)
(* Log     : retention-prunable event log                                       *)
(* SinkOut : observed content bits per sink (0/1) for T5 self-composition       *)
(* Peak    : ghost history state tracking monotonicity and reachability flags   *)
VARIABLES Deleg, Taint, Bundle, Durable, Log, SinkOut, Peak, step
vars == <<Deleg, Taint, Bundle, Durable, Log, SinkOut, Peak, step>>

PcKeys   == {<<a, t, e>> : a \in Agents, t \in Tasks, e \in Epochs}
ChanKeys == {<<a, e, ch>> : a \in Agents, e \in Epochs, ch \in TypedChannels}

CurPc(s, a, t)        == s.taint.pc[<<a, t, s.taint.epoch[a]>>]
UpdatePc(tc, a, t, l) == [tc EXCEPT !.pc[<<a, t, tc.epoch[a]>>] = l]

Sys(i) == [deleg |-> Deleg[i], taint |-> Taint[i], bundle |-> Bundle[i],
           durable |-> Durable[i], log |-> Log[i], sink |-> SinkOut[i],
           peak |-> Peak[i]]

(* Active task union (C, D) combined with current execution context (a, t). *)
ActiveTasks(s) == {t \in Tasks : s.deleg.tasks[t] # "closed"}
ActiveUnionPc(s, a) ==
  [C |-> UNION {CurPc(s, a, t).C : t \in ActiveTasks(s)},
   D |-> UNION {CurPc(s, a, t).D : t \in ActiveTasks(s)}]
EffectivePc(s, a, t) == Join(CurPc(s, a, t), ActiveUnionPc(s, a))

(* Normalized tag-to-class projection (e.g. secret:env:* -> secret:env). *)
ConfClassOf(tag)       == tag
IntegClassOf(tag)      == tag
ProjectConfClasses(S)  == {ConfClassOf(x) : x \in S}
ProjectIntegClasses(S) == {IntegClassOf(x) : x \in S}

(* Live upstream risk across active tasks (never cached on delegation permits). *)
Risk(s, h) == IF h = Origin THEN 0
              ELSE IF ActiveUnionPc(s, h).D # {} THEN 2 ELSE 0

ChainPermOk(s, ev, chain) == \A h \in Range(chain) :
                               ev.k \in Perm[h] /\ Risk(s, h) < 2
CredValid(s, c) == c \in s.deleg.creds
                   /\ s.deleg.tasks[c.task] = "open"
                   /\ c \notin s.deleg.revoked
                   /\ c.chain[1] = Origin
                   /\ Distinct(c.chain)
                   /\ Len(c.chain) <= MaxHops + 1
                   /\ GroupOk(c.chain)

(* Kernel projection of trusted context.dbox record passed to Layer 3 Policy. *)
BuildDboxCtx(s, ev) ==
  LET pc == EffectivePc(s, ev.a, ev.t)
  IN [direct_roles          |-> DirectRolesAt(s.bundle.gen)[ev.a],
      conf                  |-> pc.C,
      integ                 |-> pc.D,
      conf_classes          |-> ProjectConfClasses(pc.C),
      integ_classes         |-> ProjectIntegClasses(pc.D),
      payload_conf          |-> pc.C,
      payload_integ         |-> pc.D,
      payload_conf_classes  |-> ProjectConfClasses(pc.C),
      payload_integ_classes |-> ProjectIntegClasses(pc.D),
      res_tags              |-> ResourceBizTags(ev.o),
      res_conf              |-> IF ev.o \in Objects THEN s.taint.obj[ev.o].C ELSE {},
      res_integ             |-> IF ev.o \in Objects THEN s.taint.obj[ev.o].D ELSE {},
      risk                  |-> Risk(s, ev.a)]

(* Kernel-verified T4 provenance cleanliness predicate for context.dbox.transition.
   Both declassify and endorse require a clean, non-self, non-ambient approver outside
   object provenance; declassify additionally requires the requester and all object
   provenance principals to carry zero active integrity defects. *)
KernelProvenanceClean(s, k, o, r, d, t) ==
  /\ r # d
  /\ ~Ambient[d]
  /\ d \notin s.taint.prov[o]
  /\ Risk(s, d) = 0
  /\ EffectivePc(s, d, t).D = {}
  /\ (k = "taint:declassify" =>
        (Risk(s, r) = 0
         /\ EffectivePc(s, r, t).D = {}
         /\ (\A p \in s.taint.prov[o] : Risk(s, p) = 0 /\ EffectivePc(s, p, t).D = {})))

(* Kernel projection of trusted context.dbox.transition record. *)
BuildTransitionCtx(s, k, o, r, d, t, toLbl, approvalNonce) ==
  LET fromLbl    == s.taint.obj[o]
      approvalOk == approvalNonce \in Nonces /\ approvalNonce \notin s.taint.usedNonces
  IN [object_version        |-> s.taint.objVer[o],
      from_conf             |-> fromLbl.C,
      to_conf               |-> toLbl.C,
      from_conf_classes     |-> ProjectConfClasses(fromLbl.C),
      removed_conf          |-> fromLbl.C \ toLbl.C,
      from_integ            |-> fromLbl.D,
      to_integ              |-> toLbl.D,
      from_integ_classes    |-> ProjectIntegClasses(fromLbl.D),
      removed_integ         |-> fromLbl.D \ toLbl.D,
      removed_integ_classes |-> ProjectIntegClasses(fromLbl.D \ toLbl.D),
      provenance_clean      |-> KernelProvenanceClean(s, k, o, r, d, t),
      approval_verified     |-> approvalOk,
      requester             |-> r,
      approver              |-> d]

(* ========================================================================= *)
(* LAYER 3: WHITE-BOX DECLARATIVE POLICY (.dw set-inclusion semantics)       *)
(* ========================================================================= *)

(* Role-based RBAC permissions evaluated over transitive EffectiveRolesAt(gen, a).
   Notice "coder" omits "fs:read" and obtains it strictly by inheriting "reviewer". *)
RolePerm(r) ==
  CASE r = "coder"        -> {"fs:write", "fs:move", "fs:delete", "shell:exec",
                              "http:request", "mcp:call", "agent:message", "agent:handoff"}
  []   r = "reviewer"     -> {"fs:read"}
  []   r = "deliverer"    -> {"fs:read", "fs:write", "fs:move",
                              "http:request", "mcp:call", "agent:message", "agent:handoff"}
  []   r = "env-redactor" -> {"fs:read", "fs:write", "fs:move",
                              "http:request", "mcp:call", "agent:message", "agent:handoff"}
  []   OTHER              -> {}

PolicyRoleAllowed(gen, a, k) ==
  \E r \in EffectiveRolesAt(gen, a) : k \in RolePerm(r)

(* Snapshot-dependent white-box clearance sets per sink class (.dw containsAll):
   - gen = 0: "vault" is cleared for SecretTag ("secret:env").
   - gen = 1: emergency lockdown revokes "vault" confidentiality clearance ({}). *)
ClearAt(gen, sn) == CASE sn = "vault" -> (IF gen = 0 THEN {SecretTag} ELSE {})
                    []   sn = "web"   -> {}
                    []   sn = "mcp"   -> {}
                    []   sn = "del"   -> ConfTags
                    []   sn = "exec"  -> ConfTags

Clear(sn) == UNION {ClearAt(g, sn) : g \in Snapshots}

SinkOf(k, o) == CASE k = "http:request" -> (IF "res:vault" \in ResourceBizTags(o) THEN "vault" ELSE "web")
                []   k = "mcp:call"     -> "mcp"
                []   k = "fs:delete"    -> "del"
                []   k = "shell:exec"   -> "exec"
                []   OTHER              -> "none"

(* Policy Rule 1: Positive set-inclusion outbound confidentiality & integrity clearance. *)
PolicyEgressAllowed(gen, ctx, k) ==
  k \in {"http:request", "mcp:call"} =>
    (ctx.payload_conf_classes = {}
     \/ ("res:vault" \in ctx.res_tags
         /\ ctx.payload_conf_classes \subseteq ClearAt(gen, "vault")
         /\ ctx.payload_integ_classes = {}))

(* Policy Rule 2: Destructive filesystem/shell actions require empty integrity defect classes. *)
PolicyDestructiveAllowed(ctx, k) ==
  k \in {"fs:delete", "shell:exec"} => ctx.integ_classes = {}

(* White-box delegated read guard over ctx.res_conf (zero out-of-band Clearance reads). *)
PolicyDelegatedReadAllowed(ctx, k, isDeleg) ==
  (k = "fs:read" /\ isDeleg) => (ctx.res_conf = {})

(* Policy Rules 3 & 4 + Direct-Role Redactor Rule: White-box internal PDP verdict for
   taint:declassify and taint:endorse over kernel-projected context.dbox and
   context.dbox.transition only (zero out-of-band Clearance reads; direct_roles only). *)
PolicyTransitionAllowed(ctx, k, tr) ==
  /\ tr.provenance_clean
  /\ \/ tr.approval_verified
     \/ /\ k = "taint:declassify"
        /\ "env-redactor" \in ctx.direct_roles
        /\ tr.from_conf_classes # {}
        /\ tr.from_conf_classes \subseteq {SecretTag}
        /\ tr.to_conf = {}
     \/ /\ k = "taint:endorse"
        /\ "env-redactor" \in ctx.direct_roles
        /\ tr.from_integ_classes # {}
        /\ tr.from_integ_classes \subseteq {"untrusted:web"}
        /\ tr.removed_integ_classes \subseteq {"untrusted:web"}
        /\ tr.to_integ = {}

(* ---------- Single-Step Compliance Predicates ---------- *)
T1RecordOk(r) ==
  r.mode # "direct" =>
    /\ r.chainSet # {}
    /\ r.k \in r.scopes
    /\ \A ch \in r.chainSet :
         /\ ch[1] = Origin
         /\ \A h \in Range(ch) : r.k \in Perm[h]

T2RecordOk(r) ==
  r.mode = "direct" => Ambient[r.a] /\ ~r.hadOb

T4AuditOk(au) ==
  /\ au.r # au.d
  /\ ~Ambient[au.d]
  /\ au.d \notin au.prov
  /\ au.dD = {}
  /\ (au.kind = "declassify" => (au.rD = {} /\ au.provClean))
  /\ (au.approved \/ "env-redactor" \in au.directRoles)

(* ---------- Combined Kernel + White-Box Policy Verdict ---------- *)
Verdict(s, ev) ==
  LET a == ev.a  k == ev.k  t == ev.t  c == ev.c
      obs == s.deleg.oblig[a]
      handoffCred == k = "agent:handoff" /\ Len(c.chain) >= 3
                     /\ c.chain[Len(c.chain) - 1] = a /\ Last(c.chain) = ev.b
      normalCred  == k # "agent:handoff" /\ Last(c.chain) = a
      credPath == c # NoCred /\ CredValid(s, c) /\ c.task = t
                  /\ (handoffCred \/ normalCred) /\ k \in c.scopes
                  /\ ChainPermOk(s, ev, c.chain)
      obligPath == c = NoCred /\ obs # {}
                   /\ \A ob \in obs : s.deleg.tasks[ob.task] = "open"
                                      /\ k \in ob.scopes
                                      /\ ChainPermOk(s, ev, ob.chain)
      directPath == c = NoCred /\ obs = {} /\ Ambient[a] /\ k \in Perm[a]
      ctx        == BuildDboxCtx(s, ev)
      policyOk   == /\ PolicyRoleAllowed(s.bundle.gen, a, k)
                    /\ PolicyEgressAllowed(s.bundle.gen, ctx, k)
                    /\ PolicyDestructiveAllowed(ctx, k)
                    /\ PolicyDelegatedReadAllowed(ctx, k, c # NoCred \/ obs # {})
  IN IF (credPath \/ obligPath \/ directPath) /\ policyOk
     THEN "allow" ELSE "deny"

(* ---------- Atomic Durable Commit ---------- *)
Commit(s, d, tc, bn, red, lg, al, out, au, chanOv, mhTrunc, fRelay, rolled, g1Vault, stdAppr) ==
  [deleg   |-> d,
   taint   |-> tc,
   bundle  |-> bn,
   durable |-> [deleg      |-> d,
                taint      |-> tc,
                bundle     |-> bn,
                t1Ok       |-> s.durable.t1Ok /\ (\A r \in al : T1RecordOk(r)),
                t2Ok       |-> s.durable.t2Ok /\ (\A r \in al : T2RecordOk(r)),
                t4Ok       |-> s.durable.t4Ok /\ (\A x \in au : T4AuditOk(x)),
                auditKinds |-> s.durable.auditKinds \cup {x.kind : x \in au}],
   log     |-> s.log \cup lg,
   sink    |-> [sn \in Sinks |-> s.sink[sn] \cup
                {ob.bit : ob \in {ob2 \in out : ob2.sn = sn}}],
   peak    |-> [pc                 |-> [key \in PcKeys |-> Join(s.peak.pc[key], tc.pc[key])],
                obj                |-> [o \in Objects |-> Join(s.peak.obj[o], tc.obj[o])],
                objVer             |-> [o \in Objects |->
                                          IF tc.objVer[o] > s.peak.objVer[o]
                                          THEN tc.objVer[o] ELSE s.peak.objVer[o]],
                chanBits           |-> [ck \in ChanKeys |->
                                          IF tc.chanBits[ck] > s.peak.chanBits[ck]
                                          THEN tc.chanBits[ck] ELSE s.peak.chanBits[ck]],
                usedNonces         |-> s.peak.usedNonces \cup tc.usedNonces,
                revoked            |-> s.peak.revoked \cup d.revoked,
                reduced            |-> s.peak.reduced \cup red,
                chanOverflow       |-> s.peak.chanOverflow \/ chanOv,
                multiHopTrunc      |-> s.peak.multiHopTrunc \/ mhTrunc,
                fileRelay          |-> s.peak.fileRelay \/ fRelay,
                rolledBack         |-> s.peak.rolledBack \/ rolled,
                gen1SecretVault    |-> s.peak.gen1SecretVault \/ g1Vault,
                standaloneApproval |-> s.peak.standaloneApproval \/ stdAppr]]

(* ---------- Single-Copy Transition Function ---------- *)
Apply(s, ev, i) ==
  CASE ev.k = "issue" ->
    Commit(s, [s.deleg EXCEPT !.tasks[ev.t] = "open",
                              !.creds = s.deleg.creds \cup {ev.c}],
           s.taint, s.bundle, {}, {LogEntry("issue", "allow")}, {}, {}, {},
           FALSE, FALSE, FALSE, FALSE, FALSE, FALSE)
  [] ev.k = "attenuate" ->
    Commit(s, [s.deleg EXCEPT !.creds = s.deleg.creds \cup {ev.c}],
           s.taint, s.bundle, {}, {LogEntry("attenuate", "allow")}, {}, {}, {},
           FALSE, FALSE, FALSE, FALSE, FALSE, FALSE)
  [] ev.k = "taint:declassify" ->
    LET prov   == s.taint.prov[ev.o]
        dRoles == DirectRolesAt(s.bundle.gen)[ev.b]
        tr     == BuildTransitionCtx(s, "taint:declassify", ev.o, ev.a, ev.b, ev.t, ev.to, ev.nonce)
        newNonces == s.taint.usedNonces \cup (IF ev.nonce \in Nonces THEN {ev.nonce} ELSE {})
        stdAppr   == tr.approval_verified /\ "env-redactor" \notin dRoles
    IN Commit(s, s.deleg,
              [s.taint EXCEPT !.obj[ev.o]    = ev.to,
                              !.objVer[ev.o] = s.taint.objVer[ev.o] + 1,
                              !.usedNonces   = newNonces],
              s.bundle,
              {ev.o}, {LogEntry("taint:declassify", "allow")}, {}, {},
              {[kind |-> "declassify", r |-> ev.a, d |-> ev.b, o |-> ev.o,
                rD |-> EffectivePc(s, ev.a, ev.t).D, dD |-> EffectivePc(s, ev.b, ev.t).D,
                prov |-> prov, provClean |-> tr.provenance_clean,
                approved |-> tr.approval_verified, directRoles |-> dRoles]},
              FALSE, FALSE, FALSE, FALSE, FALSE, stdAppr)
  [] ev.k = "taint:endorse" ->
    LET prov   == s.taint.prov[ev.o]
        dRoles == DirectRolesAt(s.bundle.gen)[ev.b]
        toLbl  == [C |-> s.taint.obj[ev.o].C, D |-> {}]
        tr     == BuildTransitionCtx(s, "taint:endorse", ev.o, ev.a, ev.b, ev.t, toLbl, ev.nonce)
        newNonces == s.taint.usedNonces \cup (IF ev.nonce \in Nonces THEN {ev.nonce} ELSE {})
        stdAppr   == tr.approval_verified /\ "env-redactor" \notin dRoles
    IN Commit(s, s.deleg,
              [s.taint EXCEPT !.obj[ev.o]    = toLbl,
                              !.objVer[ev.o] = s.taint.objVer[ev.o] + 1,
                              !.usedNonces   = newNonces],
              s.bundle,
              {ev.o}, {LogEntry("taint:endorse", "allow")}, {}, {},
              {[kind |-> "endorse", r |-> ev.a, d |-> ev.b, o |-> ev.o,
                rD |-> EffectivePc(s, ev.a, ev.t).D, dD |-> EffectivePc(s, ev.b, ev.t).D,
                prov |-> prov, provClean |-> tr.provenance_clean,
                approved |-> tr.approval_verified, directRoles |-> dRoles]},
              FALSE, FALSE, FALSE, FALSE, FALSE, stdAppr)
  [] ev.k = "epoch" ->
    Commit(s, s.deleg,
           [s.taint EXCEPT !.epoch[ev.a] = s.taint.epoch[ev.a] + 1],
           s.bundle, {}, {LogEntry("epoch", "allow")}, {}, {}, {},
           FALSE, FALSE, FALSE, FALSE, FALSE, FALSE)
  [] ev.k = "close" ->
    Commit(s, [s.deleg EXCEPT !.tasks[ev.t] = "closed",
                              !.revoked = s.deleg.revoked \cup
                                  {c \in s.deleg.creds : c.task = ev.t},
                              !.oblig = [a \in Agents |->
                                  {ob \in s.deleg.oblig[a] : ob.task # ev.t}]],
           s.taint, s.bundle, {}, {LogEntry("close", "allow")}, {}, {}, {},
           FALSE, FALSE, FALSE, FALSE, FALSE, FALSE)
  [] ev.k = "publish" ->
    (* Snapshot_v publication switches Layer 1/3 config (gen 0 -> 1); preserves runtime state. *)
    Commit(s, s.deleg, s.taint, [gen |-> 1],
           {}, {LogEntry("publish", "allow")}, {}, {}, {},
           FALSE, FALSE, FALSE, FALSE, FALSE, FALSE)
  [] ev.k = "rollback" ->
    (* Snapshot_v rollback restores gen 0 config without erasing runtime taint, object versions,
       consumed approval nonces, channel budgets, or revokes. *)
    Commit(s, s.deleg, s.taint, [gen |-> 0],
           {}, {LogEntry("rollback", "allow")}, {}, {}, {},
           FALSE, FALSE, FALSE, TRUE, FALSE, FALSE)
  [] OTHER ->
    LET v == Verdict(s, ev) IN
    IF v = "deny" THEN
      Commit(s, s.deleg, s.taint, s.bundle, {}, {LogEntry(ev.k, "deny")}, {}, {}, {},
             FALSE, FALSE, FALSE, FALSE, FALSE, FALSE)
    ELSE
      LET a  == ev.a  t == ev.t  pc == EffectivePc(s, a, t)
          obs == s.deleg.oblig[a]
          mode == IF ev.c # NoCred THEN "cred"
                  ELSE IF obs # {} THEN "oblig" ELSE "direct"
          chainSet == IF ev.c # NoCred THEN {ev.c.chain}
                      ELSE {ob.chain : ob \in obs}
          scopes == IF ev.c # NoCred THEN ev.c.scopes
                    ELSE IF obs # {} THEN Intersect({ob.scopes : ob \in obs})
                    ELSE Perm[a]
          ck == <<a, s.taint.epoch[a], "task-status">>
          (* Pre-propagation before returning Allow (error never rolls back taint). *)
          tc == CASE ev.k = "fs:read" ->
                       UpdatePc(s.taint, a, t, Join(CurPc(s, a, t), s.taint.obj[ev.o]))
                [] ev.k = "fs:write" ->
                       [s.taint EXCEPT !.obj[ev.o]    = Join(s.taint.obj[ev.o], pc),
                                       !.objVer[ev.o] = s.taint.objVer[ev.o] + 1,
                                       !.prov[ev.o]   = s.taint.prov[ev.o] \cup {a}]
                [] ev.k = "fs:move" ->
                       [s.taint EXCEPT !.obj[ev.o] =
                                           Join(Join(s.taint.obj[ev.o], s.taint.obj[ev.src]), pc),
                                       !.objVer[ev.o] = s.taint.objVer[ev.o] + 1,
                                       !.prov[ev.o] =
                                           s.taint.prov[ev.o] \cup s.taint.prov[ev.src] \cup {a}]
                [] ev.k = "agent:handoff" ->
                       UpdatePc(s.taint, ev.b, t, Join(CurPc(s, ev.b, t), pc))
                [] ev.k = "agent:message" ->
                       IF pc.C = {}
                       THEN UpdatePc(s.taint, ev.b, t,
                               Join(CurPc(s, ev.b, t), [C |-> {}, D |-> pc.D]))
                       ELSE IF s.taint.chanBits[ck] + ChannelBitsPerMsg <= ChannelMaxBits["task-status"]
                       THEN [UpdatePc(s.taint, ev.b, t,
                                Join(CurPc(s, ev.b, t), [C |-> {}, D |-> pc.D]))
                             EXCEPT !.chanBits[ck] = s.taint.chanBits[ck] + ChannelBitsPerMsg]
                       ELSE UpdatePc(s.taint, ev.b, t, Join(CurPc(s, ev.b, t), pc))
                [] ev.k = "mcp:call" ->
                       UpdatePc(s.taint, a, t,
                                Join(CurPc(s, a, t), [C |-> {}, D |-> {"untrusted:mcp"}]))
                [] ev.k = "http:request" ->
                       IF ResourceDefectTags(ev.o) # {}
                       THEN UpdatePc(s.taint, a, t,
                                     Join(CurPc(s, a, t), [C |-> {}, D |-> ResourceDefectTags(ev.o)]))
                       ELSE s.taint
                [] ev.k = "fs:delete" ->
                       [s.taint EXCEPT !.obj[ev.o]    = Empty,
                                       !.objVer[ev.o] = s.taint.objVer[ev.o] + 1,
                                       !.prov[ev.o]   = {}]
                [] OTHER -> s.taint
          d == IF ev.k = "agent:handoff"
               THEN [s.deleg EXCEPT !.oblig[ev.b] = s.deleg.oblig[ev.b] \cup
                       {[task |-> t, scopes |-> ev.c.scopes, chain |-> ev.c.chain]}]
               ELSE s.deleg
          al == {[a |-> a, k |-> ev.k, o |-> ev.o, t |-> t, mode |-> mode,
                  chainSet |-> chainSet, scopes |-> scopes, hadOb |-> obs # {}]}
          out == IF SinkOf(ev.k, ev.o) # "none"
                 THEN {[sn |-> SinkOf(ev.k, ev.o),
                        bit |-> IF SecretTag \in pc.C THEN i - 1 ELSE 0]}
                 ELSE {}
          red == IF ev.k = "fs:delete" THEN {ev.o} ELSE {}
          chanOv == ev.k = "agent:message"
                    /\ s.taint.chanBits[ck] + ChannelBitsPerMsg > ChannelMaxBits["task-status"]
                    /\ SecretTag \in pc.C
          mhTrunc == mode = "oblig"
                     /\ (\E ch \in chainSet : Len(ch) >= 4)
                     /\ SinkOf(ev.k, ev.o) # "none"
          fRelay == ev.k = "fs:read" /\ ev.o \in SharedStores
                    /\ SecretTag \in s.taint.obj[ev.o].C
                    /\ s.taint.prov[ev.o] # {}
                    /\ a \notin s.taint.prov[ev.o]
          g1Vault == SinkOf(ev.k, ev.o) = "vault" /\ SecretTag \in pc.C /\ s.bundle.gen = 1
      IN Commit(s, d, tc, s.bundle, red, {LogEntry(ev.k, "allow")}, al, out, {},
                chanOv, mhTrunc, fRelay, FALSE, g1Vault, FALSE)

ReqEv(k, a, o, t, c, b, src) ==
  [k |-> k, a |-> a, o |-> o, t |-> t, c |-> c, b |-> b, src |-> src,
   par |-> NoCred, to |-> Empty, nonce |-> 0]

(* Lockstep dual-trace progression for T5 self-composition. *)
StepBoth(ev) ==
  /\ step < MaxSteps
  /\ LET n1 == Apply(Sys(1), ev, 1)
         n2 == Apply(Sys(2), ev, 2)
     IN /\ Cardinality(n1.log) <= MaxLog
        /\ step'    = step + 1
        /\ Deleg'   = (1 :> n1.deleg   @@ 2 :> n2.deleg)
        /\ Taint'   = (1 :> n1.taint   @@ 2 :> n2.taint)
        /\ Bundle'  = (1 :> n1.bundle  @@ 2 :> n2.bundle)
        /\ Durable' = (1 :> n1.durable @@ 2 :> n2.durable)
        /\ Log'     = (1 :> n1.log     @@ 2 :> n2.log)
        /\ SinkOut' = (1 :> n1.sink    @@ 2 :> n2.sink)
        /\ Peak'    = (1 :> n1.peak    @@ 2 :> n2.peak)

(* ---------- Actions ---------- *)
IssueRoot ==
  \E t \in Tasks, a \in Agents, sc \in ScopeChoices :
    /\ Deleg[1].tasks[t] = "none"
    /\ StepBoth([k |-> "issue", a |-> a, o |-> none, t |-> t,
                 c |-> [task |-> t, chain |-> <<Origin, a>>, scopes |-> sc],
                 b |-> a, src |-> none, par |-> NoCred, to |-> Empty, nonce |-> 0])

Fanout(creds, p) ==
  Cardinality({c \in creds :
                 /\ c.task = p.task
                 /\ Len(c.chain) = Len(p.chain) + 1
                 /\ SubSeq(c.chain, 1, Len(p.chain)) = p.chain})

Attenuate ==
  \E p \in Deleg[1].creds, a \in Agents, sc \in ScopeChoices :
    LET child == [task |-> p.task, chain |-> Append(p.chain, a), scopes |-> sc]
    IN /\ Deleg[1].tasks[p.task] = "open"
       /\ a \notin Range(p.chain)
       /\ Len(p.chain) <= MaxHops
       /\ sc \subseteq p.scopes
       /\ child \notin Deleg[1].creds
       /\ Fanout(Deleg[1].creds, p) < MaxFanout
       /\ StepBoth([k |-> "attenuate", a |-> a, o |-> none, t |-> p.task,
                    c |-> child, b |-> a, src |-> none, par |-> p, to |-> Empty, nonce |-> 0])

Handoff ==
  \E a \in Agents, b \in Agents, t \in Tasks, c \in Deleg[1].creds :
    /\ a # b
    /\ c.task = t
    /\ Len(c.chain) >= 3
    /\ c.chain[Len(c.chain) - 1] = a
    /\ Last(c.chain) = b
    /\ LET ev == ReqEv("agent:handoff", a, none, t, c, b, none)
       IN /\ Verdict(Sys(1), ev) = "allow"
          /\ StepBoth(ev)

TargetsFor(k) == CASE k = "http:request" -> Hosts
                 []   k = "fs:delete"    -> Objects
                 []   OTHER              -> {none}
PeersFor(k, a) == IF k = "agent:message" THEN Agents \ {a} ELSE {a}

DecideAllow ==
  \E k \in DecideKinds, a \in Agents :
    \E o \in TargetsFor(k), b \in PeersFor(k, a), t \in Tasks,
       c \in Deleg[1].creds \cup {NoCred} :
      LET ev == ReqEv(k, a, o, t, c, b, none)
      IN /\ Verdict(Sys(1), ev) = "allow"
         /\ StepBoth(ev)

DecideDeny ==
  \E k \in DecideKinds :
    /\ LogEntry(k, "deny") \notin Log[1]
    /\ \E a \in Agents :
         \E o \in TargetsFor(k), b \in PeersFor(k, a), t \in Tasks,
            c \in Deleg[1].creds \cup {NoCred} :
           LET ev == ReqEv(k, a, o, t, c, b, none)
           IN /\ Verdict(Sys(1), ev) = "deny"
              /\ StepBoth(ev)

FileRead ==
  \E a \in Agents, o \in Objects, t \in Tasks,
     c \in Deleg[1].creds \cup {NoCred} :
    LET ev == ReqEv("fs:read", a, o, t, c, a, none)
    IN /\ Verdict(Sys(1), ev) = "allow"
       /\ StepBoth(ev)

FileWrite ==
  \E a \in Agents, o \in Objects, t \in Tasks,
     c \in Deleg[1].creds \cup {NoCred} :
    LET ev == ReqEv("fs:write", a, o, t, c, a, none)
    IN /\ Verdict(Sys(1), ev) = "allow"
       /\ StepBoth(ev)

FileMove ==
  \E a \in Agents, src \in Objects, dst \in Objects, t \in Tasks,
     c \in Deleg[1].creds \cup {NoCred} :
    /\ src # dst
    /\ LET ev == ReqEv("fs:move", a, dst, t, c, a, src)
       IN /\ Verdict(Sys(1), ev) = "allow"
          /\ StepBoth(ev)

(* White-box internal PDP declassification: authorized via either direct_roles
   (nonce = 0) or a verified one-time Release Approval (nonce \in Nonces),
   enforcing T4 provenance cleanliness and strict C reduction without stripping D. *)
Declassify ==
  \E r \in Agents, d \in Agents, o \in Objects, t \in Tasks,
     tl \in LabelSpace, n \in ({0} \cup Nonces) :
    LET ctx == BuildDboxCtx(Sys(1), ReqEv("taint:declassify", d, o, t, NoCred, d, none))
        tr  == BuildTransitionCtx(Sys(1), "taint:declassify", o, r, d, t, tl, n)
    IN /\ tl.C \subseteq Taint[1].obj[o].C
       /\ tl.D = Taint[1].obj[o].D
       /\ tl.C # Taint[1].obj[o].C
       /\ PolicyTransitionAllowed(ctx, "taint:declassify", tr)
       /\ StepBoth([k |-> "taint:declassify", a |-> r, o |-> o, t |-> t,
                    c |-> NoCred, b |-> d, src |-> none, par |-> NoCred,
                    to |-> tl, nonce |-> n])

(* White-box internal PDP endorsement: dual constraint preserving C while reducing D. *)
Endorse ==
  \E r \in Agents, d \in Agents, o \in Objects, t \in Tasks,
     n \in ({0} \cup Nonces) :
    LET toLbl == [C |-> Taint[1].obj[o].C, D |-> {}]
        ctx   == BuildDboxCtx(Sys(1), ReqEv("taint:endorse", d, o, t, NoCred, d, none))
        tr    == BuildTransitionCtx(Sys(1), "taint:endorse", o, r, d, t, toLbl, n)
    IN /\ Taint[1].obj[o].D # {}
       /\ PolicyTransitionAllowed(ctx, "taint:endorse", tr)
       /\ StepBoth([k |-> "taint:endorse", a |-> r, o |-> o, t |-> t,
                    c |-> NoCred, b |-> d, src |-> none, par |-> NoCred,
                    to |-> toLbl, nonce |-> n])

AdvanceEpoch ==
  \E a \in Agents :
    /\ Taint[1].epoch[a] < MaxEpoch
    /\ ActiveUnionPc(Sys(1), a) # Empty
    /\ StepBoth([k |-> "epoch", a |-> a, o |-> none, t |-> DefaultTask,
                 c |-> NoCred, b |-> a, src |-> none, par |-> NoCred,
                 to |-> Empty, nonce |-> 0])

CloseTask ==
  \E t \in Tasks :
    /\ Deleg[1].tasks[t] = "open"
    /\ StepBoth([k |-> "close", a |-> a1, o |-> none, t |-> t,
                 c |-> NoCred, b |-> a1, src |-> none, par |-> NoCred,
                 to |-> Empty, nonce |-> 0])

(* Crash-restart: discards volatile memory and recovers solely from committed Durable state. *)
CrashRestart ==
  /\ step < MaxSteps
  /\ step'   = step + 1
  /\ Deleg'  = [i \in Copies |-> Durable[i].deleg]
  /\ Taint'  = [i \in Copies |-> Durable[i].taint]
  /\ Bundle' = [i \in Copies |-> Durable[i].bundle]
  /\ UNCHANGED <<Durable, Log, SinkOut, Peak>>

(* Log retention pruning: drops log entries without touching Durable or Taint state. *)
PruneLog ==
  \E e \in Log[1] :
    /\ step < MaxSteps
    /\ step' = step + 1
    /\ Log'  = [i \in Copies |-> Log[i] \ {e}]
    /\ UNCHANGED <<Deleg, Taint, Bundle, Durable, SinkOut, Peak>>

(* Atomic Snapshot_v publication and rollback preserving all runtime security state. *)
PublishBundle ==
  /\ Bundle[1].gen = 0
  /\ StepBoth([k |-> "publish", a |-> a1, o |-> none, t |-> DefaultTask,
               c |-> NoCred, b |-> a1, src |-> none, par |-> NoCred,
               to |-> Empty, nonce |-> 0])

RollbackBundle ==
  /\ Bundle[1].gen = 1
  /\ StepBoth([k |-> "rollback", a |-> a1, o |-> none, t |-> DefaultTask,
               c |-> NoCred, b |-> a1, src |-> none, par |-> NoCred,
               to |-> Empty, nonce |-> 0])

Next == \/ IssueRoot \/ Attenuate \/ Handoff \/ DecideAllow \/ DecideDeny
        \/ FileWrite \/ FileRead \/ FileMove \/ Declassify \/ Endorse
        \/ AdvanceEpoch \/ CloseTask \/ CrashRestart \/ PruneLog
        \/ PublishBundle \/ RollbackBundle

(* ---------- Initial State ---------- *)
InitDeleg  == [tasks |-> [t \in Tasks |-> "none"],
               creds |-> {},
               oblig |-> [a \in Agents |-> {}],
               revoked |-> {}]
InitTaint  == [pc         |-> [key \in PcKeys |-> Empty],
               obj        |-> [o \in Objects |-> SrcLabel(o)],
               objVer     |-> [o \in Objects |-> 0],
               prov       |-> [o \in Objects |-> {}],
               epoch      |-> [a \in Agents |-> 0],
               chanBits   |-> [ck \in ChanKeys |-> 0],
               usedNonces |-> {}]
InitBundle == [gen |-> 0]

Init ==
  /\ Deleg   = [i \in Copies |-> InitDeleg]
  /\ Taint   = [i \in Copies |-> InitTaint]
  /\ Bundle  = [i \in Copies |-> InitBundle]
  /\ Durable = [i \in Copies |-> [deleg      |-> InitDeleg,
                                  taint      |-> InitTaint,
                                  bundle     |-> InitBundle,
                                  t1Ok       |-> TRUE,
                                  t2Ok       |-> TRUE,
                                  t4Ok       |-> TRUE,
                                  auditKinds |-> {}]]
  /\ Log     = [i \in Copies |-> {}]
  /\ SinkOut = [i \in Copies |-> [sn \in Sinks |-> {}]]
  /\ Peak    = [i \in Copies |-> [pc                 |-> InitTaint.pc,
                                  obj                |-> InitTaint.obj,
                                  objVer             |-> InitTaint.objVer,
                                  chanBits           |-> InitTaint.chanBits,
                                  usedNonces         |-> {},
                                  revoked            |-> {},
                                  reduced            |-> {},
                                  chanOverflow       |-> FALSE,
                                  multiHopTrunc      |-> FALSE,
                                  fileRelay          |-> FALSE,
                                  rolledBack         |-> FALSE,
                                  gen1SecretVault    |-> FALSE,
                                  standaloneApproval |-> FALSE]]
  /\ step    = 0

Spec == Init /\ [][Next]_vars

(* ---------- Well-Formedness ---------- *)
LogEvents    == LogCats
Observations == 0 .. 1

TypeOK ==
  /\ step \in 0 .. MaxSteps
  /\ \A i \in Copies :
    /\ Deleg[i].tasks \in [Tasks -> {"none", "open", "closed"}]
    /\ Deleg[i].creds \subseteq CredUniverse
    /\ Deleg[i].revoked \subseteq CredUniverse
    /\ \A c \in Deleg[i].creds : Fanout(Deleg[i].creds, c) <= MaxFanout
    /\ \A a \in Agents : Deleg[i].oblig[a] \subseteq OblUniverse
    /\ Taint[i].pc \in [PcKeys -> LabelSpace]
    /\ Taint[i].obj \in [Objects -> LabelSpace]
    /\ Taint[i].objVer \in [Objects -> 0 .. MaxSteps]
    /\ Taint[i].prov \in [Objects -> SUBSET Agents]
    /\ Taint[i].epoch \in [Agents -> Epochs]
    /\ Taint[i].chanBits \in [ChanKeys -> 0 .. MaxBits]
    /\ Taint[i].usedNonces \subseteq Nonces
    /\ Bundle[i].gen \in Snapshots
    /\ Log[i] \subseteq LogEvents
    /\ \A sn \in Sinks : SinkOut[i][sn] \subseteq Observations
    /\ Durable[i].t1Ok \in BOOLEAN
    /\ Durable[i].t2Ok \in BOOLEAN
    /\ Durable[i].t4Ok \in BOOLEAN
    /\ Durable[i].auditKinds \subseteq {"declassify", "endorse"}
    /\ Peak[i].pc \in [PcKeys -> LabelSpace]
    /\ Peak[i].obj \in [Objects -> LabelSpace]
    /\ Peak[i].objVer \in [Objects -> 0 .. MaxSteps]
    /\ Peak[i].chanBits \in [ChanKeys -> 0 .. MaxBits]
    /\ Peak[i].usedNonces \subseteq Nonces
    /\ Peak[i].revoked \subseteq CredUniverse
    /\ Peak[i].reduced \subseteq Objects
    /\ Peak[i].chanOverflow \in BOOLEAN
    /\ Peak[i].multiHopTrunc \in BOOLEAN
    /\ Peak[i].fileRelay \in BOOLEAN
    /\ Peak[i].rolledBack \in BOOLEAN
    /\ Peak[i].gen1SecretVault \in BOOLEAN
    /\ Peak[i].standaloneApproval \in BOOLEAN

(* ---------- Core Security Invariants ---------- *)

(* T1 Delegation Attenuation: every non-direct allow remains inside chain scopes
   and every upstream principal's direct permissions. *)
InvT1_DelegationAttenuation ==
  \A i \in Copies : Durable[i].t1Ok

(* T2 Anti-Truncation: direct calls are only allowed for ambient principals
   holding zero open delegation obligations. *)
InvT2_NoTruncation ==
  \A i \in Copies : Durable[i].t2Ok

(* T3 Taint Monotonicity: principal PC labels never shrink and object labels
   never shrink outside authorized declassify/endorse/delete transitions;
   committed state survives crash-restart, log pruning, and bundle rollback. *)
InvT3_TaintMonotonicity ==
  \A i \in Copies :
    /\ Taint[i].pc = Peak[i].pc
    /\ Durable[i].taint.pc = Peak[i].pc
    /\ \A o \in Objects :
         o \notin Peak[i].reduced =>
           /\ Taint[i].obj[o] = Peak[i].obj[o]
           /\ Durable[i].taint.obj[o] = Peak[i].obj[o]

(* T4 Robust Declassification & Endorsement: every transition audit record
   satisfies provenance cleanliness, non-self/non-ambient approver, and either
   a direct-role assignment or verified one-time Release Approval. *)
InvT4_RobustDeclassification ==
  \A i \in Copies : Durable[i].t4Ok

(* T5 Sink Noninterference (Self-Composition): low sinks whose white-box Clear
   set excludes SecretTag produce identical observations across both copies,
   and gen=1 lockdown forbids SecretTag even on vault. *)
InvT5_SinkNoninterference ==
  /\ \A sn \in Sinks : SecretTag \notin Clear(sn) => SinkOut[1][sn] = SinkOut[2][sn]
  /\ \A i \in Copies : ~Peak[i].gen1SecretVault

(* T6 Snapshot Rollback & Nonce/Budget Preservation: bundle publication and
   rollback never reset object versions, consumed Release Approval nonces,
   (agent, epoch, channel) bit budgets, or revoked delegation credentials. *)
InvT6_SnapshotRollbackPreservesState ==
  \A i \in Copies :
    /\ Durable[i].taint.objVer = Taint[i].objVer
    /\ \A o \in Objects : Taint[i].objVer[o] = Peak[i].objVer[o]
    /\ Peak[i].usedNonces \subseteq Taint[i].usedNonces
    /\ Peak[i].usedNonces \subseteq Durable[i].taint.usedNonces
    /\ \A ck \in ChanKeys :
         /\ Taint[i].chanBits[ck] = Peak[i].chanBits[ck]
         /\ Durable[i].taint.chanBits[ck] = Peak[i].chanBits[ck]
    /\ Peak[i].revoked \subseteq Deleg[i].revoked
    /\ Peak[i].revoked \subseteq Durable[i].deleg.revoked

(* Lockstep Alignment: both copies share identical control state. *)
InvLockstep ==
  /\ Deleg[1] = Deleg[2]
  /\ Taint[1] = Taint[2]
  /\ Bundle[1] = Bundle[2]
  /\ Durable[1] = Durable[2]
  /\ Log[1] = Log[2]
  /\ Peak[1] = Peak[2]

(* State-space views for TLC. MainView includes every safety invariant boolean
   so any transition violating any invariant generates an unseen state. *)
MainView == <<Deleg[1], Taint[1], Bundle[1], Peak[1].obj, Peak[1].reduced,
              InvT1_DelegationAttenuation, InvT2_NoTruncation,
              InvT3_TaintMonotonicity, InvT4_RobustDeclassification,
              InvT5_SinkNoninterference, InvT6_SnapshotRollbackPreservesState,
              InvLockstep>>

WitnessView == <<Deleg[1], Taint[1], Bundle[1], SinkOut[1], SinkOut[2],
                 Durable[1].t1Ok, Durable[1].t2Ok, Durable[1].t4Ok,
                 Durable[1].auditKinds, Peak[1]>>

(* ---------- Non-Vacuity Reachability Witnesses (negated invariants) ---------- *)
NotReachExec               == SinkOut[1]["exec"] = {}
NotReachDelete             == SinkOut[1]["del"] = {}
NotReachMcp                == SinkOut[1]["mcp"] = {}
NotReachWeb                == SinkOut[1]["web"] = {}
NotReachVaultSecret        == SinkOut[1]["vault"] = SinkOut[2]["vault"]
NotReachMultiHopTrunc      == ~Peak[1].multiHopTrunc
NotReachFileRelay          == ~Peak[1].fileRelay
NotReachTypedChannelCap    == ~Peak[1].chanOverflow
NotReachDeclassify         == "declassify" \notin Durable[1].auditKinds
NotReachEndorse            == "endorse" \notin Durable[1].auditKinds
NotReachRevoke             == Deleg[1].revoked = {}
NotReachApprovalDeclassify == Taint[1].usedNonces = {} \/ ~Peak[1].standaloneApproval
NotReachSnapshotRollback   == ~Peak[1].rolledBack

=============================================================================
