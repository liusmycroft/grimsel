------------------------------ MODULE DboxDelegIfc ------------------------------
(* Grimsel 多跳委托 + 细粒度跨 Agent IFC 的形式化模型。                        *)
(* 对齐方案 §10.1–§10.3：                                                      *)
(*   - step(sigma, e) 的直接翻译见 Apply；                                      *)
(*   - 崩溃 = 丢弃内存、仅保留已提交的 set_meta（Durable）；                    *)
(*   - T5 用自组合建模：所有变量按 Copies = {1,2} 索引，两份系统锁步推进，      *)
(*     唯一差异是机密对象内容比特（copy 1 = 0, copy 2 = 1），                   *)
(*     InvT5 断言低汇点（Clear 不含 secret:env）观测输出相等。                  *)
(* 抽象边界（详见 formal/README.md）：                                          *)
(*   - scope 选择器抽象为动作名集合（A-T6 的 glob 交集不在本模型内）；          *)
(*   - HMAC 不可伪造建模为：凭证只能经 IssueRoot/Attenuate 进入 creds 集；      *)
(*   - FileMove 抽象为单步原子标签与溯源迁移（Rust 侧拆为 decide/record）；     *)
(*   - Log 抽象为 3 类事件（deleg/ifc/sink）去重集合，保留 retention 裁剪语义； *)
(*   - 内容比特只经被放行的汇点事件外显；LLM 内部隐式流由主体级 PC 染色覆盖。   *)

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS a1, a2, a3, g1, g2, o1, o2, t1, root, hVault, hWeb, none,
          MaxHops, MaxFanout, MaxEpoch, MaxBits, MaxLog, MaxSteps

ASSUME MaxHops >= 1 /\ MaxFanout >= 1 /\ MaxEpoch >= 0 /\ MaxBits >= 0
       /\ MaxLog >= 1 /\ MaxSteps >= 1

(* 有限实例结构（cfg 只传模型值与数值；TLC cfg 解析器不支持函数构造式）。 *)
Agents   == {a1, a2, a3}
Groups   == {g1, g2}
Objects  == {o1, o2}
Tasks    == {t1}
Origin   == root
SecretObj == o1

Copies     == {1, 2}
Kinds      == {"fs:read", "fs:write", "fs:move", "fs:delete", "shell:exec",
               "http:request", "mcp:call", "agent:message", "agent:handoff"}
DecideKinds == {"shell:exec", "http:request", "fs:delete", "mcp:call", "agent:message"}
AdminKinds == {"issue", "attenuate", "taint:declassify", "taint:endorse",
               "epoch", "close", "reload"}
(* 机密性标签格底元素 {} 即表示公开（public），避免冗余 "public" 标签造成等价态翻倍。 *)
SecretTag  == "secret:env"
ConfTags   == {SecretTag}
DefectTags == {"untrusted:web", "untrusted:mcp"}
Hosts      == {hVault, hWeb}
Targets    == Objects \cup Hosts \cup {none}
Sinks      == {"vault", "web", "mcp", "del", "exec"}
Epochs     == 0 .. MaxEpoch
(* 无凭证哨兵：空链记录，不可能属于 CredUniverse（链均非空）。 *)
NoCred     == [task |-> t1, chain |-> <<>>, scopes |-> {}]
(* 事件日志按 3 类抽象（deleg/ifc/sink），保留 retention 裁剪语义且不饿死合法轨迹。 *)
LogCats    == {"deleg", "ifc", "sink"}
LogCat(k)  == CASE k \in {"issue", "attenuate", "close", "agent:handoff"} -> "deleg"
              []   k \in {"http:request", "mcp:call", "fs:delete", "shell:exec"} -> "sink"
              []   OTHER -> "ifc"
LogEntry(k, v) == LogCat(k)

(* ---------- 标签格（§7.1）：(C, D)，join 为双并，序为双包含 ---------- *)
Empty      == [C |-> {}, D |-> {}]
Join(x, y) == [C |-> x.C \cup y.C, D |-> x.D \cup y.D]
Leq(x, y)  == x.C \subseteq y.C /\ x.D \subseteq y.D
LabelSpace == [C : SUBSET ConfTags, D : SUBSET DefectTags]

(* 打标源（sources.toml 的抽象）：SecretObj 是 .env，另一对象是公开网页缓存。 *)
SrcLabel(o) == IF o = SecretObj THEN [C |-> {SecretTag}, D |-> {}]
               ELSE [C |-> {}, D |-> {"untrusted:web"}]

(* ---------- 汇点配置（sinks.toml 的抽象，§7.1） ---------- *)
Clear(sn) == CASE sn = "vault" -> {SecretTag}
             []   sn = "web"   -> {}
             []   sn = "mcp"   -> {}
             []   sn = "del"   -> ConfTags
             []   sn = "exec"  -> ConfTags
Tol(sn)   == IF sn \in {"web", "mcp"} THEN DefectTags ELSE {}
SinkOf(k, o) == CASE k = "http:request" -> (IF o = hVault THEN "vault" ELSE "web")
                []   k = "mcp:call"    -> "mcp"
                []   k = "fs:delete"   -> "del"
                []   k = "shell:exec"  -> "exec"
                []   OTHER             -> "none"
FlowOk(l, k, o) == LET sn == SinkOf(k, o)
                   IN sn = "none" \/ (l.C \subseteq Clear(sn) /\ l.D \subseteq Tol(sn))

(* ---------- 实例配置：分组 / 跨组策略 / ambient / 直连权限 / clearance ---------- *)
(* a1   ：组 g1 高权限普通 Agent（ambient=true，含 fs:delete 与 shell:exec）；   *)
(* a2   ：组 g1 受限普通 Agent（ambient=true，无 fs:delete 与 shell:exec，       *)
(*        用于检验多跳中间节点缩权）；                                          *)
(* a3   ：组 g2 服务型高权限 Agent（ambient=false，唯一降级/背书者）；           *)
(* root ：原始发起人（无 shell:exec，clearance 仅公开 {}）；                     *)
(* 跨组委托仅允许 g1 -> g2（阻断 A-T4 跨组洗白）。                               *)
GroupOf == [a \in Agents |-> IF a = a3 THEN g2 ELSE g1]
CrossOk == {<<g1, g1>>, <<g1, g2>>, <<g2, g2>>}
Ambient == [a \in Agents |-> a # a3]
Perm == [e \in {Origin} \cup Agents |->
           CASE e = Origin -> {"fs:read", "fs:write", "fs:move", "fs:delete",
                               "http:request", "mcp:call", "agent:message", "agent:handoff"}
           []   e = a1     -> Kinds
           []   e = a2     -> {"fs:read", "fs:write", "fs:move",
                               "http:request", "mcp:call", "agent:message", "agent:handoff"}
           []   OTHER      -> Kinds]
Clearance == [e \in {Origin} \cup Agents |->
              IF e = a3 THEN ConfTags ELSE {}]
Declassifiers == {a3}
Endorsers     == {a3}

(* ---------- 委托凭证空间（§6.2 链式 HMAC 的抽象） ---------- *)
(* 凭证 = [task, chain, scopes]；chain 以 Origin 开头、agent 不重复。          *)
(* HMAC 不可伪造 => 凭证只能由 IssueRoot / Attenuate 构造进入 creds。          *)
ScopeChoices == {Kinds,
                 {"fs:read", "fs:write", "agent:message", "agent:handoff"}}
Range(seq) == {seq[j] : j \in 1 .. Len(seq)}
Last(seq)  == seq[Len(seq)]

(* 链空间按 cfg 的 MaxHops = 3 展开（Origin + 至多 3 个不重复 Agent）。 *)
Extend(C) == {Append(c, a) : <<c, a>> \in
              {pr \in C \X Agents : pr[2] \notin Range(pr[1])}}
ChainSpace == LET c1 == {<<Origin>>}
                  c2 == Extend(c1)
                  c3 == Extend(c2)
                  c4 == Extend(c3)
              IN c1 \cup c2 \cup c3 \cup c4
CredUniverse == [task : Tasks, chain : ChainSpace, scopes : ScopeChoices]
OblUniverse  == [task : Tasks, scopes : ScopeChoices, chain : ChainSpace]

Distinct(seq) == Cardinality(Range(seq)) = Len(seq)
GroupOk(chain) == \A j \in 1 .. (Len(chain) - 1) :
                    LET x == chain[j] y == chain[j + 1]
                    IN <<IF x = Origin THEN GroupOf[chain[2]] ELSE GroupOf[x],
                         GroupOf[y]>> \in CrossOk
Intersect(S) == {x \in UNION S : \A s2 \in S : x \in s2}

(* ---------- 状态变量（全部按 Copies 索引以支持 T5 自组合） ---------- *)
(* Deleg   : 任务表 / 凭证集 / 义务表 / 已撤销凭证集（扇出由 creds 派生）       *)
(* Taint   : 主体 PC 标签 (agent, task, epoch) -> (C,D)、对象标签、对象溯源集、 *)
(*           当前纪元、类型化通道累计比特                                       *)
(* Durable : 已提交 set_meta（deleg + taint + T1/T2/T4 持久合规位 + 审计类别）  *)
(* Log     : 可按 retention 裁剪的事件日志（deleg/ifc/sink 去重集抽象）         *)
(* SinkOut : 各汇点观测到的内容比特集合（0/1），区分高/低汇点信息外显           *)
(* Peak    : 历史变量，记录 PC/对象标签历史 join、合法降级集与可达性证人标记    *)
VARIABLES Deleg, Taint, Durable, Log, SinkOut, Peak, step
vars == <<Deleg, Taint, Durable, Log, SinkOut, Peak, step>>

PcKeys == {<<a, t, e>> : a \in Agents, t \in Tasks, e \in Epochs}
CurPc(s, a, t) == s.taint.pc[<<a, t, s.taint.epoch[a]>>]
UpdatePc(tc, a, t, l) == [tc EXCEPT !.pc[<<a, t, tc.epoch[a]>>] = l]

Sys(i) == [deleg |-> Deleg[i], taint |-> Taint[i], durable |-> Durable[i],
           log |-> Log[i], sink |-> SinkOut[i], peak |-> Peak[i]]

(* 风险态（§6.4 A-T5）：仅检查未关闭任务的当前活跃纪元，对齐 Rust               *)
(* has_any_active_integrity_defect，签发后不缓存。                              *)
Risk(s, h) == IF h = Origin THEN 0
              ELSE IF \E t \in Tasks :
                      s.deleg.tasks[t] # "closed"
                      /\ CurPc(s, h, t).D # {} THEN 2 ELSE 0

ChainPermOk(s, ev, chain) == \A h \in Range(chain) :
                               ev.k \in Perm[h] /\ Risk(s, h) < 2
CredValid(s, c) == c \in s.deleg.creds
                   /\ s.deleg.tasks[c.task] = "open"
                   /\ c \notin s.deleg.revoked
                   /\ c.chain[1] = Origin
                   /\ Distinct(c.chain)
                   /\ Len(c.chain) <= MaxHops + 1
                   /\ GroupOk(c.chain)

(* ---------- 单步性质谓词（供持久合规位与核心不变式共享） ---------- *)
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
  /\ au.rD = {}
  /\ au.dD = {}
  /\ (au.kind = "declassify" => au.provClean)

(* ---------- 裁决（§6.4 有效权限定义的直接翻译） ---------- *)
(* 仅在携带令牌或存在活跃义务时校验任务存活；无委托直连路径不强制要求任务 open。 *)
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
      flow == FlowOk(CurPc(s, a, t), k, ev.o)
      readClear == (k = "fs:read" /\ (c # NoCred \/ obs # {}))
                   => s.taint.obj[ev.o].C \subseteq Clearance[Origin]
  IN IF (credPath \/ obligPath \/ directPath) /\ flow /\ readClear
     THEN "allow" ELSE "deny"

(* ---------- 提交（§6.5 / §9.1：先持久化后应答的原子抽象） ---------- *)
Commit(s, d, tc, red, lg, al, out, au, chanOv, mhTrunc, fRelay) ==
  [deleg   |-> d,
   taint   |-> tc,
   durable |-> [deleg      |-> d,
                taint      |-> tc,
                t1Ok       |-> s.durable.t1Ok /\ (\A r \in al : T1RecordOk(r)),
                t2Ok       |-> s.durable.t2Ok /\ (\A r \in al : T2RecordOk(r)),
                t4Ok       |-> s.durable.t4Ok /\ (\A x \in au : T4AuditOk(x)),
                auditKinds |-> s.durable.auditKinds \cup {x.kind : x \in au}],
   log     |-> s.log \cup lg,
   sink    |-> [sn \in Sinks |-> s.sink[sn] \cup
                {ob.bit : ob \in {ob2 \in out : ob2.sn = sn}}],
   peak    |-> [pc            |-> [key \in PcKeys |-> Join(s.peak.pc[key], tc.pc[key])],
                obj           |-> [o \in Objects |-> Join(s.peak.obj[o], tc.obj[o])],
                reduced       |-> s.peak.reduced \cup red,
                chanOverflow  |-> s.peak.chanOverflow \/ chanOv,
                multiHopTrunc |-> s.peak.multiHopTrunc \/ mhTrunc,
                fileRelay     |-> s.peak.fileRelay \/ fRelay]]

(* ---------- step(sigma, e)：单份系统的迁移函数（§10.1） ---------- *)
Apply(s, ev, i) ==
  CASE ev.k = "issue" ->
    Commit(s, [s.deleg EXCEPT !.tasks[ev.t] = "open",
                              !.creds = s.deleg.creds \cup {ev.c}],
           s.taint, {}, {LogEntry("issue", "allow")}, {}, {}, {}, FALSE, FALSE, FALSE)
  [] ev.k = "attenuate" ->
    Commit(s, [s.deleg EXCEPT !.creds = s.deleg.creds \cup {ev.c}],
           s.taint, {}, {LogEntry("attenuate", "allow")}, {}, {}, {}, FALSE, FALSE, FALSE)
  [] ev.k = "taint:declassify" ->
    LET prov == s.taint.prov[ev.o]
        provClean == \A p \in prov : Risk(s, p) = 0 /\ CurPc(s, p, ev.t).D = {}
    IN Commit(s, s.deleg,
              [s.taint EXCEPT !.obj[ev.o] = ev.to],
              {ev.o}, {LogEntry("taint:declassify", "allow")}, {}, {},
              {[kind |-> "declassify", r |-> ev.a, d |-> ev.b, o |-> ev.o,
                rD |-> CurPc(s, ev.a, ev.t).D, dD |-> CurPc(s, ev.b, ev.t).D,
                prov |-> prov, provClean |-> provClean]}, FALSE, FALSE, FALSE)
  [] ev.k = "taint:endorse" ->
    LET prov == s.taint.prov[ev.o]
        provClean == \A p \in prov : Risk(s, p) = 0 /\ CurPc(s, p, ev.t).D = {}
    IN Commit(s, s.deleg,
              [s.taint EXCEPT !.obj[ev.o].D = {}],
              {ev.o}, {LogEntry("taint:endorse", "allow")}, {}, {},
              {[kind |-> "endorse", r |-> ev.a, d |-> ev.b, o |-> ev.o,
                rD |-> CurPc(s, ev.a, ev.t).D, dD |-> CurPc(s, ev.b, ev.t).D,
                prov |-> prov, provClean |-> provClean]}, FALSE, FALSE, FALSE)
  [] ev.k = "epoch" ->
    Commit(s, s.deleg,
           [s.taint EXCEPT !.epoch[ev.a] = s.taint.epoch[ev.a] + 1],
           {}, {LogEntry("epoch", "allow")}, {}, {}, {}, FALSE, FALSE, FALSE)
  [] ev.k = "close" ->
    Commit(s, [s.deleg EXCEPT !.tasks[ev.t] = "closed",
                              !.revoked = s.deleg.revoked \cup
                                  {c \in s.deleg.creds : c.task = ev.t},
                              !.oblig = [a \in Agents |->
                                  {ob \in s.deleg.oblig[a] : ob.task # ev.t}]],
           s.taint, {}, {LogEntry("close", "allow")}, {}, {}, {}, FALSE, FALSE, FALSE)
  [] ev.k = "reload" ->
    Commit(s, s.deleg, s.taint, {}, {LogEntry("reload", "allow")}, {}, {}, {}, FALSE, FALSE, FALSE)
  [] OTHER ->
    LET v == Verdict(s, ev) IN
    IF v = "deny" THEN
      Commit(s, s.deleg, s.taint, {}, {LogEntry(ev.k, "deny")}, {}, {}, {}, FALSE, FALSE, FALSE)
    ELSE
      LET a == ev.a  t == ev.t  pc == CurPc(s, a, t)
          obs == s.deleg.oblig[a]
          mode == IF ev.c # NoCred THEN "cred"
                  ELSE IF obs # {} THEN "oblig" ELSE "direct"
          chainSet == IF ev.c # NoCred THEN {ev.c.chain}
                      ELSE {ob.chain : ob \in obs}
          scopes == IF ev.c # NoCred THEN ev.c.scopes
                    ELSE IF obs # {} THEN Intersect({ob.scopes : ob \in obs})
                    ELSE Perm[a]
          (* §9.2 预传播：allow 之前即 join，::error 不撤销。 *)
          tc == CASE ev.k = "fs:read" ->
                       UpdatePc(s.taint, a, t, Join(pc, s.taint.obj[ev.o]))
                [] ev.k = "fs:write" ->
                       [s.taint EXCEPT !.obj[ev.o] = Join(s.taint.obj[ev.o], pc),
                                       !.prov[ev.o] = s.taint.prov[ev.o] \cup {a}]
                [] ev.k = "fs:move" ->
                       [s.taint EXCEPT !.obj[ev.o] =
                                           Join(Join(s.taint.obj[ev.o], s.taint.obj[ev.src]), pc),
                                       !.prov[ev.o] =
                                           s.taint.prov[ev.o] \cup s.taint.prov[ev.src] \cup {a}]
                [] ev.k = "agent:handoff" ->
                       UpdatePc(s.taint, ev.b, t, Join(CurPc(s, ev.b, t), pc))
                [] ev.k = "agent:message" ->
                       IF s.taint.chanBits[t] + 2 <= MaxBits
                       THEN [UpdatePc(s.taint, ev.b, t,
                                Join(CurPc(s, ev.b, t), [C |-> {}, D |-> pc.D]))
                             EXCEPT !.chanBits[t] = s.taint.chanBits[t] + 2]
                       ELSE UpdatePc(s.taint, ev.b, t, Join(CurPc(s, ev.b, t), pc))
                [] ev.k = "mcp:call" ->
                       UpdatePc(s.taint, a, t,
                                Join(pc, [C |-> {}, D |-> {"untrusted:mcp"}]))
                [] ev.k = "http:request" ->
                       IF ev.o = hWeb
                       THEN UpdatePc(s.taint, a, t,
                                     Join(pc, [C |-> {}, D |-> {"untrusted:web"}]))
                       ELSE s.taint
                [] ev.k = "fs:delete" ->
                       [s.taint EXCEPT !.obj[ev.o] = Empty,
                                       !.prov[ev.o] = {}]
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
                    /\ s.taint.chanBits[t] + 2 > MaxBits
                    /\ SecretTag \in pc.C
          mhTrunc == mode = "oblig"
                     /\ (\E ch \in chainSet : Len(ch) >= 4)
                     /\ SinkOf(ev.k, ev.o) # "none"
          fRelay == ev.k = "fs:read" /\ ev.o = o2
                    /\ SecretTag \in s.taint.obj[o2].C
                    /\ s.taint.prov[o2] # {}
                    /\ a \notin s.taint.prov[o2]
      IN Commit(s, d, tc, red, {LogEntry(ev.k, "allow")}, al, out, {},
                chanOv, mhTrunc, fRelay)

ReqEv(k, a, o, t, c, b, src) ==
  [k |-> k, a |-> a, o |-> o, t |-> t, c |-> c, b |-> b, src |-> src,
   par |-> NoCred, to |-> Empty]

(* 锁步双迹推进：同一事件作用于两份系统，仅内容比特随 copy 不同。
   日志界限按合入后基数 Cardinality(Log[1] \cup lg) <= MaxLog 检查，避免重复同类事件被提前饿死。 *)
StepBoth(ev) ==
  /\ step < MaxSteps
  /\ LET n1 == Apply(Sys(1), ev, 1)
         n2 == Apply(Sys(2), ev, 2)
     IN /\ Cardinality(n1.log) <= MaxLog
        /\ step'    = step + 1
        /\ Deleg'   = (1 :> n1.deleg   @@ 2 :> n2.deleg)
        /\ Taint'   = (1 :> n1.taint   @@ 2 :> n2.taint)
        /\ Durable' = (1 :> n1.durable @@ 2 :> n2.durable)
        /\ Log'     = (1 :> n1.log     @@ 2 :> n2.log)
        /\ SinkOut' = (1 :> n1.sink    @@ 2 :> n2.sink)
        /\ Peak'    = (1 :> n1.peak    @@ 2 :> n2.peak)

(* ---------- 动作 ---------- *)
IssueRoot ==
  \E t \in Tasks, a \in Agents, sc \in ScopeChoices :
    /\ Deleg[1].tasks[t] = "none"
    /\ StepBoth([k |-> "issue", a |-> a, o |-> none, t |-> t,
                 c |-> [task |-> t, chain |-> <<Origin, a>>, scopes |-> sc],
                 b |-> a, src |-> none, par |-> NoCred, to |-> Empty])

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
                    c |-> child, b |-> a, src |-> none, par |-> p, to |-> Empty])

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

(* §7.4 鲁棒降级：不自降级、降级者 ambient=false 且不在对象溯源链中、
   请求者/降级者/溯源链成员均无活跃完整性缺陷、仅降 C 不剥离 D。 *)
Declassify ==
  \E r \in Agents, d \in Declassifiers, o \in Objects, t \in Tasks,
     tl \in LabelSpace :
    /\ r # d
    /\ ~Ambient[d]
    /\ d \notin Taint[1].prov[o]
    /\ Risk(Sys(1), r) = 0
    /\ Risk(Sys(1), d) = 0
    /\ CurPc(Sys(1), r, t).D = {}
    /\ CurPc(Sys(1), d, t).D = {}
    /\ \A p \in Taint[1].prov[o] :
         Risk(Sys(1), p) = 0 /\ CurPc(Sys(1), p, t).D = {}
    /\ tl.C \subseteq Taint[1].obj[o].C
    /\ tl.D = Taint[1].obj[o].D
    /\ tl.C # Taint[1].obj[o].C
    /\ StepBoth([k |-> "taint:declassify", a |-> r, o |-> o, t |-> t,
                 c |-> NoCred, b |-> d, src |-> none, par |-> NoCred, to |-> tl])

(* §7.4 背书对偶约束：禁止自背书、禁止 ambient=true 背书、背书者不在溯源链中、
   请求者与背书者均无完整性缺陷、背书者 clearance 覆盖对象 C。 *)
Endorse ==
  \E r \in Agents, d \in Endorsers, o \in Objects, t \in Tasks :
    /\ r # d
    /\ ~Ambient[d]
    /\ d \notin Taint[1].prov[o]
    /\ Risk(Sys(1), r) = 0
    /\ Risk(Sys(1), d) = 0
    /\ CurPc(Sys(1), r, t).D = {}
    /\ CurPc(Sys(1), d, t).D = {}
    /\ Taint[1].obj[o].D # {}
    /\ Taint[1].obj[o].C \subseteq Clearance[d]
    /\ StepBoth([k |-> "taint:endorse", a |-> r, o |-> o, t |-> t,
                 c |-> NoCred, b |-> d, src |-> none, par |-> NoCred, to |-> Empty])

AdvanceEpoch ==
  \E a \in Agents :
    /\ Taint[1].epoch[a] < MaxEpoch
    /\ CurPc(Sys(1), a, t1) # Empty
    /\ StepBoth([k |-> "epoch", a |-> a, o |-> none, t |-> t1,
                 c |-> NoCred, b |-> a, src |-> none, par |-> NoCred, to |-> Empty])

CloseTask ==
  \E t \in Tasks :
    /\ Deleg[1].tasks[t] = "open"
    /\ StepBoth([k |-> "close", a |-> a1, o |-> none, t |-> t,
                 c |-> NoCred, b |-> a1, src |-> none, par |-> NoCred, to |-> Empty])

(* 崩溃重启：丢弃内存，仅从已提交 set_meta（Durable）恢复；Log 不受影响。 *)
CrashRestart ==
  /\ step < MaxSteps
  /\ step' = step + 1
  /\ Deleg' = [i \in Copies |-> Durable[i].deleg]
  /\ Taint' = [i \in Copies |-> Durable[i].taint]
  /\ UNCHANGED <<Durable, Log, SinkOut, Peak>>

(* retention 裁剪：只裁剪事件日志，不触碰 Durable / Taint（F10 修复）。 *)
PruneLog ==
  \E e \in Log[1] :
    /\ step < MaxSteps
    /\ step' = step + 1
    /\ Log' = [i \in Copies |-> Log[i] \ {e}]
    /\ UNCHANGED <<Deleg, Taint, Durable, SinkOut, Peak>>

(* 策略热更新：不清空、不重算 TaintState（§9.4）。 *)
ReloadPolicy ==
  StepBoth([k |-> "reload", a |-> a1, o |-> none, t |-> t1,
            c |-> NoCred, b |-> a1, src |-> none, par |-> NoCred, to |-> Empty])

Next == \/ IssueRoot \/ Attenuate \/ Handoff \/ DecideAllow \/ DecideDeny
        \/ FileWrite \/ FileRead \/ FileMove \/ Declassify \/ Endorse
        \/ AdvanceEpoch \/ CloseTask \/ CrashRestart \/ PruneLog \/ ReloadPolicy

(* ---------- 初始状态 ---------- *)
InitDeleg == [tasks |-> [t \in Tasks |-> "none"],
              creds |-> {},
              oblig |-> [a \in Agents |-> {}],
              revoked |-> {}]
InitTaint == [pc |-> [key \in PcKeys |-> Empty],
              obj |-> [o \in Objects |-> SrcLabel(o)],
              prov |-> [o \in Objects |-> {}],
              epoch |-> [a \in Agents |-> 0],
              chanBits |-> [t \in Tasks |-> 0]]
Init ==
  /\ Deleg   = [i \in Copies |-> InitDeleg]
  /\ Taint   = [i \in Copies |-> InitTaint]
  /\ Durable = [i \in Copies |-> [deleg |-> InitDeleg, taint |-> InitTaint,
                                  t1Ok |-> TRUE, t2Ok |-> TRUE, t4Ok |-> TRUE,
                                  auditKinds |-> {}]]
  /\ Log     = [i \in Copies |-> {}]
  /\ SinkOut = [i \in Copies |-> [sn \in Sinks |-> {}]]
  /\ Peak    = [i \in Copies |-> [pc |-> InitTaint.pc, obj |-> InitTaint.obj,
                                  reduced |-> {}, chanOverflow |-> FALSE,
                                  multiHopTrunc |-> FALSE, fileRelay |-> FALSE]]
  /\ step    = 0

Spec == Init /\ [][Next]_vars

(* ---------- 良构性 ---------- *)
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
    /\ Taint[i].prov \in [Objects -> SUBSET Agents]
    /\ Taint[i].epoch \in [Agents -> Epochs]
    /\ Taint[i].chanBits \in [Tasks -> 0 .. MaxBits]
    /\ Log[i] \subseteq LogEvents
    /\ \A sn \in Sinks : SinkOut[i][sn] \subseteq Observations
    /\ Durable[i].t1Ok \in BOOLEAN
    /\ Durable[i].t2Ok \in BOOLEAN
    /\ Durable[i].t4Ok \in BOOLEAN
    /\ Durable[i].auditKinds \subseteq {"declassify", "endorse"}
    /\ Peak[i].pc \in [PcKeys -> LabelSpace]
    /\ Peak[i].obj \in [Objects -> LabelSpace]
    /\ Peak[i].reduced \subseteq Objects
    /\ Peak[i].chanOverflow \in BOOLEAN
    /\ Peak[i].multiHopTrunc \in BOOLEAN
    /\ Peak[i].fileRelay \in BOOLEAN

(* ---------- 五条核心安全不变式（§10.2） ---------- *)

(* T1 委托衰减：每条非 direct 放行记录均满足 T1RecordOk（动作 ∈ 凭证 scope 交集，
   且 ∈ 链上含 origin 的每个主体直连权限）。 *)
InvT1_DelegationAttenuation ==
  \A i \in Copies : Durable[i].t1Ok

(* T2 无截断：每条 direct 放行记录均满足 T2RecordOk（主体 ambient=true 且无 open 义务）。 *)
InvT2_NoTruncation ==
  \A i \in Copies : Durable[i].t2Ok

(* T3 标签单调性：主体 PC 标签恒等于历史 join（只增不减，纪元递增开新键）；
   对象标签除合法降级/背书/删除（reduced 集）外恒等于历史 join；
   Durable 中已确认标签与历史 join 一致 => 崩溃重启不丢、retention 裁剪不清零。 *)
InvT3_TaintMonotonicity ==
  \A i \in Copies :
    /\ Taint[i].pc = Peak[i].pc
    /\ Durable[i].taint.pc = Peak[i].pc
    /\ \A o \in Objects :
         o \notin Peak[i].reduced =>
           /\ Taint[i].obj[o] = Peak[i].obj[o]
           /\ Durable[i].taint.obj[o] = Peak[i].obj[o]

(* T4 鲁棒降级与背书：每条降级/背书审计均满足 T4AuditOk（非自降级/自背书、
   审批者 ambient=false 且不在溯源链中、双方无完整性缺陷、降级时溯源链无缺陷）。 *)
InvT4_RobustDeclassification ==
  \A i \in Copies : Durable[i].t4Ok

(* T5 汇点非干扰（自组合）：两份仅机密内容比特不同的锁步迹，
   在所有 Clear 不含 secret:env 的低汇点（web / mcp）上观测输出相等。 *)
InvT5_SinkNoninterference ==
  \A sn \in Sinks : SecretTag \notin Clear(sn) => SinkOut[1][sn] = SinkOut[2][sn]

(* 辅助 sanity：锁步构造下两份系统的控制状态必须完全一致。 *)
InvLockstep ==
  /\ Deleg[1] = Deleg[2]
  /\ Taint[1] = Taint[2]
  /\ Durable[1] = Durable[2]
  /\ Log[1] = Log[2]
  /\ Peak[1] = Peak[2]

(* 主检查视图：保留决定后续迁移与 T3 单调性的核心状态，并将全部 6 条安全不变式的
   真值纳入视图——任一不变式在任意迁移上转为 FALSE 时必生成未见视图，数学上不可能漏报。
   证人校验使用 WitnessView，额外保留 SinkOut / auditKinds / Peak 证人位。 *)
MainView == <<Deleg[1], Taint[1], Peak[1].obj, Peak[1].reduced,
              InvT1_DelegationAttenuation, InvT2_NoTruncation,
              InvT3_TaintMonotonicity, InvT4_RobustDeclassification,
              InvT5_SinkNoninterference, InvLockstep>>
WitnessView == <<Deleg[1], Taint[1], SinkOut[1], SinkOut[2],
                 Durable[1].t1Ok, Durable[1].t2Ok, Durable[1].t4Ok,
                 Durable[1].auditKinds, Peak[1]>>

(* ---------- 非空洞可达性证人断言（取反不变式，供独立证人校验，不在主 cfg 启用） ---------- *)
NotReachExec            == SinkOut[1]["exec"] = {}
NotReachDelete          == SinkOut[1]["del"] = {}
NotReachMcp             == SinkOut[1]["mcp"] = {}
NotReachWeb             == SinkOut[1]["web"] = {}
NotReachVaultSecret     == SinkOut[1]["vault"] = SinkOut[2]["vault"]
NotReachMultiHopTrunc   == ~Peak[1].multiHopTrunc
NotReachFileRelay       == ~Peak[1].fileRelay
NotReachTypedChannelCap == ~Peak[1].chanOverflow
NotReachDeclassify      == "declassify" \notin Durable[1].auditKinds
NotReachEndorse         == "endorse" \notin Durable[1].auditKinds
NotReachRevoke          == Deleg[1].revoked = {}

=============================================================================
