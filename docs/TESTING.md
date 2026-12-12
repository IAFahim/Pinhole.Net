# Testing: the topology/loss lab

iroh validates its connectivity claims against 70+ real network scenarios (Linux network
namespaces, `tc netem`). Pinhole's equivalent — scoped for a managed-only repo that must
run its tests identically on Linux, macOS, and Windows — is an **in-process virtual
internet** injected under the engine's socket layer. Direct-path simulation needs no
privileges or namespaces, and the same scenarios run on every OS. The real-loopback TURN
lab gives each server a distinct IP because TURN permissions are IP-scoped. On macOS,
prepare those BSD loopback aliases before running the suite:

```sh
bash .github/scripts/prepare-macos-loopback.sh
```

This setup uses `sudo ifconfig`; CI runs it automatically. Linux and Windows already
support binding the 127/8 loopback range.

CI builds the suite in Release. Previous-version interoperability, functional tests,
process-wide resource measurements and throughput floors run separately. Throughput
tests carry the `Performance` category and run sequentially in a fresh test process:

Build with the .NET 10 SDK and install both the .NET 8 and .NET 10 runtimes (installing
both SDKs also provides them). The script checks both frameworks by default; pass
`net8.0` or `net10.0` to select one. CI and the flake hunter cover both frameworks on
Linux, macOS and Windows. Existing .NET 10 CI check names are retained.

```sh
bash .github/scripts/verify-connectivity-drafts.sh
```

The flake hunter repeats the functional suite with parallel and sequential scheduling,
then runs resources and throughput in separate fresh processes. Its verdict checks
every command's outcome, so a crashed, hung or skipped command fails even when no
ordinary failed-test line was printed. Logs and hang diagnostics are retained.

The clean-link throughput floor times verified chunk arrivals, from the first to the
last, using a synchronous progress observer. The whole-call duration is logged separately:
node discovery, the session handshake, and socket shutdown are setup costs whose OS
differences must not be mistaken for the link's transfer rate.

## Where it lives

- `src/Pinhole/UdpSocket.cs` — the seam: `internal interface IUdpSocket` (bind, local
  endpoint, send, receive, dispose) plus `SystemUdpSocket`, the exact previous OS-socket
  behavior. `NodeEngine` talks only to the interface; `PinholeOptions.UdpSocketFactory`
  (internal, test-only) substitutes a virtual one. Production behavior is byte-identical —
  the receive-loop semantics (200 ms poll wake, timeout exceptions, dispose wake) are part
  of the contract.
- `tests/Pinhole.Tests/VirtualNet/` — the lab:
  - `VirtualNetwork` — routes datagrams between attached sockets through NATs, with
    drop/delay/reorder shaping. Zero-delay packets are delivered synchron on the sender's
    thread (loopback-causal); delayed packets ride a scheduler where jitter produces
    reorder. Every packet's fate is counted (`Counters()`), so a failing scenario reports
    its physics, not just its outcome.
  - `VirtualNat` — the four RFC 4787 behaviors (`FullCone`, `RestrictedCone`,
    `PortRestricted`, `Symmetric`): endpoint-independent mapping for cones, per-destination
    for symmetric, and the matching inbound filters. Hairpinning works (two sockets behind
    one box punch through its own public side). `ExpireMappings()` is the silent
    DHCP-renew/router-reboot event; `BlockAllOutboundDirect` is the UDP-blocked hotel.
  - `VirtualStunServer` — an RFC 5389 responder on a virtual address; behind a NAT it
    reports the NAT's public mapping, so reflexive discovery and symmetric-NAT detection
    run against real translation physics.
  - `LossModels` — `IndependentLoss` (Bernoulli) and `GilbertElliottLoss` (two-state burst
    loss), plus `Subnet`/`LinkRule` shaping rules (first match wins, post-NAT addresses).
  - `VirtualLab` — harness: binds `PinholeNode`s into the net (per-NAT or internet-
    attached hosts, fresh attachment per rebind — a rebind really changes address),
    virtual STUN, and an optional real-loopback `FakeTurnServer` relay (the relay path
    deliberately rides real sockets: the engine's fallback orchestration is under test,
    while the direct path faces the virtual physics).
- Address plan is all documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/48`, `172.31.0.0/16` private sides) — nothing in the lab
  can touch a real network.

## The scenario matrix (`TopologyLabTests`)

The 16-cell NAT pairing theory (`NatMatrix_*`) drives every
(listener-NAT × dialer-NAT) combination with a TURN relay configured. Expected outcomes
are the classical hole-punching physics table, and the lab reproduces it exactly:

- **Direct (13 cells)** — every pairing except the three below. Cone sides punch through
  one endpoint-independent mapping; symmetric sides get in through the cone side's loose
  filter and the engine's observed-source adoption; restricted/port-restricted pairs open
  each other's filters by punching first.
- **Relay-only (3 cells)** — symmetric×symmetric, symmetric×port-restricted,
  port-restricted×symmetric: per-destination mappings on both sides make every advertised
  reflexive wrong for the other peer. The session meets on the relay and stays there —
  asserted over a quiet window with traffic still flowing.

Scenario facts beyond the matrix: UDP fully blocked (both sides — not one direct datagram
escapes, the relay carries everything, asserted via the network's delivery counters),
CGNAT hairpin through one shared NAT, silent mapping expiry healed by keepalive adoption
(~0.5 s), a v4→v6 mid-connection roam (same connection object flows on the new family),
a mid-transfer server roam (the blob ARQ completes on the rebound path), a relay restart
followed by fresh redial (ghost allocations retired, reallocation, fresh ticket), and a
relay outage while direct carries (a non-event, as it should be).

## The loss ladder (`LossLadderTests`) — the CC baseline

The loss ladder records verified downloads under independent and Gilbert-Elliott
loss with the current adaptive window and retry timing. Re-run it before and after
congestion-control changes and compare the logged lines. The fixed-seed curve is
tagged `Category=Performance` and runs in the fresh performance process; disabling
parallel test bodies cannot remove background work from earlier collections.

Historical fixed-window baseline (single runner, 512 KiB per rung): 1% ≈ 494 KiB/s, 2% ≈ 464,
5% ≈ 410, 10% ≈ 101, 20% ≈ 82; Gilbert-Elliott at 10% mean with bursts of 8 ≈ 251.
That baseline showed a cliff between 5% and 10% from the fixed retry delay. Its
recorded burst distribution was gentler than scattered loss at the same mean;
the comparison does not establish a universal ordering for every burst pattern.

Assertions are deliberately loose (completion, byte-exact verification, curve ordering);
exact goodput is machine-dependent and belongs in the logs.

## Known gaps the lab established

- **A TURN-relayed session cannot survive its single TURN server restarting in place.**
  This is a TURN-specific property: TURN peers address each other by *allocation*
  transport addresses, which die with the server process — both peers hold addresses on
  the dead server and, with no other path, no channel remains to learn the fresh ones.
  The iroh HTTPS relays are different by construction: they are dialed by *identity*
  (peer key), so a restarted relay is re-reached through the same URL and key without any
  address re-learning; their outage behavior is reconnect/backoff, not address death —
  not covered by this lab's restart scenario either way. What IS guaranteed for TURN now:
  a *definitive* rejection (437 allocation mismatch — `TurnRejectException`) retires the
  ghost client and reallocates within the path-validation window, while a *transient*
  permit failure (lost datagram, timeout) retries the permit and never flaps a healthy
  allocation; the server re-advertises fresh relay candidates, and a fresh-ticket redial
  heals in ~9 s end to end.
- **Relay-leg liveness** now mirrors direct-path validation: a degraded relay-carried
  session probes its relay when silent and escalates to the same suspect machinery
  (before the lab, a dead relay black-holed relayed traffic until the minutes-long TURN
  refresh cadence noticed).

## Adding a scenario

One test, one `VirtualLab`. Bind nodes with `lab.BindNodeAsync(nat)` or
`lab.BindNodeAsync(hostAddress: …)`; shape paths with `lab.Net.AddRule(LinkRule…)`;
assert outcomes and print `lab.Net.Counters()` so failures carry their physics. For blob
scenarios, `BlobServer`/`BlobClient` take the same options via `NodeOptions`
(`lab.BaseOptions(...)` + your socket factory). Deterministic seeds for loss models keep
a rung reproducible; budgets come from `TestBudget`.

## Real-infrastructure tests (#26): real relays, real OS sockets

`tests/Pinhole.Tests/RealNet/` runs scenarios against REAL external infrastructure —
no virtual network, no fake relay — on the production `SystemUdpSocket` path:

| Scenario | Infrastructure | What it proves |
|---|---|---|
| relay-only connect + flow | a real `iroh-relay` server process (dev HTTP on loopback) | the managed iroh-relay WebSocket client interoperates with the reference server; relay-only sessions are `Degraded` + end-to-end encrypted; no hidden UDP bypass (all non-relay candidates stripped from the string) |
| 256 KiB blob download through the relay | same | the full blob stack (Hello/Welcome negotiation, sealed frames, BLAKE3 verification) over a real relay |
| real relay process death + restart | kill the server, start a fresh process on the same port | the logical connection object survives a REAL server restart and heals onto an available path; the healed path (direct or relay) is recorded in the report |
| TURN relay connect + flow | a real `turnserver` (coturn) process, RFC 5766 UDP, long-term credentials | `TurnClient` interoperates with the reference TURN server |

### Running them

```sh
cargo install iroh-relay --features server --version 1.3.0 --locked   # pinned, test-only
IROH_RELAY_BIN="$(cargo bin --find iroh-relay 2>/dev/null || echo ~/.cargo/bin)/iroh-relay" \
  dotnet test -c Release --filter "FullyQualifiedName~RealNetworkTests"
# TURN scenario: provide any coturn build, e.g. COTURN_BIN=/usr/bin/turnserver
```

Without the env vars the tests SKIP with instructions (they never touch public relay
operators). Every run leaves `report.json` (tool + version, socket implementation, relay
protocol, duration, healed-path note) and the captured server logs under
`$TMPDIR/pinhole-realnet/<scenario>-*/` — kept on pass and fail as evidence.

### Linux NAT and blocked UDP with Patchbay

The `Patchbay real sockets` workflow runs C# peers with the production socket
implementations in separate Linux network namespaces.

| Scenario | Required evidence |
|---|---|
| `udp-open` | Both peers use their STUN-observed IPv4 mappings through separate endpoint-independent mapping and filtering NATs. Kernel counters show traffic in both directions during the echoes. |
| `udp-moderate` | Both peers show the same direct route evidence through separate endpoint-independent mapping, address-and-port-dependent filtering NATs. |
| `udp-blocked` | Both peers complete encrypted echoes over iroh WebSocket/TLS on TCP after their four-second bind probe budgets expire. Peer UDP and TURN requests are silently dropped at the receivers. The service namespace counts dropped TURN requests, and neither peer obtains a TURN allocation. |
| `turn-udp` | Both peers echo through coturn using UDP 3478. |
| `turn-tcp` | Both peers echo through coturn using TCP 3478. |
| `turn-tls` | Both peers echo through coturn on TCP 5349. The coturn log identifies two authenticated TURN allocations and their TLS protocol and cipher. |
| `turn-tls-wrong-name` | The dialer trusts the same lab certificate but requests a different server name. No TURN relay candidate is allocated. |
| `relay-outage` | Stop the active iroh process after an echo, wait one second after exit, and start a new process at the same endpoint. Measure application recovery on the same connection. |
| `route-change` | Move the dialer to a second NAT by changing its default route and taking the original link down. The host and alternate uplink use address-and-port-dependent filtering. Verify the kernel route and capture the new NAT address observed by the host on the same connection. |

Each peer checks the authenticated peer and selected path during the echo
exchange. The direct scenarios use iroh for introduction and coturn for STUN.
The blocked scenario keeps direct UDP and the configured UDP TURN server in play
while nftables drops those packets. All servers are local to the lab.

Each TURN scenario permits only its configured client-to-server transport and
uses a dedicated coturn listener. After both connections report `Relay`, nftables
counters are reset. The job checks the selected transport's byte counts in both
directions on both peers during the three verified echoes. The lifecycle peers
report elapsed time from the network change, or the error and connection state
at their bounded recovery deadline.

On Ubuntu 24.04 x64, use the workflow's pinned Patchbay CLI (upstream commit
`c4147e142136249933a868337e8f3c6bf4bdd18f`), iroh-relay `1.3.0`, and coturn
`4.6.1-1build4`. Put their binaries on `PATH` alongside .NET 10, `ip`, `tc`,
`ss`, `nft`, `curl`, `jq`, and `openssl`. Patchbay needs unprivileged user
namespaces with network administration capabilities. The Ubuntu runner enables
them with `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
The workflow builds the pinned Patchbay source with its Cargo lockfile.

```sh
bash tests/Pinhole.Patchbay/run.sh
```

The command repeats the scenarios with planted faults. The NAT and TURN cases
cut the required network path and check the resulting timeout and kernel drops.
The lifecycle cases withhold the relay restart or cut signaling on the new
uplink. They require the initial echo to succeed and recovery to time out after
15 seconds. The outage scenario records Send rejections during recovery, which
are tracked in #67. To run solely with the faults and get a failing
exit status, use `bash tests/Pinhole.Patchbay/run.sh artifacts/patchbay break` or
dispatch the workflow with `break_path` enabled. Patchbay owns namespace and
process cleanup. The script removes scratch tickets, keys, and binaries and
retains scenario TOML, peer JSON output, firewall counters, and tool logs in
`artifacts/patchbay/`.

### Evidence scope

- **Real**: the relay/TURN protocol interop above, plus every plain loopback test in the
  suite (those have always used real kernel sockets — direct path, real UDP).
- **Virtual (portable, every OS)**: NAT matrix physics, loss/delay shaping, blocked-UDP
  hotels, CGNAT hairpin — the topology lab above, which can force topologies a
  loopback machine physically cannot.
- **Linux namespaces** cover two IPv4 NAT configurations, UDP-blocked TLS fallback,
  three TURN transports, one iroh restart, and one IPv4 uplink change. The broader
  kernel impairment matrix and Windows, macOS, and mobile network validation
  remain separate work.

## #29 — rediscovery (persistent identity, signed address records)

`RediscoveryTests.cs` runs on real loopback sockets with an in-process
`Pinhole.Rendezvous` introducer — no virtual network, no external processes.

| Scenario | Test | Proof |
|---|---|---|
| Identity persistence | `SameSeed_FullIdentityStableAcrossRestart` | same seed ⇒ same peer ID, static key, endpoint key across binds; v3 ticket round-trips; truncated v3 refused |
| Record authentication | `RecordVerification_AcceptsGoodRecordOnly` | good record passes; wrong pin, wrong peer id, any tampered byte, expiry, truncation all fail |
| Rollback protection | `RecordRollback_RejectedBySequenceCache` | strictly-older sequence rejected, same sequence retried, per-peer independence |
| Introducer passthrough | `RendezvousServer_PassesRecordsThroughAndStaysLegacyCompatible` | record served verbatim; legacy clients keep the endpoint form; hostile payloads ignored |
| Restart without a new ticket | `ReconnectAfterRestart_NoNewTicket` | the acceptance criterion: same seed revived on a fresh port, old ticket still connects, identity identical |
| Simultaneous roam | `BothPeersRoamSimultaneously_EitherDirectionReconnects` | both peers rebind; both stale tickets heal, both directions |
| All cached addresses dead | `AllCachedAddressesDead_RediscoveredRecordCarriesTheDial` | the fresh port demonstrably enters the dialer's candidate set |
| Poisoning | `PoisonedRecord_CannotImpersonate_OnlyDeniesAvailability` | a live impostor's self-consistent record and a forged-signature record are both refused; the impostor node never sees a session |
| Stale records | `StaleRecord_DeadEndpoints_TimesOutWithoutImpersonating` | an authentic record pointing at a dead address: honest timeout |
| Provider outage | `ProviderOutage_AllProvidersDown_DialFailsCleanlyAndBounded` | dead introducer + throwing provider ⇒ bounded, honest timeout |
| Multiple providers | `MultipleProviders_DeadFirst_LiveSecondStillHeals` | first-verified-wins across a dead and a live provider |

The "relay restart with changed TURN addresses" case from the issue is covered at the
reachability-record level by `AllCachedAddressesDead_...` (every cached address replaced);
relay *failure* recovery itself is #30's scope, and records deliberately carry no relay
candidates (they would embed TURN credentials).


## #30 — relay failover and changed allocations

`RelayFailoverTests.cs` runs in the virtual lab against two or three *independently
addressed* TURN servers (each fake on its own loopback IP, mirroring real deployments),
short allocation lifetimes so a killed server is detected in seconds, and the RFC
receive-side permission gate ON by default. `FakeTurnServer` gained that gate plus
injectable allocation refusals (quota/auth) and send-path counters.

| Scenario | Test | Proof |
|---|---|---|
| Lose one of two relays | `TwoRelays_LoseOne_RelayOnlySessionSurvivesOnTheSurvivor` | relay-only session keeps flowing on the survivor, same connection objects |
| Relay restarts in place, both allocations change | `RelayRestartInPlace_BothAllocationsChange_SessionHealsWithoutFreshTicket` | same session object heals via reallocation announce + #29 records; new relayed address adopted |
| Differing relay preferences | `DifferingRelayLists_MeetThroughTheCommonRelay` | A=[X,Y], B=[Y,Z] meet through Y under strict permissions |
| Quota/rate-limit refusal | `QuotaRefusal_RetriesAreBoundedAndRecoveryIsImmediate` | ladder gates retries to one attempt per step; immediate recovery once accepted |
| All relays down, then restored | `AllRelaysTemporarilyDown_SessionPendsThenRecoversOnRestoration` | explained pending state (no close, no false health), self-recovery on return |
| Relay DNS failure containment | `UnresolvableIrohHostname_DirectPathUnaffected` | bind stays bounded, direct path unaffected, `HasRelay` honest |

Two engine defects found by these tests and fixed in the same change: relay-leg
flapping (a cross-leg arrival demoting the confirmed leg into a permission livelock)
and condemned relay legs keeping their ready mark forever. The single-relay restart
cell in `TopologyLabTests` (fresh-ticket redial) remains as the pre-1.10 behavior
witness; the in-place heal above supersedes it operationally.

Real-infrastructure coverage: the #26 harness (`docs/TESTING.md` § #26) still runs
iroh-relay and coturn processes on real sockets; a second coturn instance for
cross-server permission behavior is the remaining env-gated gap (COTURN_BIN).


## #31 — resilience: outages, suspend-like pauses, MTU changes

`ResilienceTests.cs`, virtual lab, engine timers compressed below the outage durations
(the long-outage cell's real wait stands in for the issue's five-minute regime by
exceeding every configurable budget):

| Scenario | Test | Proof |
|---|---|---|
| 1 s outage | `BriefOutage_1s_...` | under the validation budget: never left `Open`, no ceremony |
| 30 s outage | `Outage30s_...` | honest wounded state, bounded datagram spend (no storm), same-object heal |
| Outage past every budget | `OutageLongerThanEveryBudget_...` | honest `Dead`, same-object revival when the route returns (crypto counters/replay window intact) |
| Suspend-like pause | `SuspendLikePause_...` | 12 s total silence; timers fire once after wake (no storm, bounded probes), traffic returns |
| No network notifications | `NoNetworkWatch_TotalStunSilence_...` | total STUN silence at the periodic refresh itself drives the bounded revalidation/rebind; reflexives recover with visibility |
| MTU shrinks mid-flow | `MtuShrankMidFlow_...` | RFC 8899 re-verification catches the shrink, falls back to the floor, keeps flowing |
| MTU across migration | `MtuClimbResetsOnPathMigration` | rebind (endpoint change) forgets the old path's confirmed MTU and re-climbs |
| Faulted dial stays dead | `FaultedDial_IsNeverZombieRevived` | a pin-refused dial is never revived into `Open` by later traffic |
| Dispose wins | `DisposeDuringRecovery_...` | disposal mid-recovery silences the node; its peer never comes back to life |

Engine changes that surfaced here: the punch budget is monotonic (suspend-proof), PMTU
re-verification (`PmtuReprobeInterval`, default 5 min) detects a mid-connection MTU shrink
and falls back, path migration resets the PMTU climb, total-STUN-silence at the refresh
triggers recovery when OS notifications are absent, and a `Dead` connection keeps bounded
1/s beacons for five minutes (completed handshakes only — stranger-flood husks never
beacon) so a rebinded peer can be found again.

**Known gap**: a BOTH-sides-`Dead` rebind while the STUN path is dark (stale reflexives)
does not heal in the lab — beacons flow but PACK replies do not return. The single-side
variants (RoamingTests' rebind, the outage ladder above) all heal; the corner is recorded
rather than claimed.


## #32 — transfer recovery and resume

`BlobResumeTests.cs`, virtual lab, one `DownloadAsync` call per scenario — the question
is never "does a retry work" but "does the SAME call finish byte-exact". FlowBytes =
512 KiB through an 8 Mbit/s shaped link unless noted.

| Scenario | Test | Proof |
|---|---|---|
| 30 s total blackout | `ThirtySecondBlackhole_SameCall_RidesOutAndCompletes` | one call sits through an outage past the 30 s stall clock (paused while pathless) and completes; 41 retransmits, 0 conservative resumes |
| Direct path cut mid-transfer | `DirectPathCut_MidTransfer_CompletesThroughTheRelay` | same connection degrades to the relay leg; transfer continues without losing verified progress |
| Provider rebind + 3 s blackout | `ProviderRebindAndBlackout_MidTransfer_SameCallCompletes` | session heals onto the provider's new endpoint mid-transfer |
| Provider process restart | `ProviderRestart_SameTicket_ResumesFromCheckpointInOneCall` | the original call re-dials the same ticket; the successor serves only the tail (374 chunks vs 512 total — checkpointed prefix never re-crosses the wire) |
| Directory restart | `DirectoryTransfer_ProviderRestart_ManifestAndRootsCarryAcrossRedial` | a directory is N streams on one ticket: manifest fetched once, finished files skipped via carried-over roots, the in-flight file resumed at checkpoint — successor served 292/450 chunks |
| Wrong-identity responder | (see below) | a stranger who never answers is indistinguishable from a dead provider — riding out is correct; refusal must actually ARRIVE to be terminal |
| Refused dial (incompatible peer) | `IncompatiblePeer_RefusalIsTerminal_NotRiddenOut` | kepless-peer refusal surfaces in ~30 ms, never riding the 10 min budget |
| Tampered chunks | `TamperedFrame_IsTerminal_NeverRiddenOut` | first bad chunk fails CV verification terminally; no recovery budget spent |
| Cancellation mid-blackout | `Cancellation_DuringBlackout_TerminatesPromptly` | honored in ~3 ms while the route is dark |
| Session key freshness | `SessionRecreations_NeverReuseAKeyOrNoncePair` | provider drops every chunk past 80 on a live path; the stall re-dials; every Welcome's provider nonce is stable within a session and distinct across sessions |

What "terminal" means here: the recovery classifier only rides route facts (closed,
quiet, stalled, dial timed out, send outliving the pathlessness budget). A Bye, a bad
chunk, a root mismatch, or a refused handshake are verdicts and surface at once.

`BlobsTests.ProviderDisposed_...` keeps the other half: a provider that never comes
back exhausts `RecoveryTimeout` and the surfaced `TimeoutException` says exactly that
("could not be re-established within 12 s"), promptly and never a hang.

Deliberate coverage notes: the five-minute regime from the issue is represented by the
30 s blackout exceeding every per-attempt clock — the recovery budget, not the outage
length, is the mechanism under test. Mid-Hello/Welcome interruption is exercised by the
stall-and-redial cell (the second session re-runs Hello/Welcome from scratch);
simultaneous-roam and relay-failover *connection* survival are #31/#30's tables — this
file proves the transfer layer on top of them.


## #20 — blob congestion control: selection, controller, acceptance

The source survey is in `docs/BLOBS.md` § "Component selection". kcp2k remains a
possible managed ARQ adapter, subject to its documented congestion-control caveat;
LiteNetLib is a transport alternative. The Lidgren maintenance claim is unverified,
and System.Net.Quic is excluded by the current no-native-transport requirement.
No candidate integration has completed the AOT, resource, cancellation and fairness
comparison. The receiver-side controller provisionally preserves the existing wire
and adapts RFC 6298/8085/9002/6675 ideas. These tests validate its measured behavior;
they do not establish that writing custom control is preferable to reuse.

`CongestionTests.cs` (acceptance) and the re-measured `BottleneckTests`/`LossLadderTests`
(evidence, `docs/BASELINES.md` § "Controller vs fixed window"):

| Claim | Test | Proof |
|---|---|---|
| thin-queue collapse healed | `ThinQueue_ControllerAvoidsTheFixedWindowCollapse` | controller beats the fixed-window baseline through the same 16-packet queue, measured sequentially on the same host |
| loss recovery, same process | `LossyLink_BothModesRecoverAndVerify_InProcess` | both modes encounter real packet drops, retransmit, and finish byte-exact; relative elapsed times are logged as measurements |
| timer and window adaptation | `Controller_AdaptsToRttAndBacksOffRepeatedLoss` | controlled RTT samples shorten the timer; repeated loss backs it off; clustered loss reduces the window; migration resets estimates |
| response bytes accounted | `RetransmittedResponses_AreCountedAsWireLoad` | a duplicating provider (1 chunk in 8 twice) lands exactly 64 KiB of duplicate bytes in `BlobTransferStats`, counted as wire load, transfer still completes |
| aggregate budget | `SharedBudget_ConcurrentDownloadsDivideOnePie` | two concurrent downloads share one 96 KiB `BlobFlowBudget`; a 5 ms sampler never observes the ledger past the cap, the pie is exercised, and it drains to zero |
| migration resets conservatively | `ProviderRoamMidTransfer_...` | provider rebinds mid-transfer (fresh port, seamless adoption); ≥ 1 conservative resume recorded, transfer completes verified |
| fixed-window mode re-runnable | `PINHOLE_BLOB_FIXED_WINDOW=1` env | rebuilds the recorded baseline behavior for same-day A/B runs |

Relative throughput depends on OS timer granularity and concurrent runner load. Recorded
Release benchmarks remain evidence for a particular machine; a single shared-CI A/B
measurement does not establish a universal speed ordering. Test overrides are scoped to
the current async execution context so a baseline run cannot change unrelated transfers.

Engine-adjacent bugs the controller work surfaced and fixed: re-requests were gated on
the same window whose lost reservations held it shut (a recovery deadlock — the fixed
window could never hit it because it never shrank), the checkpoint cadence change
initially wrote no state for sub-250 ms attempts (resume tests caught it), and
connection-closed detection relied on `Send` throwing rather than an explicit check.


## #34 — bounded resources under churn, hostile input, and load

`BoundedResourceTests.cs`, virtual lab. The discipline is *ledgers, not vibes*: each
test asserts the specific counter that would grow if the layer leaked — the flow
budget's `UsedBytes`, the lab's live-socket ledger (`VirtualNetwork.LiveSockets`,
incremented at socket construction, decremented exactly once on dispose), and the
node's connection table. Process heap is a coarse end-to-end slope check after warmup,
with a total-growth cap. Resource tests run in a nonparallel collection and a dedicated
fresh process so other tests' allocations and background work cannot contaminate it.

| Scenario | Test | Proof |
|---|---|---|
| Repeated cancel + resume | `RepeatedCancelResume_ReturnsEveryReservation` | 8 cycles, each cancelled mid-transfer: reservations return immediately, sockets stay flat, heap growth stays below 512 KiB/cycle and 2 MiB total, and every attempt leaves a checkpoint that the final pass resumes byte-exact |
| Concurrent transfers on one budget | `ConcurrentDownloads_OnOneBudget_AllComplete_AndItDrains` | 12 downloads share a 2 MiB pie (real contention — queued reservations); all finish byte-exact, budget drains to zero, no socket leaks |
| Provider restart churn | `ProviderRestartChurn_OneCall_LeavesNoDebt` | 4 provider process restarts inside ONE download call: successor nodes bind and dispose repeatedly; budget used = 0 and sockets settled afterward |
| Failed dials | `FailedDials_LeaveNoConnectionHusks` | 6 sequential + 24 concurrent dials to a dead peer leave `node.Connections` empty — timed-out attempts are reaped, not retained |
| Repeated disposal | `RepeatedNodeDisposal_LeavesTheSocketLedgerFlat` | 12 bind/dispose cycles: live-socket count identical before and after — no pump or timer pins a dead host's socket |
| Hostile ticket-holder barrage | `TicketHolderBarrage_NeverAmplifies_AndHonestPeerCompletes` | authenticated peer floods 200 undecryptable datagrams + 100 Hellos: junk gets zero replies, foreign-session Hellos get zero replies, bound-session Hellos get ≤1 Welcome each — no amplification — while an honest download completes undisturbed |

Two shared-state lessons the tests encode: assertions about `BlobFlowBudget.Shared`
are racy under parallel tests, so concurrent-sensitive checks use a private budget;
and `WelcomeNonceSeen` fires per Welcome, not per session — provider nonces are stable
within a connection by design and distinct across session recreations.

### The soak harness

`MixedWorkloadSoak` is skipped unless `PINHOLE_SOAK_MINUTES` names a duration:

```sh
PINHOLE_SOAK_MINUTES=60 PINHOLE_SOAK_SEED=20640 \
  dotnet test tests/Pinhole.Tests -c Release -f net10.0 \
    --filter "FullyQualifiedName~MixedWorkloadSoak"
```

Two downloaders share an 8 Mbit/s shaped link and a private 4 MiB flow budget.
Each cycle combines an ordinary download with an ordinary download, a 600–1400 ms
blackout after verified progress, or cancellation followed by an actual verified
checkpoint resume. Every completed file is compared byte for byte and deleted;
disk usage stays bounded. All three cases warm up before measurement. The first
three measured cycles cover each case, then the recorded seed chooses the mix.
`PINHOLE_SOAK_SEED` defaults to decimal 20640; it also determines the file bytes.

Every 60 seconds, and at completion or failure, the harness appends raw samples
to `$TMPDIR/pinhole-soak/<timestamp>-<id>/soak-observations.csv`. Set
`PINHOLE_SOAK_REPORT_DIR` to choose a persistent report directory, and
`PINHOLE_SOAK_COMMIT` to record the source commit. `metadata.json` records runtime,
architecture, assembly hashes, coverage, warm baseline and budgets before the
measured loop starts. A failure writes its seed and cycle to `failure.json`.
Previously written samples survive a process crash or runner kill.

Each cycle requires the original live-socket count, zero provider connections
and serving tasks, and zero private/shared flow-budget debt. Post-collection
samples track heap, process threads, handles, active managed timers, pending
thread-pool work, CPU time, cumulative allocations, verified bytes and workload
counters. The initial budgets are baseline plus 16 MiB heap, 16 threads,
32 handles and 32 timers, with at most 64 pending thread-pool items. Average CPU
allows four times warmup usage with a one-core minimum; allocation bytes per
verified byte allow four times warmup usage with a 128-byte minimum. Both exact
limits are stored in the metadata.

After five minutes of settling and at least one hour of samples, linear leak
slopes must stay below 2 MiB heap/hour, one thread/hour, two handles/hour and one
timer/hour. A short smoke run validates the harness and absolute budgets; it
does not exercise the long-run slope gate or establish release reliability.
These initial budgets need review with the observations before release. The
existing eight-cycle cancellation heap gate remains unchanged.

### What this does NOT yet cover (open #34 remainder)

- **24 h / 72 h scheduled soaks** — require completed runs and attached raw
  observations. This workload covers concurrent transfers, cancellation/resume
  and brief blackouts in the portable lab. Repeated roaming, relay restarts,
  intermittent long outages and real OS networking need additional long-run
  coverage; one timed run does not complete #34.
- **`NodeEngine.MaxConnections` flood** — COVERED: `PinholeOptions.MaxConnectionsOverride`
  (internal, like the other test seams) shrinks the stranger-flood bound, and
  `AttackTests.MaxConnectionsFlood_RealHandshakes_RefusesOverflowAndRecovers` proves
  the cap with real handshakes — exactly cap strangers admitted, overflow refused
  into dial timeouts, freed slots handed to the next dial. The raw-datagram bound
  stays covered by `PuncFlood_FromStrangers_ConnectionTableStaysBounded`.
- **Frame/ticket/manifest fuzz reuse** — COVERED: `ParserPropertyTests.cs` puts the
  untrusted-byte parsers under FsCheck properties (arbitrary bytes never throw
  outside the documented contract, valid encodings round-trip, decoded values
  satisfy domain invariants). It already found one real bug by inspection:
  `Manifest.Decode` accepted negative entry sizes — now rejected, pinned by
  `ManifestDecode_NegativeSize_IsRejected`. FsCheck prints the minimized failing
  input on any failure, ready to seed a regression.
- **Previous-version interop** — COVERED: `InteropTests` builds the checked-in
  `Interop/` host against the last release commit (1.9.0, `3ef16ea`) in a git
  worktree under `$TMPDIR/pinhole-interop/` and runs real-UDP blob transfers both
  directions. Verified on v2 connection strings; the v3 (endpoint-key) ticket is
  refused by the old parser as a clean `FormatException`. Auto-skips on shallow
  clones — CI needs `fetch-depth: 0`. Both child output pipes are drained throughout
  each 2 MiB transfer, so diagnostic output cannot block the old peer's receive
  thread. Cached hosts rebuild when the harness changes, with runtime shims
  regenerated from the immutable release source.
- **Relay allocation debt** — virtual-lab TURN is emulated on loopback; allocation
  counting against a real coturn belongs to the env-gated #26 harness.
- **Controller starvation at sustained size** — FIXED: scaling the cancel test's
  warmup to 4 MiB on the standard shaped link exposed two controller defects,
  both fixed in this change. Re-requests were double-charging the flow budget
  (N+1 reservations per retried chunk — sustained loss could deny recovery the
  pie it was repaying), and the congestion-avoidance pacer divided by unbounded
  SRTT so queue delay throttled the issue rate quadratically with the window.
  A follow-on defect closed under #36: requests could outrun the sink's
  512-chunk reorder window, floor-dropping arrivals while consuming their
  reservations (never re-requested); the request horizon is now capped at
  `applied + reorderSpan`, pinned at unit scale by
  `LossLadderTests.BeyondReorderHorizon_NoDuplicateFlood`. Post-fix: 4 MiB
  completes on the same link in 6–12 s with zero duplicate bytes, verified by
  `SustainedSize_ThroughTailDrop_DoesNotStarve` (env-gated with the soak).
