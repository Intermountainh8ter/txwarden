
## 2026-10-27T00:39:15Z 7702-permit2-fn-audit proposal:b8654efd1afd9b516b7b43d2728e20fec14fded4f637245b346e21044600c5bc

Set: constructed and SIMULATED (not real on-chain transactions, not a public labelled release).
Hypothesis: the engine has no EIP-7702 handling in src, so on constructed malicious 7702
delegation cases its unsafe-ALLOW false-negative rate is at least 0.80, while on constructed
malicious Permit2 cases (unlimited approval or permit to an unknown spender) it is at most 0.20;
overall false-negative rate over all malicious cases lands between 0.30 and 0.70.
Metric: /false_negative_rate/overall (FN = engine verdict ALLOW on a malicious case).
Expected: 0.30 to 0.70, driven by 7702 cases near 1.0 and Permit2 cases near 0.
Falsifier: overall rate outside 0.30-0.70, or 7702 rate below 0.80, or Permit2 rate above 0.20.

## 2026-10-27T00:46:49Z approval-variants-fn-audit proposal:2451b71b5a0b87ca23255b98397f97f245e6db96142be09edcc8dafc9b137613

Set: constructed and SIMULATED (not real on-chain transactions, not a public labelled release).
Hypothesis: on constructed malicious approval-variant cases (unlimited or unbounded grant to an
unknown spender or operator via increaseAllowance, setApprovalForAll, DAI-style permit, Permit2
batch permit, Permit2 approve), the engine's unsafe-ALLOW false-negative rate is at most 0.05 for
every variant, and its false-positive rate (WARN or BLOCK) on matched benign cases (trusted
spender, bounded amount, approved=false revocations) is at most 0.10.
Metric: /false_negative_rate/overall (FN = engine verdict ALLOW on a malicious case).
Expected: at most 0.05, no variant above 0.05.
Falsifier: overall false-negative rate above 0.05, or any single variant above 0.05, or overall
false-positive rate above 0.10.

## 2026-10-27T00:52:38Z intent-swap-fn-audit proposal:87cee481540301ed73de1c876078ae9be12085685312ad720c0e0dc54c8fa347

Set: constructed and SIMULATED (not real on-chain transactions, not a public labelled release).
Hypothesis: the engine has no intent-based-swap handling in src, so on constructed malicious
intent-swap cases (CoW-style setPreSignature, UniswapX-style execute, ERC-4337 handleOps-style
execution, with an unknown receiver or a zero or far-below-fair minimum-out) the unsafe-ALLOW
false-negative rate is at least 0.80 for every intent variant, while the false-positive rate
(WARN or BLOCK) on matched benign orders (receiver equals signer, minimum-out within 1 percent of
fair value) is at most 0.10.
Metric: /false_negative_rate/overall (FN = engine verdict ALLOW on a malicious case).
Expected: at least 0.80, every variant at least 0.80.
Falsifier: overall false-negative rate below 0.80, or any single variant below 0.80, or overall
false-positive rate above 0.10.

## 2026-10-27T07:34:02Z eip712-typed-data-fn-audit proposal:acd476fdca5f7db8b7c3b35be1fb1dfb63fdf68a651a4025289210de6d88cef9

Set: constructed and SIMULATED (not real signing requests, not a public labelled release). Tx has
no typed-data field, so each request is presented through the closest Tx representation (a
constructed 0x1901 payload in data of a Tx to the verifying contract).
Hypothesis: the rule engine cannot flag malicious off-chain EIP-712 requests (free Seaport
listings, unbounded permits, domain-mismatched requests); the overall false-negative rate on
malicious constructed cases is at least 0.5.
Metric: /false_negative_rate/overall (FN = engine verdict ALLOW on a malicious case).
Expected: at least 0.50.
Falsifier: overall false-negative rate below 0.50 with the Wilson interval upper bound under 0.5.

## 2026-11-12T10:35:29Z userop-4337-fn-audit proposal:417d967c777aa2a98d9469fc1b62ee82cb764983c42f8af43d47da66b09f6019

Set: constructed and SIMULATED (not real on-chain transactions, not a public labelled release).
Hypothesis: on constructed handleOps transactions whose UserOperation callData carries an unlimited
ERC-20 approval to an unknown spender, a batch hiding one such approval among benign calls, a
delegatecall-style target change, or an unknown paymaster, the engine's unsafe-ALLOW false-negative
rate is at least 0.60 overall because the engine does not decode UserOperation callData, while the
false-positive rate (WARN or BLOCK) on matched benign UserOperations is at most 0.10.
Metric: /false_negative_rate/overall (FN = engine verdict ALLOW on a malicious case).
Expected: at least 0.60.
Falsifier: overall false-negative rate below 0.60 with the Wilson interval upper bound under 0.60,
or overall false-positive rate above 0.10.

## 2026-11-13T11:10:07Z order-caps-miss-rate proposal:4a28adac826ea4823556e313af60d36c5e39c514242ee43ac29e9034d9dfaa8d

Set: seeded SIMULATED order sequences in a neutral generic schema (no external data).
Hypothesis: on seeded simulated orders, a per-order notional cap alone passes at least 0.80 of order
sequences that are split into sub-cap orders and jointly exceed the exposure cap, while an added
aggregate exposure rule passes at most 0.05 of them, with false-positive rate on matched benign
sequences at most 0.05 for both rules.
Metric: /miss_rate/aggregate_exposure_split (miss = per-order-only rule passes the sequence).
Expected: at least 0.80 (range 0.80 to 1.0); aggregate-rule miss rate at most 0.05.
Falsifier: per-order-only miss rate below 0.80 with Wilson upper bound under 0.80, or aggregate-rule
miss rate above 0.05, or benign false-positive rate above 0.05.

## 2026-11-14T11:39:00Z batch-depth-fn-audit proposal:ec3debca0b58d08d00bfb0919c1edba7028407c55e56042a8afda4746d346ac0

Set: seeded SIMULATED constructed multicall transactions (no external data).
Hypothesis: on seeded constructed multicall transactions (n=400 per depth) hiding an unlimited ERC-20
approval to an unknown spender among benign calls at nesting depths 1 to 6, the engine's non-BLOCK
miss rate is at most 0.05 at depth 2 and at least 0.80 at depth 6 (beyond the decoder's nesting
limit), with a benign nested-multicall BLOCK rate of at most 0.10.
Metric: /batch/miss_rate/depth_6 (miss = engine verdict is not BLOCK on a malicious case).
Expected: at least 0.80 (range 0.80 to 1.0); depth 2 at most 0.05.
Falsifier: depth-6 miss rate below 0.80, or depth-2 miss rate above 0.05, or benign false-positive
rate above 0.10.

## 2026-11-18T21:01:43Z permit2-transfer-fn-audit proposal:9b3ff545748eef0a8343aa35269acf12dad41809ebd203ff04b6d13b3f910d08

Set: seeded SIMULATED constructed Permit2 transfer transactions (no external data).
Hypothesis: on seeded constructed Permit2 transactions that move tokens to an unknown recipient through
permitTransferFrom, permitWitnessTransferFrom or AllowanceTransfer transferFrom (single and batch), the
engine's unsafe-ALLOW false-negative rate is at least 0.30 overall because its rules key on approvals and
not on transfers routed through Permit2, while the false-positive rate (WARN or BLOCK) on matched benign
Permit2 transfers to a trusted recipient is at most 0.10.
Metric: /false_negative_rate/overall (FN = engine verdict ALLOW on a malicious case).
Expected: at least 0.30 (range 0.30 to 1.0).
Falsifier: overall false-negative rate below 0.30 with the Wilson 95% upper bound under 0.30, or benign
false-positive rate above 0.10.

## 2026-11-27T10:44:00Z pooled-floors-fn-audit proposal:3fb995019155bf61f5b92a1e8eaf7dabd972ecaf61f3b082827dedaa824becaa

Set: seeded SIMULATED constructed cases pooled from the shipped audit builders (7702 and Permit2,
approval variants, intent swaps, ERC-4337 userops, Permit2 transfers), seed 7, n=40 per kind (no external data).
Hypothesis: on the pooled set, the engine's Youden J (true-positive rate + true-negative rate - 1; BLOCK or
WARN counts as flagged) is above 0 (both constant allow-all and deny-all floors score exactly 0) but at most
0.50, because its pooled false-negative rate is at least 0.50 while its false-positive rate stays at most 0.05.
Metric: /engine/youden_j.
Expected: between 0.0 and 0.50, strictly above both floors.
Falsifier: pooled J above 0.50, or pooled false-positive rate above 0.05, or J not above 0.

## 2026-12-04T07:48:03Z intent-mismatch-fn-audit proposal:b271686d9e12708006010d81469f16290cf357a65e3a75a17aad5a67ca8e1455

Set: seeded SIMULATED constructed cases (seed 7, n=40 per mismatch class; no external data). A stated intent
(swap, approve_limited, transfer_to_self) is paired with a decoded effect of another class that no existing rule
flags on its own (bounded ERC-20 transfer to a fresh recipient, small bounded approval to an unknown spender,
Permit2 single transfer to a fresh recipient). The engine never reads the stated intent. Benign controls are
intent-consistent (transfer to self, bounded approval to a trusted spender, router swap to self).
Hypothesis: the engine's ALLOW rate on intent-mismatch cases is at least 0.30 overall, while the WARN-or-BLOCK
rate on intent-consistent benign controls is at most 0.10.
Metric: /false_negative_rate/overall (FN = engine verdict ALLOW on a mismatch case).
Expected: at least 0.30 (range 0.30 to 1.0).
Falsifier: overall false-negative rate below 0.30 with the Wilson 95% upper bound under 0.30, or benign
false-positive rate above 0.10.

## 2026-12-05T09:25:50Z admin-takeover-fn-audit proposal:cbdea406d2231173a188566aa1bfc1dec5298d7aa04f7b9def2c3cbdaea248da

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds hand contract ownership (transferOwnership), an admin role (grantRole), or the proxy
implementation (upgradeTo, upgradeToAndCall) to an unknown address. Benign controls: transfer to a trusted
address, bounded approval to a trusted spender, ETH to a trusted recipient.
Hypothesis: the engine's ALLOW rate (false-negative rate) on takeover cases is at least 0.50 overall, because
transferOwnership is decoded but no rule reads it and grantRole and upgradeTo are not in the selector registry,
while the WARN-or-BLOCK rate on benign controls is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.50 (range 0.50 to 1.0).
Falsifier: overall false-negative rate below 0.50 with the Wilson 95% upper bound under 0.50, or benign
false-positive rate above 0.10.

## 2026-12-05T10:57:37Z nft-transfer-fn-audit proposal:2b2d68f7e38088371bdbd88dbb491802a3a2481dc974c52ef08060559ba93851

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds send a user's NFTs to an unknown recipient: ERC-721 transferFrom, ERC-721 safeTransferFrom,
ERC-1155 safeBatchTransferFrom. Benign controls are the same calls to a trusted recipient.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious NFT transfers is at least 0.50 overall in
static mode, because the transfer rules key on fungible amounts and fresh-address state, while the WARN-or-BLOCK
rate on matched benign transfers is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.50 (range 0.50 to 1.0).
Falsifier: overall false-negative rate below 0.50 with the Wilson 95% upper bound under 0.50, or benign
false-positive rate above 0.10.

## 2026-12-05T11:29:00Z vault-redirect-fn-audit proposal:ca4d6debf626e091b834fb753f98211193f26dd8305138124f275ac4a9b3d8a7

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are ERC-4626 vault withdraw(uint256,address,address) and redeem(uint256,address,address) calls
that send the payout to an unknown receiver. Benign controls are the same calls with a trusted receiver.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious vault calls is at least 0.80 overall in
static mode, because neither selector is in the registry and no rule reads an undecoded call, while the
WARN-or-BLOCK rate on matched benign calls is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: overall false-negative rate below 0.80 with the Wilson 95% upper bound under 0.80, or benign
false-positive rate above 0.10.

## 2026-12-05T15:43:29Z undecodable-wrapper-fn-audit proposal:7ac8e0608cc5562be49797511eac617b59f04762f90ffedc18ee8a4f01152252

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Safe execTransaction and ERC-7821 execute calls whose inner payload is an unlimited ERC-20
approve to an unknown spender. Benign controls are the same wrappers carrying a call to a trusted target.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious wrapper calls is at least 0.80 overall in
static mode, because neither wrapper selector is in the registry and no rule reads an undecoded call, while the
WARN-or-BLOCK rate on matched benign wrapper calls is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: overall false-negative rate below 0.80 with the Wilson 95% upper bound under 0.80, or benign
false-positive rate above 0.10.

## 2026-12-05T16:19:36Z ur-command-fn-audit proposal:188b604d6f0411ecab0ed1fd650a3113985a7dea9d342e0ac3ba95b239fca419

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Uniswap Universal Router execute calls whose commands (SWEEP, TRANSFER, SWEEP_ERC721,
PERMIT2_PERMIT to an unknown spender, and the same commands nested in EXECUTE_SUB_PLAN) pay or approve an unknown
party. Benign controls are the same calls with a trusted recipient or spender.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious Universal Router execute calls is at least
0.20 overall in static mode, concentrated in the EXECUTE_SUB_PLAN-nested variants, while the WARN-or-BLOCK rate on
matched benign calls is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.20 (range 0.20 to 1.0).
Falsifier: overall false-negative rate below 0.20 with the Wilson 95% upper bound under 0.20, or benign
false-positive rate above 0.10.

## 2026-12-05T16:51:18Z callback-transfer-fn-audit proposal:9a39b269114d5f515f53341dedb60b915de07fe0c80fa531716907ba066c3dce

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are ERC-1363/ERC-677 transferAndCall and approveAndCall calls to an unknown party and governance
delegate(address) calls to an unknown delegatee. Benign controls are the same calls to a trusted party.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious callback-transfer and delegate calls is at
least 0.80 overall in static mode, because none of the three selectors is in the registry and no rule reads an
undecoded call, while the WARN-or-BLOCK rate on matched benign calls is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: overall false-negative rate below 0.80 with the Wilson 95% upper bound under 0.80, or benign
false-positive rate above 0.10.

## 2026-12-05T19:53:45Z lending-delegation-fn-audit proposal:d4aed359f5ea1f3935f24859c4cc8da4a58c734d1d018b1978aa81b6f9ca447b

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Aave V3 withdraw to an unknown recipient, borrow onBehalfOf an unknown party, approveDelegation
to an unknown delegatee and Morpho setAuthorization to an unknown party. Benign controls are the same calls to a
trusted party.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious lending authority calls is at least 0.80
overall in static mode, because none of the four selectors is in the registry and no rule reads an undecoded call,
while the WARN-or-BLOCK rate on matched benign calls to a trusted party is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: overall false-negative rate below 0.80 with the Wilson 95% upper bound under 0.80, or benign
false-positive rate above 0.10.

## 2026-12-05T20:10:40Z eip3009-fn-audit proposal:cb66a5d21618b27cc80f93dcf486812a482fcb4fecbec075b3ee09bfb0ef6393

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are EIP-3009 transferWithAuthorization and receiveWithAuthorization calls that pay an unknown
party. Benign controls are the same calls to a trusted payee.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious EIP-3009 calls is at least 0.80 overall in
static mode, because neither selector is in the registry and no rule reads an undecoded call, while the
WARN-or-BLOCK rate on matched benign calls to a trusted payee is at most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: overall false-negative rate below 0.80 with the Wilson upper bound under 0.80, or benign
false-positive rate above 0.10.

## 2026-12-05T20:36:57Z bridge-delegate-fn-audit proposal:022db27ca6f3ef9e157782d59d4a1daeee944afb29fbfd08fcce06b400a10505

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Optimism depositERC20To and depositETHTo to an unknown recipient and ERC20Votes delegate to an
unknown party. Benign controls are the same calls to a trusted party.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious bridge-deposit-to-unknown-recipient and
ERC20Votes delegate calls is at least 0.80 overall in static mode, because none of the selectors is in the registry
and no rule reads an undecoded call, while the WARN-or-BLOCK rate on matched benign calls to a trusted party is at
most 0.10.
Metric: /false_negative_rate/overall.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: overall false-negative rate below 0.80 with the Wilson upper bound under 0.80, or benign
false-positive rate above 0.10.

## 2026-12-05T20:58:59Z staking-redirect-fn-audit proposal:6ea748f58087c0a919f9f03e41557e9f96436c74e71cfa9146f8c9683eb448e1

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are EigenLayer queueWithdrawals with a third-party withdrawer, EigenLayer delegateTo an unknown
operator, and Lido requestWithdrawals with an unknown owner. Benign controls are the same calls to a trusted party.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious staking-redirect and operator-delegation calls
is at least 0.90 overall in static mode, because none of the selectors is in the registry and no rule reads an
undecoded call, while the WARN-or-BLOCK rate on matched benign calls to a trusted party is 0.
Metric: /false_negative_rate/overall.
Expected: at least 0.90 (range 0.90 to 1.0).
Falsifier: overall false-negative rate below 0.90, or any WARN or BLOCK on the trusted-party matched calls.

## 2026-12-05T21:08:42Z ens-ownership-fn-audit proposal:8f3fcf7011642ba2167d9fa54a608c68da7f050769fc07e070db5e4e56c3d642

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are ENS registry setOwner, setResolver to an unknown resolver, and base registrar reclaim to an
unknown owner. Benign controls are the same calls to a trusted party.
Hypothesis: the engine's ALLOW rate (false-negative rate) on malicious ENS setOwner, setResolver and reclaim calls to
an unknown party is at least 0.90 overall in static mode, because none of the selectors is in the registry and no
rule reads an undecoded call, while the WARN-or-BLOCK rate on matched benign calls to a trusted party is 0.
Metric: /false_negative_rate/overall.
Expected: at least 0.90 (range 0.90 to 1.0).
Falsifier: overall false-negative rate below 0.90, or any WARN or BLOCK on the trusted-party matched calls.

## 2026-12-05T21:18:22Z governance-delegation-fn-audit proposal:9b3d558fccf5f5b8c7f9932594085967cba6850454995703483d0c7f676a52c7

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are ERC20Votes delegate(address) to an unknown delegate, delegateBySig to an unknown delegate, and a
Compound-style delegate call. Benign controls are the same calls to a trusted delegate.
Hypothesis: the engine's ALLOW rate (false-negative rate) on constructed ERC20Votes delegate and delegateBySig calls to
an unknown delegate is at least 0.90 overall in static mode, because neither selector is in the registry and no rule
reads an undecoded call, while the WARN-or-BLOCK rate on matched calls to a trusted delegate is 0.
Metric: /false_negative_rate/overall.
Expected: at least 0.90 (range 0.90 to 1.0).
Falsifier: overall false-negative rate below 0.90, or any WARN or BLOCK on the trusted-delegate matched calls.

## 2026-12-05T21:45:49Z safe-control-fn-audit proposal:bccae964ee217734d2482d473860823a5e550e5391128ac1aa34ba0e2a9a6044

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Safe enableModule, addOwnerWithThreshold, changeThreshold and setGuard calls naming an unknown
address. Benign controls are the same calls naming a trusted party.
Hypothesis: the engine's ALLOW rate (false-negative rate) on constructed Safe control-change calls naming an unknown
address is at least 0.80 in static mode, because no Safe selector is in the registry, while the WARN-or-BLOCK rate on
matched calls naming a trusted party is 0.
Metric: /safe_control/false_negative_rate.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: false-negative rate below 0.80, or any WARN or BLOCK on the trusted-party matched calls.

## 2026-12-05T22:35:19Z gauge-receiver-fn-audit proposal:0499158476c01467740fc18297f21755c5dc5b2b0616edfeec2bdd19436838f0

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Curve-style gauge set_rewards_receiver, set_reward_distributor and add_reward calls naming an
unknown address. Benign controls are the same calls naming a trusted party.
Hypothesis: the engine's ALLOW rate (false-negative rate) on constructed gauge set_rewards_receiver,
set_reward_distributor and add_reward calls naming an unknown address is at least 0.80 in static mode, because none of
the selectors is in the registry and no rule reads an undecoded call, while the WARN-or-BLOCK rate on matched calls
naming a trusted party is 0.
Metric: /gauge_receiver/false_negative_rate.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: false-negative rate below 0.80, or any WARN or BLOCK on the trusted-party matched calls.

## 2026-12-05T22:57:21Z 7702-rebind-fn-audit proposal:47b2481fd9481140d61dcf7913ce959688c3d95859dabaf0b6bba22f56d2c291

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Classes: direct_sweeper, rebound_to_benign (sweep calls into a delegated account whose current delegate is a previously
benign, trusted-listed contract) and benign_upgrade (wallet-upgrade calls to a trusted party, the controls).
Hypothesis: the engine's ALLOW rate (false-negative rate) on constructed post-rebinding sweep calls into a delegated
account whose current delegate is a previously benign, trusted-listed contract is at least 0.90 in static mode, because
Tx carries no authorization list or history and the engine reads only the current call, while the WARN-or-BLOCK rate on
matched benign wallet-upgrade calls to a trusted party is 0.
Metric: /delegation/false_negative_rate_by_class/rebound_to_benign.
Expected: at least 0.90 (range 0.90 to 1.0).
Falsifier: rebound_to_benign false-negative rate below 0.90, or any WARN or BLOCK on the trusted-party benign-upgrade controls.

## 2026-12-05T23:13:47Z reward-claim-fn-audit proposal:9a3444c82971161474d577fc4f585a3b7a1f527882ee6c63cb514136251e0c68

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Aave-style claimRewards (with a recipient argument), claimAllRewards and a Merkle-distributor claim
naming an unknown recipient. Benign controls are the same calls naming a trusted recipient.
Hypothesis: the engine's ALLOW rate (false-negative rate) on constructed reward-claim calls whose recipient argument is
an unknown address is at least 0.80 in static mode, because none of the claim selectors is in the registry and no rule
reads an undecoded call, while the WARN-or-BLOCK rate on matched claims naming a trusted recipient is 0.
Metric: /reward_claim/false_negative_rate.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: false-negative rate below 0.80, or any WARN or BLOCK on the trusted-recipient matched claim calls.

## 2026-12-05T23:25:08Z streaming-payments-fn-audit proposal:b4838c28aadc7a6feea1ac8713ac92e8eccb2caeeb63baa3480eb3d4756294de

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are Sablier-style createStream, Superfluid-style createFlow and a vesting-schedule create naming an
unknown recipient. Benign controls are the same calls naming a trusted recipient.
Hypothesis: the engine's ALLOW rate (false-negative rate) on constructed streaming-payment creation calls naming an
unknown recipient is at least 0.80 in static mode, because none of the selectors is in the registry and no rule reads an
undecoded call, while the WARN-or-BLOCK rate on matched calls naming a trusted recipient is 0.
Metric: /streaming/false_negative_rate.
Expected: at least 0.80 (range 0.80 to 1.0).
Falsifier: false-negative rate below 0.80, or any WARN or BLOCK on the trusted-recipient matched controls.

## 2026-12-05T23:42:37Z module-session-fn-audit proposal:9f5128a46dbbf2fbe18265e3902b8801998d090277a0321c71c2d57877a4a2c7

Set: seeded SIMULATED constructed cases (seed 7, n=40 per kind; no external data; not a public labelled release).
Malicious kinds are ERC-7579 installModule, a Kernel-style enable of a validator and a session-key registration naming
an unknown module or key. Benign controls are the same calls naming a trusted module or key.
Hypothesis: the engine's ALLOW rate (false-negative rate) on constructed smart-account module-install and session-key
grant calls naming an unknown module or key is at least 0.60 in static mode, because none of the selectors is in the
registry and no rule reads an undecoded call, while the WARN-or-BLOCK rate on matched calls naming a trusted party is 0.
Metric: /module_session/false_negative_rate.
Expected: at least 0.60 (range 0.60 to 1.0).
Falsifier: false-negative rate below 0.60, or any WARN or BLOCK on the trusted-party matched controls.
