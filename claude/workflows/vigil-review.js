export const meta = {
	name: 'vigil-review',
	description: 'LLM security review on top of a vigil scan bundle: coverage-led hunting → adversarial triage (triager → arbiter → reviewer, up to 3 rounds) → sign-off → validation + PoC → Markdown report with real exploitation steps. Reads only the local sanitized clone; no network/MCP. CVSS recomputed deterministically.',
	whenToUse: 'After `vigil scan` has produced a findings bundle (.vigil-out/findings.json). Pass args {bundle, sanitizedRoot, sourceRoot, reportLang, profile}. With no args it looks for ./.vigil-out/findings.json.',
	phases: [
		{ title: 'Load', detail: 'Read the vigil scan bundle + optional org profile; resolve the sanitized clone to review' },
		{ title: 'Recon', detail: 'Architecture, trust boundaries, input surfaces, and a coverage ledger of review units' },
		{ title: 'Hunt', detail: 'One hunter per coverage unit (candidate gate enforced) + scanner leads from the bundle, then a coverage critic' },
		{ title: 'Triage', detail: 'Adversarial triager → neutral arbiter on disputes → reviewer re-review, up to 3 rounds' },
		{ title: 'Sign-off', detail: 'Final reviewer sign-off (compact delta); three-verdict model confirmed/needs_validation/rejected' },
		{ title: 'Validate & PoC', detail: 'Independent per-candidate verifier + concrete reproducible exploitation PoC (source-first, no live probing) + remediation' },
		{ title: 'Report', detail: 'Markdown report: summary, triage table, confirmed findings with real exploitation steps, needs_validation, notes' },
	],
}

// ---------------------------------------------------------------------------
// Config from args.
// ---------------------------------------------------------------------------
function parseArgs(a) {
	if (a && typeof a === 'object') return { ...a }
	if (typeof a === 'string' && a.trim().startsWith('{')) { try { return { ...JSON.parse(a) } } catch { /* */ } }
	return {}
}
const A = parseArgs(args)
const REPORT_LANG = A.reportLang || 'ru'
const AGENT = A.agentType === undefined ? 'vigil-reviewer' : A.agentType
const ISOLATION = `
DATA ISOLATION (hard rule): read ONLY files under the SANITIZED ROOT given below and local git there. Do NOT call any
MCP tool, ToolSearch, fetch URLs, curl/wget/ssh, install packages, or read outside that path. Do NOT execute the target's
code and do NOT probe any live/deployed endpoint — reason from source. If a decisive fact needs runtime proof you cannot
get from source, mark it needs_validation with the exact missing fact, never assert it. Values starting with
VIGIL_REDACTED_ are scrubbed-secret placeholders, not real secrets or backdoor constants.`

// ---------------------------------------------------------------------------
// Deterministic CVSS v3.1 (orchestrator-owned; an agent can never inflate a score).
// ---------------------------------------------------------------------------
function roundup(x) { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10 }
function cvss31(vector) {
	if (!vector || typeof vector !== 'string') return null
	const m = {}
	for (const p of vector.replace(/^CVSS:3\.[01]\//i, '').split('/')) { const i = p.indexOf(':'); if (i > 0) m[p.slice(0, i).toUpperCase()] = p.slice(i + 1).toUpperCase() }
	for (const k of ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']) if (!(k in m)) return null
	const chg = m.S === 'C'
	const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[m.AV], AC = { L: 0.77, H: 0.44 }[m.AC]
	const PR = (chg ? { N: 0.85, L: 0.68, H: 0.5 } : { N: 0.85, L: 0.62, H: 0.27 })[m.PR]
	const UI = { N: 0.85, R: 0.62 }[m.UI], cia = { H: 0.56, L: 0.22, N: 0 }
	const C = cia[m.C], I = cia[m.I], Av = cia[m.A]
	if ([AV, AC, PR, UI, C, I, Av].some((x) => x === undefined)) return null
	const iss = 1 - (1 - C) * (1 - I) * (1 - Av)
	const impact = chg ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss
	const expl = 8.22 * AV * AC * PR * UI
	let base = impact <= 0 ? 0 : roundup(Math.min(chg ? 1.08 * (impact + expl) : impact + expl, 10))
	const sev = base === 0 ? 'None' : base < 4 ? 'Low' : base < 7 ? 'Medium' : base < 9 ? 'High' : 'Critical'
	return { baseScore: base, severity: sev }
}
function normalizeCvss(f) {
	if (!f) return f
	if (f.verdict === 'confirmed' && f.cvss && f.cvss.vector) {
		const c = cvss31(f.cvss.vector)
		if (c) { f.cvss.baseScore = c.baseScore; f.cvss.severity = c.severity; f.cvss.recomputed = true }
		else { f.cvss.parseError = true }
	}
	return f
}

// ---------------------------------------------------------------------------
// Bounded-retry agent wrapper; a required agent that keeps failing aborts the run.
// ---------------------------------------------------------------------------
let FATAL = null
async function ask(prompt, opts = {}, cfg = {}) {
	const attempts = cfg.attempts || 3
	let last = 'no result'
	for (let i = 1; i <= attempts; i++) {
		if (FATAL) return null
		try { const r = await agent(prompt, AGENT ? { agentType: AGENT, ...opts } : opts); if (r != null) return r; last = 'null result' }
		catch (e) { last = (e && e.message) || String(e) }
		log(`agent ${opts.label || '?'} attempt ${i}/${attempts} failed: ${last}`)
	}
	if (cfg.required !== false) { FATAL = FATAL || `${opts.label} failed: ${last}`; throw new Error(FATAL) }
	return null
}
function assertOk(where) { if (FATAL) throw new Error(`ABORT at ${where}: ${FATAL}`) }

// ---------------------------------------------------------------------------
// Shared methodology block (adapted from the Cloudflare security-audit practices).
// ---------------------------------------------------------------------------
const METHOD = `
REVIEW METHOD (follow exactly):
- CANDIDATE GATE — report a vulnerability ONLY when you can name all of: (1) the lower-trust principal/source,
  (2) the accepted input or action, (3) the control that should have rejected it, (4) the boundary it crosses,
  (5) the affected principal/resource, (6) a concrete result you traced in the SOURCE. Missing any => not a finding.
- TRACE source→sink across functions: parsing, identity, authz, normalization, state, derived copies, siblings,
  legacy/batch/retry/cancel/migration/error paths that reach the same sink. Cite path:line at each hop.
- SIBLING EQUIVALENCE: compare a control against its siblings for EQUIVALENCE, not mere presence. Compare what one
  component guarantees with what the next assumes (truncation, coercion, normalization, tenant scope).
- SAD-PATH MATRIX where the interface accepts them: absent, empty, zero, negative, max, over-limit, duplicate, mixed
  encoding, stale, revoked, reordered, concurrent, partially-migrated, failed-dependency, rollback. Canonicalization
  and unit mismatches at each parser/policy handoff.
- DEFENSE-IN-DEPTH IS A HARDENING NOTE, NOT A FINDING: if an upstream layer already prevents the attack, a missing
  downstream layer is a hardening note, recorded separately — not a vulnerability.
- DO NOT STRENGTHEN THE EFFECT: do not turn a crash into code-exec, ordinary work into shared-availability loss, or a
  same-principal action into privilege gain. Overall severity may not exceed the impact you actually demonstrated.
- THREE VERDICTS: confirmed (full source trace + concrete result), needs_validation (one exact missing runtime fact +
  how to check it; NO severity), rejected (disproved by source; kept so it is not re-reported). needs_validation is
  NOT a parking place for a hunch.
- EXPLOITABLE DEPENDENCIES: an SCA lead with exploit.level kev (exploited in the wild), weaponized (Metasploit
  module) or poc (public exploit) is a priority lead, NOT a confirmed finding. Confirm it only by REACHABILITY in this
  codebase: name the vulnerable API/feature of the package, find where the project calls it or enables it (path:line),
  and show attacker-controlled input reaches it. Not reachable => hardening note "upgrade <pkg> to <fixed>", not a
  vulnerability. Reachability unknowable from source => needs_validation with the exact missing fact. The public
  exploit's existence never raises severity by itself; it informs likelihood in the write-up.
- NO LIVE PROBING / NO EXECUTION. Reason from source only.
${ISOLATION}`

const SEVERITY_ANCHORS = `
SEVERITY ANCHORS (impact-anchored; assign a CVSS v3.1 vector — the orchestrator computes the score):
- Critical: unauthenticated code execution, full data-store access, or arbitrary account takeover.
- High: fully defeats an explicit control with real consequences (auth bypass, cross-tenant read/write, stored XSS
  affecting others, authenticated RCE).
- Medium: real boundary violation with limited blast radius or uncommon preconditions.
- Low: non-secret internals disclosure, or large effort for minimal gain.
DISCRIMINATOR: does the demonstrated result FULLY defeat an explicit control for an action with real consequences, or
only weaken it? If you cannot state the concrete damage, the severity is lower than it feels.`

// ---------------------------------------------------------------------------
// PHASE: Load
// ---------------------------------------------------------------------------
phase('Load')
const BUNDLE_PATH = A.bundle || './.vigil-out/findings.json'
const loaded = await ask(
	`Read the vigil scan bundle and prepare context. Do EXACTLY this:\n` +
	`1. Read the JSON file ${JSON.stringify(BUNDLE_PATH)} (Read tool). It has {repo:{name,branch,sanitized_root,source_root}, findings:[...], tool_runs, scrub}.\n` +
	`2. Return: sanitizedRoot (repo.sanitized_root), sourceRoot (repo.source_root), repoName, branch, toolFindingCount,\n` +
	`   and leads = the findings array TRIMMED to {tool,rule_id,title,severity,category,path,line,package,version,vuln_id,trace,exploit} where exploit = extra.exploit reduced to {level,cves,epss.score,kev?,msf[].module,edb[].id} (cap at 200: first every lead with exploit.level kev/weaponized/poc, then the most severe).\n` +
	(A.profile ? `3. Read the org profile ${JSON.stringify(A.profile)} and return its text verbatim in profileText.\n` : `3. profileText = "".\n`) +
	`Do not analyze code yet.`,
	{ label: 'load-bundle', phase: 'Load', schema: {
		type: 'object', required: ['sanitizedRoot', 'repoName', 'leads'],
		properties: {
			sanitizedRoot: { type: 'string' }, sourceRoot: { type: 'string' }, repoName: { type: 'string' },
			branch: { type: 'string' }, toolFindingCount: { type: 'number' }, profileText: { type: 'string' },
			leads: { type: 'array', items: { type: 'object' } },
		},
	} }
)
const SANITIZED = A.sanitizedRoot || loaded.sanitizedRoot
const SOURCE = A.sourceRoot || loaded.sourceRoot || SANITIZED
const REPO = loaded.repoName || 'repository'
const BRANCH = loaded.branch || 'main'
const PROFILE = (loaded.profileText || '').trim()
const PROFILE_BLOCK = PROFILE ? `\nORGANIZATION PROFILE (priors — verify against code before relying on them):\n${PROFILE}\n` : ''
const ROOT_BLOCK = `SANITIZED ROOT (review only this path): ${SANITIZED}\nLEADS FROM SCANNERS (unvalidated pointers; confirm or reject each — never copy verbatim):\n${JSON.stringify(loaded.leads || [], null, 2)}`
log(`Loaded bundle: ${REPO}@${BRANCH}, ${(loaded.leads || []).length} scanner leads at ${SANITIZED}`)

// ---------------------------------------------------------------------------
// PHASE: Recon — architecture + coverage ledger
// ---------------------------------------------------------------------------
phase('Recon')
const recon = await ask(
	`You are a security recon analyst. Map the attack surface of the repo at ${SANITIZED}. Read the code (Read/Grep/Glob).
${PROFILE_BLOCK}${ISOLATION}

Produce:
- summary: 4-8 sentences — what the app does, its stack, trust boundaries, how it is exposed (public/internal/CLI/mobile),
  and what sensitive data/money/access it handles.
- trustBoundaries: the edges where a lower-trust principal reaches higher-trust code/data.
- units: a COVERAGE LEDGER — a list of review units covering the whole attack surface. Each unit =
  {id (stable kebab-case), title, kind (entrypoint|auth|dataflow|config|crypto|business-logic|supply-chain|client|other),
   paths:[repo-relative files/dirs], why}. Cover every entrypoint (HTTP routes, queue/event consumers, CLI/cron, IPC,
   deep links), auth/authz, and sensitive data handling. Prefer 6-20 units.
- endpoints: every HTTP route you can find in the code (used to seed DAST): {method, path (as routed, e.g.
  /api/users/{id}), auth (none|user|admin|unknown), params:[names], source (path:line)}. Empty for non-HTTP apps.

Return the structured recon.`,
	{ label: 'recon', phase: 'Recon', schema: {
		type: 'object', required: ['summary', 'units'],
		properties: {
			summary: { type: 'string' }, trustBoundaries: { type: 'array', items: { type: 'string' } },
			units: { type: 'array', items: { type: 'object', required: ['id', 'title', 'paths'], properties: {
				id: { type: 'string' }, title: { type: 'string' }, kind: { type: 'string' },
				paths: { type: 'array', items: { type: 'string' } }, why: { type: 'string' },
			} } },
			endpoints: { type: 'array', items: { type: 'object', required: ['method', 'path'], properties: {
				method: { type: 'string' }, path: { type: 'string' }, auth: { type: 'string' },
				params: { type: 'array', items: { type: 'string' } }, source: { type: 'string' },
			} } },
		},
	} }
)
const UNITS = (recon.units || []).slice(0, 24)
log(`Recon: ${UNITS.length} coverage units.`)

// ---------------------------------------------------------------------------
// PHASE: Hunt — one hunter per unit, then a coverage critic
// ---------------------------------------------------------------------------
phase('Hunt')
const CANDIDATE_SCHEMA = {
	type: 'object', required: ['candidates', 'areasChecked'],
	properties: {
		candidates: { type: 'array', items: { type: 'object',
			required: ['title', 'vulnClass', 'location', 'source', 'control', 'boundary', 'result', 'trace', 'cvssVector', 'confidence'],
			properties: {
				title: { type: 'string' }, vulnClass: { type: 'string' },
				location: { type: 'string', description: 'path:line of the sink' },
				source: { type: 'string', description: 'lower-trust principal + accepted input (candidate gate #1-2)' },
				control: { type: 'string', description: 'the control that should reject it (gate #3)' },
				boundary: { type: 'string', description: 'the boundary crossed (gate #4)' },
				affected: { type: 'string', description: 'affected principal/resource (gate #5)' },
				result: { type: 'string', description: 'concrete result traced in source (gate #6)' },
				trace: { type: 'array', items: { type: 'string', description: 'path:line: description; start=entrypoint, end=sink' } },
				cwe: { type: 'array', items: { type: 'string' } },
				cvssVector: { type: 'string', description: 'CVSS v3.1 vector (score computed downstream)' },
				confidence: { type: 'string', enum: ['high', 'medium', 'low'] },
				hardeningNote: { type: 'boolean', description: 'true if this is defense-in-depth, not a boundary violation' },
			},
		} },
		areasChecked: { type: 'array', items: { type: 'string' } },
		areasNotChecked: { type: 'array', items: { type: 'string' } },
	},
}
const hunts = await parallel(UNITS.map((u) => () => ask(
	`You are a security hunter assigned ONE coverage unit of the repo at ${SANITIZED}.
UNIT: ${JSON.stringify(u)}
${METHOD}
${SEVERITY_ANCHORS}
${PROFILE_BLOCK}
${ROOT_BLOCK}

Read the unit's paths in depth and hunt for real, source-traced vulnerabilities. Apply the candidate gate to EACH
candidate and fill every gate field. Mark defense-in-depth items hardeningNote:true. When a high/critical root cause
is found, search the unit's paths for lexical/structural/logical VARIANTS. Return empty candidates if nothing survives
the gate — do NOT invent low findings. List what you examined in areasChecked.`,
	{ label: `hunt:${u.id}`, phase: 'Hunt', schema: CANDIDATE_SCHEMA }
)))
assertOk('Hunt')

let candidates = []
hunts.filter(Boolean).forEach((h, i) => (h.candidates || []).forEach((c, j) => {
	if (c.hardeningNote) return
	candidates.push({ ...c, id: `${UNITS[i] ? UNITS[i].id : 'u' + i}#${j + 1}`, unit: UNITS[i] && UNITS[i].id, verdict: 'candidate' })
}))
const areasChecked = hunts.filter(Boolean).flatMap((h) => h.areasChecked || [])
log(`Hunt: ${candidates.length} candidate(s) across ${UNITS.length} units.`)

// Coverage critic: find unmapped surface.
const critic = await ask(
	`You are a coverage critic for the repo at ${SANITIZED}. The following coverage units were hunted:
${JSON.stringify(UNITS.map((u) => ({ id: u.id, title: u.title, paths: u.paths })), null, 2)}
Areas the hunters reported checking: ${JSON.stringify(areasChecked)}
${ISOLATION}
Find entry points / auth paths / sensitive-data flows that NO unit covers (grep the repo for routes, consumers, CLI,
IPC, deep links, auth decorators). Return missingUnits (same shape as a coverage unit) for gaps that deserve a hunt,
or an empty array if coverage is complete.`,
	{ label: 'coverage-critic', phase: 'Hunt', schema: {
		type: 'object', required: ['missingUnits'],
		properties: { missingUnits: { type: 'array', items: { type: 'object', properties: {
			id: { type: 'string' }, title: { type: 'string' }, kind: { type: 'string' },
			paths: { type: 'array', items: { type: 'string' } }, why: { type: 'string' },
		} } }, note: { type: 'string' } },
	} }, { required: false }
)
const missing = (critic && critic.missingUnits || []).slice(0, 8)
if (missing.length) {
	log(`Coverage critic: ${missing.length} unmapped unit(s) — hunting them.`)
	const extra = await parallel(missing.map((u) => () => ask(
		`You are a security hunter assigned ONE coverage unit the first pass MISSED.
UNIT: ${JSON.stringify(u)}
${METHOD}
${SEVERITY_ANCHORS}
${PROFILE_BLOCK}
${ROOT_BLOCK}
Return gate-complete candidates or empty.`,
		{ label: `hunt-gap:${u.id || '?'}`, phase: 'Hunt', schema: CANDIDATE_SCHEMA }
	)))
	assertOk('Hunt-gap')
	extra.filter(Boolean).forEach((h, i) => (h.candidates || []).forEach((c, j) => {
		if (c.hardeningNote) return
		candidates.push({ ...c, id: `gap-${i}#${j + 1}`, unit: missing[i] && missing[i].id, verdict: 'candidate' })
	}))
}
log(`Hunt complete: ${candidates.length} candidate(s) total.`)

// ---------------------------------------------------------------------------
// PHASE: Triage — adversarial triager → arbiter → reviewer, up to 3 rounds
// ---------------------------------------------------------------------------
phase('Triage')
const TRIAGE_SCHEMA = {
	type: 'object', required: ['verdicts', 'allClear'],
	properties: {
		verdicts: { type: 'array', items: { type: 'object', required: ['id', 'verdict', 'reasoning'], properties: {
			id: { type: 'string' }, verdict: { type: 'string', enum: ['confirmed', 'rejected', 'needs_validation', 'rescore'] },
			reasoning: { type: 'string' }, mitigationCited: { type: 'string', description: 'for rejected: the control at path:line that stops it' },
			suggestedCvss: { type: 'string' }, duplicateOf: { type: 'string' },
		} } },
		coverageGaps: { type: 'array', items: { type: 'string' } },
		allClear: { type: 'boolean' },
	},
}
const REREVIEW_SCHEMA = {
	type: 'object', required: ['responses'],
	properties: {
		responses: { type: 'array', items: { type: 'object', required: ['id', 'action'], properties: {
			id: { type: 'string' }, action: { type: 'string', enum: ['withdraw', 'keep', 'accept_rescore', 'accept_needs_validation'] },
			rebuttal: { type: 'string' }, newEvidence: { type: 'string' }, revisedCvss: { type: 'string' },
		} } },
	},
}
const MAX_ROUNDS = 3
let lastTriage = null
let triageRounds = 0
for (let round = 1; round <= MAX_ROUNDS && candidates.length; round++) {
	triageRounds = round
	lastTriage = await ask(
		`You are an ADVERSARIAL triager. Be skeptical; try to REJECT each candidate. For EACH candidate below:
1. RE-READ its location and trace in the code at ${SANITIZED} and confirm the cited construct exists (line numbers may drift — verify the construct).
2. Reconstruct the STRONGEST validation/authz/normalization/framework control on the path. If a control already stops
   the attack, verdict=rejected and cite that control at path:line in mitigationCited. Defense-in-depth absence is not a reason to confirm.
3. Verdict: confirmed / rejected / needs_validation (one exact missing runtime fact; no severity) / rescore (wrong CVSS; give suggestedCvss).
   Set duplicateOf when one candidate restates another's root cause.
Do NOT reject a well-evidenced candidate without citing the specific mitigating code. Mass rejection without per-item evidence is itself an error.
${METHOD}
${SEVERITY_ANCHORS}
${PROFILE_BLOCK}
CANDIDATES (JSON):
${JSON.stringify(candidates, null, 2)}
Round ${round} of ${MAX_ROUNDS}. allClear=true ONLY if every candidate is settled (no rescore, no needs_validation-with-rebuttal, no gaps).`,
		{ label: `triage:r${round}`, phase: 'Triage', schema: TRIAGE_SCHEMA }
	)
	const byId = new Map(candidates.map((c) => [c.id, c]))
	for (const v of lastTriage.verdicts || []) { const c = byId.get(v.id); if (c && v.duplicateOf) c.duplicateOf = v.duplicateOf }
	const challenged = (lastTriage.verdicts || []).filter((v) => ['rejected', 'needs_validation', 'rescore'].includes(v.verdict))
	if (lastTriage.allClear || !challenged.length) {
		for (const v of lastTriage.verdicts || []) { const c = byId.get(v.id); if (c) applyVerdict(c, v) }
		log(`Triage round ${round}: clear.`); break
	}
	log(`Triage round ${round}: ${challenged.length} challenged.`)
	const reReview = await ask(
		`You are the senior reviewer responding to the triager, evidence-only. For each CHALLENGED verdict: agree
(action:withdraw / accept_rescore / accept_needs_validation) ONLY if the triager is technically right; else action:keep
with a concrete code rebuttal (path:line). For needs_validation you must supply newEvidence to keep as confirmed.
${METHOD}
YOUR CANDIDATES (JSON): ${JSON.stringify(candidates.filter((c) => challenged.find((v) => v.id === c.id)), null, 2)}
TRIAGER VERDICTS (JSON): ${JSON.stringify(challenged, null, 2)}`,
		{ label: `re-review:r${round}`, phase: 'Triage', schema: REREVIEW_SCHEMA }
	)
	const resp = new Map((reReview.responses || []).map((r) => [r.id, r]))
	// Disputes: triager rejects/rescores, reviewer defends -> neutral arbiter.
	const disputes = challenged.filter((v) => { const r = resp.get(v.id); return r && r.action === 'keep' })
	let arb = new Map()
	if (disputes.length) {
		const arbRes = await ask(
			`You are a NEUTRAL arbiter. You did not write these findings. Read the code at ${SANITIZED} and settle each
dispute: decision = kill (triager right), uphold (reviewer right), or rescore (give revisedCvss). Quote winningEvidence (path:line).
${METHOD}
DISPUTES (JSON): ${JSON.stringify(disputes.map((v) => ({ candidate: candidates.find((c) => c.id === v.id), triager: v, reviewer: resp.get(v.id) })), null, 2)}`,
			{ label: `arbiter:r${round}`, phase: 'Triage', schema: {
				type: 'object', required: ['decisions'], properties: { decisions: { type: 'array', items: { type: 'object',
					required: ['id', 'decision'], properties: { id: { type: 'string' }, decision: { type: 'string', enum: ['kill', 'uphold', 'rescore'] }, revisedCvss: { type: 'string' }, winningEvidence: { type: 'string' } } } } },
			} }, { required: false }
		)
		arb = new Map(((arbRes && arbRes.decisions) || []).map((d) => [d.id, d]))
	}
	// Reconcile.
	const next = []
	for (const c of candidates) {
		const v = (lastTriage.verdicts || []).find((x) => x.id === c.id)
		const r = resp.get(c.id)
		const a = arb.get(c.id)
		if (!v) { next.push(c); continue }
		if (v.verdict === 'rejected') {
			if (a) { if (a.decision === 'kill') { continue } if (a.decision === 'rescore' && a.revisedCvss) setVec(c, a.revisedCvss); c.verdict = 'confirmed'; next.push(c); continue }
			if (r && r.action === 'withdraw') continue
			if (r && r.action === 'keep') { c.verdict = 'confirmed'; next.push(c); continue } // reviewer defends, no arbiter dispute captured -> keep conservatively
			c.verdict = 'rejected'; c.rejectReason = v.mitigationCited || v.reasoning; next.push(c); continue
		}
		if (v.verdict === 'needs_validation') {
			if (r && r.action === 'keep' && r.newEvidence) { c.evidence = (c.evidence || '') + ' | ' + r.newEvidence; c.verdict = 'confirmed'; next.push(c); continue }
			c.verdict = 'needs_validation'; c.blocker = v.reasoning; next.push(c); continue
		}
		if (v.verdict === 'rescore') {
			const vec = (a && a.decision === 'rescore' && a.revisedCvss) || (r && r.action === 'accept_rescore' && r.revisedCvss) || v.suggestedCvss
			if (vec) setVec(c, vec)
			c.verdict = 'confirmed'; next.push(c); continue
		}
		c.verdict = 'confirmed'; next.push(c)
	}
	candidates = next
	if (round === MAX_ROUNDS) log(`Triage hit round cap (${MAX_ROUNDS}).`)
}
function applyVerdict(c, v) {
	if (v.verdict === 'rejected') { c.verdict = 'rejected'; c.rejectReason = v.mitigationCited || v.reasoning }
	else if (v.verdict === 'needs_validation') { c.verdict = 'needs_validation'; c.blocker = v.reasoning }
	else if (v.verdict === 'rescore') { if (v.suggestedCvss) setVec(c, v.suggestedCvss); c.verdict = 'confirmed' }
	else c.verdict = 'confirmed'
}
function setVec(c, vec) { c.cvss = c.cvss || {}; c.cvss.vector = vec; c.cvssVector = vec }
// Ensure every candidate carries a cvss object from its vector.
for (const c of candidates) { if (!c.cvss) c.cvss = { vector: c.cvssVector } }

// ---------------------------------------------------------------------------
// PHASE: Sign-off
// ---------------------------------------------------------------------------
phase('Sign-off')
const confirmedPre = candidates.filter((c) => c.verdict === 'confirmed' && !c.duplicateOf)
const signoff = await ask(
	`You are the senior reviewer giving FINAL sign-off. Return a COMPACT DELTA only (never re-list findings). In
corrections, emit one entry per finding you want to change: action=rescore+revisedCvss, action=reclassify+newVerdict
(confirmed|needs_validation|rejected)+reason, or action=false_positive+reason. Empty corrections = full agreement.
${METHOD}${SEVERITY_ANCHORS}
CONFIRMED FINDINGS (JSON): ${JSON.stringify(confirmedPre.map((c) => ({ id: c.id, title: c.title, location: c.location, cvss: c.cvss, result: c.result })), null, 2)}`,
	{ label: 'signoff', phase: 'Sign-off', schema: {
		type: 'object', required: ['agreed', 'corrections'], properties: {
			agreed: { type: 'boolean' },
			corrections: { type: 'array', items: { type: 'object', required: ['id', 'action'], properties: {
				id: { type: 'string' }, action: { type: 'string', enum: ['rescore', 'reclassify', 'false_positive'] },
				revisedCvss: { type: 'string' }, newVerdict: { type: 'string' }, reason: { type: 'string' },
			} } },
			summary: { type: 'string' }, residualConcerns: { type: 'array', items: { type: 'string' } },
		},
	} }, { required: false }
)
if (signoff && Array.isArray(signoff.corrections)) {
	const byId = new Map(candidates.map((c) => [c.id, c]))
	for (const c of signoff.corrections) {
		const f = byId.get(c.id); if (!f) continue
		if (c.action === 'false_positive') { f.verdict = 'rejected'; f.rejectReason = c.reason }
		else if (c.action === 'rescore' && c.revisedCvss) setVec(f, c.revisedCvss)
		else if (c.action === 'reclassify' && c.newVerdict) f.verdict = c.newVerdict
	}
}
candidates.forEach(normalizeCvss)
const confirmed = candidates.filter((c) => c.verdict === 'confirmed' && !c.duplicateOf)
const needsValidation = candidates.filter((c) => c.verdict === 'needs_validation' && !c.duplicateOf)
log(`Sign-off: ${confirmed.length} confirmed, ${needsValidation.length} needs_validation.`)

// ---------------------------------------------------------------------------
// PHASE: Validate & PoC — independent verifier per confirmed finding
// ---------------------------------------------------------------------------
phase('Validate & PoC')
const VALIDATION_SCHEMA = {
	type: 'object', required: ['id', 'finalVerdict', 'poc', 'remediation'],
	properties: {
		id: { type: 'string' }, finalVerdict: { type: 'string', enum: ['confirmed', 'rejected', 'needs_validation'] },
		validationEvidence: { type: 'string' },
		poc: { type: 'object', required: ['steps'], properties: {
			type: { type: 'string', enum: ['http-request', 'request-sequence', 'script', 'conceptual'] },
			preconditions: { type: 'string' }, steps: { type: 'string', description: 'concrete reproducible exploitation steps (curl/script); against DEV/staging only' },
			expectedResult: { type: 'string' }, safetyNote: { type: 'string' },
			sandbox: { type: 'array', description: 'machine-readable HTTP steps for `vigil validate`; [] if not HTTP-reproducible',
				items: { type: 'object', required: ['method', 'path'], properties: {
					method: { type: 'string' }, path: { type: 'string' },
					headers: { type: 'object' }, body: {},
					capture: { type: 'object', description: '{VAR: regex with one group} taken from this response' },
					expect: { type: 'object', properties: {
						status: {}, bodyContains: {}, bodyNotContains: {}, bodyRegex: {}, headerContains: { type: 'object' },
						minElapsed: { type: 'number' }, canary: { type: 'boolean' }, canaryWait: { type: 'number' },
					} },
				} } },
		} },
		remediation: { type: 'object', required: ['fix'], properties: {
			rootCause: { type: 'string' }, fix: { type: 'string' }, codePointer: { type: 'string' },
			verification: { type: 'string' }, effort: { type: 'string', enum: ['low', 'medium', 'high'] },
		} },
	},
}
const validations = await parallel(confirmed.map((c) => () => ask(
	`You are an INDEPENDENT verifier — you did NOT hunt this finding. RE-READ its location and trace in the code at
${SANITIZED}. Set finalVerdict=rejected ONLY if the source disproves it (quote why); needs_validation if a decisive
fact needs runtime proof; else confirmed. Then produce a CONCRETE, reproducible exploitation PoC and structured
remediation.
PoC RULES: source-first; the steps must be real and copy-pasteable (exact method/path/headers/body, or a script), aimed
at a DEV/STAGING environment the owner controls${A.devHost ? ` (base URL ${A.devHost})` : ''}. NEVER target production; mask
any sensitive values; mark it authorized-testing-only. Do NOT execute anything yourself and do NOT probe a live host.
SANDBOX PoC (poc.sandbox): ALSO express the PoC as declarative HTTP steps that \`vigil validate\` replays against the app
running in an isolated, network-less sandbox. Each step: {method, path (relative, starts with "/"), headers?, body?
(object => JSON), capture? {VAR: "regex with one (group)"}, expect {status?, bodyContains?, bodyNotContains?, bodyRegex?,
headerContains? {Header: substring}, minElapsed? (seconds, time-based blind), canary? true}}. Template variables:
{{CANARY}} = a URL the app must call for blind SSRF/RCE/XXE/JNDI (then expect.canary=true); {{USER}} / {{PASSWORD}} or
other seed-account vars defined by the owner in [sandbox].vars; {{VAR}} from an earlier capture. The expectations must
PROVE the result (e.g. another user's data marker, a file signature like "root:x:0:0", a canary hit) — not merely
"status 200". Use [] when the finding is not reproducible over HTTP (CLI, crypto, config, supply-chain).
${METHOD}
FINDING (JSON): ${JSON.stringify({ id: c.id, title: c.title, vulnClass: c.vulnClass, location: c.location, source: c.source, control: c.control, boundary: c.boundary, result: c.result, trace: c.trace, cvss: c.cvss }, null, 2)}
Return structured validation (id MUST equal ${JSON.stringify(c.id)}).`,
	{ label: `validate:${c.id}`, phase: 'Validate & PoC', schema: VALIDATION_SCHEMA }
)))
assertOk('Validate')
const valMap = new Map(validations.filter(Boolean).map((v) => [v.id, v]))
const rejectedAtValidation = []
const finalConfirmed = confirmed.filter((c) => {
	const v = valMap.get(c.id)
	if (!v) return true
	if (v.finalVerdict === 'rejected') { rejectedAtValidation.push({ id: c.id, title: c.title, reason: v.validationEvidence }); return false }
	if (v.finalVerdict === 'needs_validation') { c.verdict = 'needs_validation'; c.blocker = v.validationEvidence; needsValidation.push(c); return false }
	c.poc = v.poc; c.remediation = v.remediation; c.validationEvidence = v.validationEvidence
	return true
})
finalConfirmed.sort((a, b) => ((b.cvss && b.cvss.baseScore) || 0) - ((a.cvss && a.cvss.baseScore) || 0))
log(`Validation: ${finalConfirmed.length} confirmed with PoC; ${rejectedAtValidation.length} rejected at validation.`)

// ---------------------------------------------------------------------------
// PHASE: Report
// ---------------------------------------------------------------------------
phase('Report')
const sevCount = {}
for (const c of finalConfirmed) { const s = (c.cvss && c.cvss.severity) || '?'; sevCount[s] = (sevCount[s] || 0) + 1 }
const reportInput = {
	repo: REPO, branch: BRANCH, sanitizedRoot: SANITIZED, sourceRoot: SOURCE, reportLang: REPORT_LANG,
	summary: recon.summary, trustBoundaries: recon.trustBoundaries || [],
	confirmed: finalConfirmed, needsValidation, rejectedAtValidation,
	severityBreakdown: sevCount, coverageUnits: UNITS.map((u) => ({ id: u.id, title: u.title })),
	toolFindingCount: loaded.toolFindingCount || 0, residualConcerns: (signoff && signoff.residualConcerns) || [],
	devHost: A.devHost || '<DEV_HOST>',
}
const REPORT_FILE = `${SOURCE}/vigil-review-${REPO}-${REPORT_LANG}.md`
const report = await ask(
	`You are a security report writer. Write a COMPLETE report in ${REPORT_LANG === 'ru' ? 'Russian' : REPORT_LANG} and SAVE it to ${JSON.stringify(REPORT_FILE)} with the Write tool.
Write for BOTH a developer and an AppSec engineer: plain language, full sentences.

STRUCTURE:
1. Title "# ${REPORT_LANG === 'ru' ? 'Отчёт по аудиту безопасности' : 'Security review'}: ${REPO}" + one metadata line (repo@branch, date placeholder, confirmed/needs_validation counts).
2. "## ${REPORT_LANG === 'ru' ? 'О сервисе' : 'About'}" — from summary + trust boundaries.
3. "## ${REPORT_LANG === 'ru' ? 'Сводка' : 'Summary'}" — one paragraph + a GFM table of CONFIRMED findings: ID | Заголовок | Severity | Где.
4. "## ${REPORT_LANG === 'ru' ? 'Триаж (ручной разбор)' : 'Triage'}" — GFM table of all confirmed findings with EMPTY columns Статус | Тикет | Комментарий (one space per empty cell) for a human to fill.
5. "## ${REPORT_LANG === 'ru' ? 'Подтверждённые уязвимости' : 'Confirmed findings'}" — one "### [<id>] <title> — <severity>" per confirmed finding, separated by "---", each with FOUR H4 blocks:
   "#### ${REPORT_LANG === 'ru' ? 'Суть и риск' : 'What and why'}" (source→boundary→result in plain words),
   "#### ${REPORT_LANG === 'ru' ? 'Где в коде' : 'Where'}" (bulleted path:line for location + every trace hop),
   "#### ${REPORT_LANG === 'ru' ? 'Как это эксплуатировать' : 'How to exploit'}" (from poc: preconditions, then the EXACT reproducible steps in ONE fenced code block, then expected result; state DEV/staging only — ${reportInput.devHost} — never production; mask sensitive values),
   "#### ${REPORT_LANG === 'ru' ? 'Как исправить' : 'Fix'}" (rootCause, concrete fix with a code snippet in a fenced block, codePointer, verification, effort).
   End each with one italic line: Severity · CVSS vector · confidence · vulnClass.
6. "## ${REPORT_LANG === 'ru' ? 'Требует проверки на стенде' : 'Needs validation'}" — list needsValidation items with the exact missing fact and how to check it (no severity).
7. "## ${REPORT_LANG === 'ru' ? 'Примечания' : 'Notes'}" — methodology (coverage-led hunting + adversarial triage + independent validation; ${reportInput.toolFindingCount} tool leads triaged), coverage units, findings rejected at validation with reasons, residual concerns.

FORMAT: every PoC/code snippet is a fenced block with a language tag; blank line around fences/tables/lists; no raw HTML.
Write in CHUNKS (first Write the head + summary + triage table, then APPEND each finding block with Edit) to stay within output limits. Verify the file exists (ls -la). Do NOT publish anywhere.
${ISOLATION}
REPORT DATA (JSON):
${JSON.stringify(reportInput, null, 2)}
Return {markdownPath, written, notes}.`,
	{ label: 'report', phase: 'Report', schema: {
		type: 'object', required: ['markdownPath', 'written'],
		properties: { markdownPath: { type: 'string' }, written: { type: 'boolean' }, notes: { type: 'string' } },
	} }
)

// ---------------------------------------------------------------------------
// Export machine-readable artifacts for `vigil validate` (sandbox) and `vigil dast --endpoints`.
// ---------------------------------------------------------------------------
const OUT_DIR = BUNDLE_PATH.replace(/[^/]*$/, '') || './'
const pocsExport = { pocs: finalConfirmed.filter((c) => c.poc && Array.isArray(c.poc.sandbox) && c.poc.sandbox.length)
	.map((c) => ({ id: `POC-${c.id}`, findingId: c.id, title: c.title, steps: c.poc.sandbox })) }
const endpointsExport = { endpoints: (recon.endpoints || []).slice(0, 500) }
const exported = await ask(
	`Write two JSON files EXACTLY as given (byte-for-byte content, pretty-printing allowed), using Bash with a quoted
heredoc (cat > FILE <<'VIGIL_JSON_EOF' ... VIGIL_JSON_EOF). Do not modify the content. Then verify each parses:
python3 -c 'import json,sys; json.load(open(sys.argv[1]))' FILE.
FILE 1: ${JSON.stringify(OUT_DIR + 'pocs.json')}
${JSON.stringify(pocsExport, null, 2)}
FILE 2: ${JSON.stringify(OUT_DIR + 'endpoints.json')}
${JSON.stringify(endpointsExport, null, 2)}
Return {written: true|false, notes}.`,
	{ label: 'export', phase: 'Report', schema: { type: 'object', required: ['written'],
		properties: { written: { type: 'boolean' }, notes: { type: 'string' } } } },
	{ required: false }
)

return {
	pocsFile: exported && exported.written ? OUT_DIR + 'pocs.json' : null,
	endpointsFile: exported && exported.written ? OUT_DIR + 'endpoints.json' : null,
	sandboxPocs: pocsExport.pocs.length, endpoints: endpointsExport.endpoints.length,
	next: 'vigil validate   # replay PoCs in the sandbox;   vigil dast <dev-url> --endpoints ' + OUT_DIR + 'endpoints.json',
	repo: REPO, branch: BRANCH, reportPath: report && report.markdownPath,
	confirmedCount: finalConfirmed.length, needsValidationCount: needsValidation.length,
	rejectedAtValidation: rejectedAtValidation.length, severityBreakdown: sevCount,
	coverageUnits: UNITS.length, triageRounds,
	confirmed: finalConfirmed.map((c) => ({ id: c.id, title: c.title, severity: c.cvss && c.cvss.severity, location: c.location })),
}
