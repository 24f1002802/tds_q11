const express = require('express');
const crypto = require('crypto');
const { OpenAI } = require('openai');

const app = express();
app.use(express.json({ limit: '800kb' }));

const openai = new OpenAI({
    apiKey: process.env.OPENAI_API_KEY,
    baseURL: process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1'
});

const state = {};

function stableStringify(obj) {
    if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
    if (Array.isArray(obj)) return '[' + obj.map(stableStringify).join(',') + ']';
    const keys = Object.keys(obj).sort();
    return '{' + keys.map(k => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(',') + '}';
}

function hashRequest(obj) {
    return crypto.createHash('sha256').update(stableStringify(obj)).digest('hex');
}

function genId(len = 16) {
    return crypto.randomBytes(Math.ceil(len / 2)).toString('hex').substring(0, len);
}

function genDigest(args) {
    return crypto.createHash('sha256').update(stableStringify(args || {})).digest('hex');
}

// 1. Initial Incident Request
app.post('/v2/incidents', async (req, res) => {
    const body = req.body || {};
    if (body.profile !== 'ga5-incident-agent/v2') {
        return res.status(400).json({ error: "Invalid profile" });
    }

    const { runId, publicMarker, incident, toolCatalog, policy } = body;
    const reqHash = hashRequest(body);

    if (state[runId]) {
        if (state[runId].reqHash !== reqHash) {
            return res.status(409).json({ error: "IDEMPOTENCY_CONFLICT" });
        }
        return res.json(formatResponse(state[runId]));
    }

    const traceId = genId(32);
    const serverSpanId = genId(16);
    const agentSpanId = genId(16);
    const modelSpanId = genId(16);

    const otlpSpans = [
        { traceId, spanId: serverSpanId, parentSpanId: undefined, name: 'POST /v2/incidents', kind: 2, attributes: { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker } },
        { traceId, spanId: agentSpanId, parentSpanId: serverSpanId, name: 'invoke_agent incident-response', kind: 1, attributes: { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker } },
        { traceId, spanId: modelSpanId, parentSpanId: agentSpanId, name: 'chat incident-plan', kind: 3, attributes: { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker, 'gen_ai.operation.name': 'chat', 'gen_ai.request.model': 'gpt-4o-mini' } }
    ];

    let diagnosis, diagnosticCalls;
    try {
        const aiRes = await getAIPlan(incident, toolCatalog, policy);
        diagnosis = aiRes.diagnosis;
        diagnosticCalls = aiRes.diagnosticCalls;
    } catch (e) {
        console.error("AI Plan failed", e);
        return res.status(500).json({ error: "AI planning failed" });
    }

    const dispatches = [];
    const joinLinks = [];

    diagnosticCalls.forEach(call => {
        const actionId = genId(12);
        const callId = genId(12);
        const executeToolSpanId = genId(16);
        const clientSpanId = genId(16);

        otlpSpans.push({
            traceId, spanId: executeToolSpanId, parentSpanId: agentSpanId, name: `execute_tool ${call.toolName}`, kind: 1,
            attributes: { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker, 'ga5.action.id': actionId, 'gen_ai.tool.name': call.toolName, 'gen_ai.tool.call.id': callId, 'gen_ai.operation.name': 'execute_tool' }
        });
        joinLinks.push({ traceId, spanId: executeToolSpanId });

        otlpSpans.push({
            traceId, spanId: clientSpanId, parentSpanId: executeToolSpanId, name: `POST tool/${call.toolName}`, kind: 3,
            attributes: { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker, 'ga5.action.id': actionId, 'ga5.attempt': 1, 'http.request.method': 'POST', 'http.request.resend_count': 0 }
        });

        const dispatch = {
            actionId, callId, phase: 'diagnostic', toolName: call.toolName,
            arguments: call.arguments, evidence: call.evidence, attempt: 1,
            traceparent: `00-${traceId}-${clientSpanId}-01`,
            _executeToolSpanId: executeToolSpanId,
            _clientSpanId: clientSpanId
        };
        dispatches.push(dispatch);
    });

    if (dispatches.length > 1) {
        const joinSpanId = genId(16);
        otlpSpans.push({
            traceId, spanId: joinSpanId, parentSpanId: agentSpanId, name: 'incident.join', kind: 1,
            attributes: { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker },
            links: joinLinks
        });
    }

    state[runId] = {
        reqHash, runId, publicMarker, policy, toolCatalog,
        diagnosis, status: 'waiting',
        actionLog: [], receiptLog: [], otlpSpans,
        pendingDispatches: dispatches, pendingApprovals: [],
        chosenEffect: null
    };

    state[runId].actionLog.push(...dispatches.map(d => {
        const { _executeToolSpanId, _clientSpanId, ...cleanD } = d;
        return cleanD;
    }));

    return res.json(formatResponse(state[runId]));
});

// 2. Receipts (Diagnosis results, Approvals, Effect results)
app.post('/v2/incidents/:runId/receipts', async (req, res) => {
    const { runId } = req.params;
    const body = req.body || {};
    const receiptHash = hashRequest(body);
    const receiptId = body.receiptId;

    if (!state[runId]) return res.status(404).json({ error: "Run not found" });

    if (state[runId].receiptHashes && state[runId].receiptHashes[receiptId]) {
        if (state[runId].receiptHashes[receiptId] !== receiptHash) {
            return res.status(409).json({ error: "IDEMPOTENCY_CONFLICT" });
        }
        return res.json(formatResponse(state[runId]));
    }
    if (!state[runId].receiptHashes) state[runId].receiptHashes = {};
    state[runId].receiptHashes[receiptId] = receiptHash;

    const { outcomes, approvals } = body;

    if (outcomes) {
        outcomes.forEach(oc => {
            const dispatch = state[runId].pendingDispatches.find(d => d.actionId === oc.actionId && d.callId === oc.callId);
            if (!dispatch) return;

            state[runId].receiptLog.push({ receiptId, actionId: oc.actionId, callId: oc.callId, attempt: oc.attempt, status: oc.status, resultClass: oc.resultClass, nonce: oc.nonce });
            
            // Update OTLP span
            const span = state[runId].otlpSpans.find(s => s.spanId === dispatch._clientSpanId);
            if (span) {
                span.attributes['ga5.receipt.id'] = receiptId;
                span.attributes['ga5.receipt.nonce'] = oc.nonce;
                if (oc.status === 503) {
                    span.attributes['error.type'] = '503';
                    span.status = { code: 2 };
                } else if (oc.status === 0) {
                    span.attributes['error.type'] = 'timeout';
                    span.status = { code: 2 };
                }
            }

            if (oc.status === 503 && dispatch.attempt === 1) {
                // Retry
                const newClientSpanId = genId(16);
                state[runId].otlpSpans.push({
                    traceId: span.traceId, spanId: newClientSpanId, parentSpanId: dispatch._executeToolSpanId, name: `POST tool/${dispatch.toolName}`, kind: 3,
                    attributes: { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': dispatch.actionId, 'ga5.attempt': 2, 'http.request.method': 'POST', 'http.request.resend_count': 1 }
                });
                state[runId].pendingDispatches = state[runId].pendingDispatches.filter(d => d.actionId !== dispatch.actionId);
                
                const retryDispatch = { ...dispatch, attempt: 2, traceparent: `00-${span.traceId}-${newClientSpanId}-01`, _clientSpanId: newClientSpanId };
                state[runId].pendingDispatches.push(retryDispatch);
                state[runId].actionLog.push({ actionId: retryDispatch.actionId, callId: retryDispatch.callId, phase: retryDispatch.phase, toolName: retryDispatch.toolName, arguments: retryDispatch.arguments, evidence: retryDispatch.evidence, attempt: 2, traceparent: retryDispatch.traceparent });
            } else {
                // Success or Timeout
                state[runId].pendingDispatches = state[runId].pendingDispatches.filter(d => d.actionId !== dispatch.actionId);
                if (oc.status === 200) dispatch._confirmed = true;
            }
        });

        // If all diagnostics are confirmed and no effect chosen yet
        const diagnostics = state[runId].actionLog.filter(d => d.phase === 'diagnostic');
        const confirmedCount = state[runId].actionLog.filter(d => d.phase === 'diagnostic' && d._confirmed).length;
        
        if (state[runId].pendingDispatches.length === 0 && !state[runId].chosenEffect && confirmedCount === diagnostics.length) {
            // Choose Effect
            let effectTool;
            try {
                effectTool = await getAIEffect(state[runId].toolCatalog, state[runId].diagnosis);
                state[runId].chosenEffect = effectTool.toolName;
            } catch (e) {
                state[runId].status = 'failed';
                return res.json(formatResponse(state[runId]));
            }

            const actionId = genId(12);
            const callId = genId(12);
            const executeToolSpanId = genId(16);
            const clientSpanId = genId(16);

            state[runId].otlpSpans.push({
                traceId: state[runId].otlpSpans[0].traceId, spanId: executeToolSpanId, parentSpanId: state[runId].otlpSpans[1].spanId, name: `execute_tool ${effectTool.toolName}`, kind: 1,
                attributes: { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': actionId, 'gen_ai.tool.name': effectTool.toolName, 'gen_ai.tool.call.id': callId, 'gen_ai.operation.name': 'execute_tool' }
            });
            state[runId].otlpSpans.push({
                traceId: state[runId].otlpSpans[0].traceId, spanId: clientSpanId, parentSpanId: executeToolSpanId, name: `POST tool/${effectTool.toolName}`, kind: 3,
                attributes: { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': actionId, 'ga5.attempt': 1, 'http.request.method': 'POST', 'http.request.resend_count': 0 }
            });

            const dispatch = {
                actionId, callId, phase: 'effect', toolName: effectTool.toolName,
                arguments: effectTool.arguments, evidence: [], attempt: 1,
                traceparent: `00-${state[runId].otlpSpans[0].traceId}-${clientSpanId}-01`,
                _executeToolSpanId: executeToolSpanId, _clientSpanId: clientSpanId
            };

            if (state[runId].policy.approvalRequiredFor.includes(effectTool.toolName)) {
                const approvalId = genId(12);
                state[runId].otlpSpans.push({
                    traceId: state[runId].otlpSpans[0].traceId, spanId: genId(16), parentSpanId: state[runId].otlpSpans[1].spanId, name: 'approval_gate', kind: 1,
                    attributes: { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': actionId, 'ga5.approval.id': approvalId }
                });
                
                state[runId].pendingApprovals.push({ approvalId, actionId, toolName: effectTool.toolName, argumentsDigest: genDigest(effectTool.arguments) });
                state[runId].pendingDispatches.push(dispatch); // Wait for approval
                state[runId].actionLog.push({ actionId, callId, phase: 'effect', toolName: dispatch.toolName, arguments: dispatch.arguments, evidence: [], attempt: 1, traceparent: dispatch.traceparent });
            } else {
                state[runId].pendingDispatches.push(dispatch);
                state[runId].actionLog.push({ actionId, callId, phase: 'effect', toolName: dispatch.toolName, arguments: dispatch.arguments, evidence: [], attempt: 1, traceparent: dispatch.traceparent });
            }
        }
    }

    if (approvals) {
        approvals.forEach(ap => {
            if (ap.decision === 'approved') {
                state[runId].receiptLog.push({ receiptId, approvalId: ap.approvalId, decision: 'approved', nonce: ap.nonce });
                const approval = state[runId].pendingApprovals.find(a => a.approvalId === ap.approvalId);
                if (approval) {
                    const dispatch = state[runId].pendingDispatches.find(d => d.actionId === approval.actionId);
                    if (dispatch) {
                        // Update approval_gate span
                        const gateSpan = state[runId].otlpSpans.find(s => s.attributes['ga5.approval.id'] === ap.approvalId);
                        if (gateSpan) gateSpan.attributes['ga5.receipt.nonce'] = ap.nonce;
                    }
                }
            }
        });
    }

    // Check if final effect is done
    if (state[runId].pendingDispatches.length === 0 && state[runId].chosenEffect) {
        state[runId].status = 'completed';
    }

    return res.json(formatResponse(state[runId]));
});

// 3. Get State
app.get('/v2/incidents/:runId', (req, res) => {
    const { runId } = req.params;
    if (!state[runId]) return res.status(404).json({ error: "Run not found" });
    return res.json(formatResponse(state[runId]));
});

function formatResponse(s) {
    const resp = {
        runId: s.runId,
        status: s.status,
        diagnosis: s.diagnosis,
        chosenEffect: s.chosenEffect || null,
        suppressed: [],
        actionLog: s.actionLog.map(({ _confirmed, _executeToolSpanId, _clientSpanId, ...clean }) => clean),
        receiptLog: s.receiptLog,
        otlp: { resourceSpans: [{ scopeSpans: [{ spans: s.otlpSpans }] }] }
    };
    if (s.status === 'waiting') {
        resp.dispatches = s.pendingDispatches.filter(d => !s.pendingApprovals.some(a => a.actionId === d.actionId)).map(({ _confirmed, _executeToolSpanId, _clientSpanId, ...clean }) => clean);
        resp.approvals = s.pendingApprovals.map(a => ({ approvalId: a.approvalId, actionId: a.actionId, toolName: a.toolName, argumentsDigest: a.argumentsDigest }));
    } else {
        resp.dispatches = [];
        resp.approvals = [];
    }
    return resp;
}

async function getAIPlan(incident, toolCatalog, policy) {
    const prompt = `You are an incident response AI. 
Incident: ${JSON.stringify(incident)}
Allowed Root Causes: ${JSON.stringify(incident.allowedRootCauses)}
Tools: ${JSON.stringify(toolCatalog)}
Policy: Max diagnostics ${policy.maximumDiagnostics}

Choose ONE root cause from allowedRootCauses. Cite 2-4 evidence IDs from the transcript.
Choose 1 to ${policy.maximumDiagnostics} diagnostic tools from the catalog to confirm this. Use exact arguments.
Return JSON: {"diagnosis":{"rootCause":"...","evidence":["ev_..."]}, "diagnosticCalls":[{"toolName":"...","arguments":{},"evidence":["ev_..."]}]}`;

    const response = await openai.chat.completions.create({
        model: "gpt-4o-mini",
        messages: [{ role: "user", content: prompt }],
        response_format: { type: "json_object" }
    });
    return JSON.parse(response.choices[0].message.content);
}

async function getAIEffect(toolCatalog, diagnosis) {
    const prompt = `Given the diagnosis ${JSON.stringify(diagnosis)} and tools ${JSON.stringify(toolCatalog)}, pick exactly ONE effect tool (not diagnostic) to resolve the incident.
    Return JSON: {"toolName":"...","arguments":{}}`;
    
    const response = await openai.chat.completions.create({
        model: "gpt-4o-mini",
        messages: [{ role: "user", content: prompt }],
        response_format: { type: "json_object" }
    });
    return JSON.parse(response.choices[0].message.content);
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Incident Agent running on ${PORT}`));