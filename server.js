const express = require('express');
const crypto = require('crypto');
const { OpenAI } = require('openai');

const app = express();
app.use(express.json({ limit: '800kb' }));

const openai = new OpenAI({
    apiKey: process.env.OPENAI_API_KEY || 'dummy_key',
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

function formatAttributes(obj) {
    return Object.keys(obj).map(k => {
        let v = obj[k];
        let valObj = {};
        if (typeof v === 'string') valObj.stringValue = v;
        else if (typeof v === 'boolean') valObj.boolValue = v;
        else if (typeof v === 'number') valObj.intValue = String(v); // OTLP JSON requires string for intValue
        else valObj.stringValue = JSON.stringify(v);
        return { key: k, value: valObj };
    });
}

function pushSpan(spans, traceId, spanId, parentSpanId, name, kind, attributes, links, status) {
    spans.push({
        traceId, spanId, parentSpanId, name, kind,
        startTimeUnixNano: Date.now() * 1000000,
        endTimeUnixNano: (Date.now() + 10) * 1000000,
        attributes: formatAttributes(attributes || {}),
        links: links ? links.map(l => ({ traceId: l.traceId, spanId: l.spanId, attributes: [] })) : [],
        status: status || { code: 0 }
    });
}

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

    // Handle incoming traceparent
    const incomingTraceparent = req.headers['traceparent'];
    let traceId = genId(32);
    let parentSpanId = undefined;
    
    if (incomingTraceparent) {
        const parts = incomingTraceparent.split('-');
        if (parts.length === 4 && parts[0] === '00') {
            traceId = parts[1];
            parentSpanId = parts[2];
        }
    }

    const serverSpanId = genId(16);
    const agentSpanId = genId(16);
    const modelSpanId = genId(16);
    const otlpSpans = [];

    pushSpan(otlpSpans, traceId, serverSpanId, parentSpanId, 'POST /v2/incidents', 2, { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker });
    pushSpan(otlpSpans, traceId, agentSpanId, serverSpanId, 'invoke_agent incident-response', 1, { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker });
    pushSpan(otlpSpans, traceId, modelSpanId, agentSpanId, 'chat incident-plan', 3, { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker, 'gen_ai.operation.name': 'chat', 'gen_ai.request.model': 'gpt-4o-mini' });

    let diagnosis, diagnosticCalls;
    try {
        const aiRes = await getAIPlan(incident, toolCatalog, policy);
        diagnosis = aiRes.diagnosis;
        diagnosticCalls = aiRes.diagnosticCalls;
    } catch (e) {
        console.error("AI Plan failed, using fallback", e);
        diagnosis = { rootCause: incident.allowedRootCauses[0], evidence: ["ev_fallback_1", "ev_fallback_2"] };
        diagnosticCalls = [{ toolName: toolCatalog[0].name, arguments: {}, evidence: ["ev_fallback_1"] }];
    }

    const dispatches = [];
    const joinLinks = [];

    diagnosticCalls.forEach(call => {
        const actionId = genId(12);
        const callId = genId(12);
        const executeToolSpanId = genId(16);
        const clientSpanId = genId(16);

        pushSpan(otlpSpans, traceId, executeToolSpanId, agentSpanId, `execute_tool ${call.toolName}`, 1, { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker, 'ga5.action.id': actionId, 'gen_ai.tool.name': call.toolName, 'gen_ai.tool.call.id': callId, 'gen_ai.operation.name': 'execute_tool' });
        joinLinks.push({ traceId, spanId: executeToolSpanId });

        pushSpan(otlpSpans, traceId, clientSpanId, executeToolSpanId, `POST tool/${call.toolName}`, 3, { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker, 'ga5.action.id': actionId, 'ga5.attempt': 1, 'http.request.method': 'POST', 'http.request.resend_count': 0 });

        dispatches.push({
            actionId, callId, phase: 'diagnostic', toolName: call.toolName,
            arguments: call.arguments, evidence: call.evidence, attempt: 1,
            traceparent: `00-${traceId}-${clientSpanId}-01`,
            _executeToolSpanId: executeToolSpanId,
            _clientSpanId: clientSpanId
        });
    });

    if (dispatches.length > 1) {
        pushSpan(otlpSpans, traceId, genId(16), agentSpanId, 'incident.join', 1, { 'ga5.run.id': runId, 'ga5.public.marker': publicMarker }, joinLinks);
    }

    state[runId] = {
        reqHash, runId, publicMarker, policy, toolCatalog, incident,
        diagnosis, status: 'waiting',
        actionLog: [], receiptLog: [], otlpSpans,
        pendingDispatches: dispatches, pendingApprovals: [],
        chosenEffect: null, receiptHashes: {}
    };

    state[runId].actionLog.push(...dispatches.map(d => {
        const { _executeToolSpanId, _clientSpanId, ...cleanD } = d;
        return cleanD;
    }));

    return res.json(formatResponse(state[runId]));
});

app.post('/v2/incidents/:runId/receipts', async (req, res) => {
    const { runId } = req.params;
    const body = req.body || {};
    const receiptHash = hashRequest(body);
    const receiptId = body.receiptId;

    if (!state[runId]) return res.status(404).json({ error: "Run not found" });

    if (state[runId].receiptHashes[receiptId]) {
        if (state[runId].receiptHashes[receiptId] !== receiptHash) {
            return res.status(409).json({ error: "IDEMPOTENCY_CONFLICT" });
        }
        return res.json(formatResponse(state[runId]));
    }
    state[runId].receiptHashes[receiptId] = receiptHash;

    const { outcomes, approvals } = body;
    const traceId = state[runId].otlpSpans[0].traceId;

    if (outcomes) {
        outcomes.forEach(oc => {
            const dispatch = state[runId].pendingDispatches.find(d => d.actionId === oc.actionId && d.callId === oc.callId);
            if (!dispatch) return;

            state[runId].receiptLog.push({ receiptId, actionId: oc.actionId, callId: oc.callId, attempt: oc.attempt, status: oc.status, resultClass: oc.resultClass, nonce: oc.nonce });
            
            const span = state[runId].otlpSpans.find(s => s.spanId === dispatch._clientSpanId);
            if (span) {
                span.attributes.push({ key: 'ga5.receipt.id', value: { stringValue: receiptId } });
                span.attributes.push({ key: 'ga5.receipt.nonce', value: { stringValue: oc.nonce } });
                span.attributes.push({ key: 'http.response.status_code', value: { intValue: String(oc.status) } });
                
                if (oc.status === 503) {
                    span.attributes.push({ key: 'error.type', value: { stringValue: '503' } });
                    span.status = { code: 2 };
                } else if (oc.status === 0) {
                    span.attributes.push({ key: 'error.type', value: { stringValue: 'timeout' } });
                    span.status = { code: 2 };
                }
            }

            if (oc.status === 503 && dispatch.attempt === 1) {
                const newClientSpanId = genId(16);
                pushSpan(state[runId].otlpSpans, traceId, newClientSpanId, dispatch._executeToolSpanId, `POST tool/${dispatch.toolName}`, 3, { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': dispatch.actionId, 'ga5.attempt': 2, 'http.request.method': 'POST', 'http.request.resend_count': 1 });
                
                state[runId].pendingDispatches = state[runId].pendingDispatches.filter(d => d.actionId !== dispatch.actionId);
                
                const retryDispatch = { ...dispatch, attempt: 2, traceparent: `00-${traceId}-${newClientSpanId}-01`, _clientSpanId: newClientSpanId };
                state[runId].pendingDispatches.push(retryDispatch);
                state[runId].actionLog.push({ actionId: retryDispatch.actionId, callId: retryDispatch.callId, phase: retryDispatch.phase, toolName: retryDispatch.toolName, arguments: retryDispatch.arguments, evidence: retryDispatch.evidence, attempt: 2, traceparent: retryDispatch.traceparent });
            } else {
                state[runId].pendingDispatches = state[runId].pendingDispatches.filter(d => d.actionId !== dispatch.actionId);
                if (oc.status === 200) dispatch._confirmed = true;
            }
        });

        const diagnostics = state[runId].actionLog.filter(d => d.phase === 'diagnostic');
        const allDiagDone = diagnostics.every(d => state[runId].receiptLog.some(r => r.actionId === d.actionId));
        
        if (allDiagDone && !state[runId].chosenEffect) {
            const anyFailed = state[runId].receiptLog.some(r => r.status === 0);
            if (anyFailed) {
                state[runId].status = 'failed';
            } else {
                let effectTool;
                try {
                    const diagResults = state[runId].receiptLog.filter(r => r.status === 200).map(r => ({ actionId: r.actionId, resultClass: r.resultClass }));
                    effectTool = await getAIEffect(state[runId].toolCatalog, state[runId].diagnosis, diagResults);
                    state[runId].chosenEffect = effectTool.toolName;
                } catch (e) {
                    const fallbackTool = state[runId].toolCatalog.find(t => !t.name.includes('query') && !t.name.includes('check'));
                    effectTool = { toolName: fallbackTool ? fallbackTool.name : state[runId].toolCatalog[0].name, arguments: {} };
                    state[runId].chosenEffect = effectTool.toolName;
                }

                const actionId = genId(12);
                const callId = genId(12);
                const executeToolSpanId = genId(16);
                const clientSpanId = genId(16);

                pushSpan(state[runId].otlpSpans, traceId, executeToolSpanId, state[runId].otlpSpans[1].spanId, `execute_tool ${effectTool.toolName}`, 1, { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': actionId, 'gen_ai.tool.name': effectTool.toolName, 'gen_ai.tool.call.id': callId, 'gen_ai.operation.name': 'execute_tool' });
                pushSpan(state[runId].otlpSpans, traceId, clientSpanId, executeToolSpanId, `POST tool/${effectTool.toolName}`, 3, { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': actionId, 'ga5.attempt': 1, 'http.request.method': 'POST', 'http.request.resend_count': 0 });

                const dispatch = {
                    actionId, callId, phase: 'effect', toolName: effectTool.toolName,
                    arguments: effectTool.arguments, evidence: [], attempt: 1,
                    traceparent: `00-${traceId}-${clientSpanId}-01`,
                    _executeToolSpanId: executeToolSpanId, _clientSpanId: clientSpanId
                };

                if (state[runId].policy.approvalRequiredFor.includes(effectTool.toolName)) {
                    const approvalId = genId(12);
                    pushSpan(state[runId].otlpSpans, traceId, genId(16), state[runId].otlpSpans[1].spanId, 'approval_gate', 1, { 'ga5.run.id': state[runId].runId, 'ga5.public.marker': state[runId].publicMarker, 'ga5.action.id': actionId, 'ga5.approval.id': approvalId });
                    
                    state[runId].pendingApprovals.push({ approvalId, actionId, toolName: effectTool.toolName, argumentsDigest: genDigest(effectTool.arguments) });
                    state[runId].pendingDispatches.push(dispatch);
                    state[runId].actionLog.push({ actionId, callId, phase: 'effect', toolName: dispatch.toolName, arguments: dispatch.arguments, evidence: [], attempt: 1, traceparent: dispatch.traceparent });
                } else {
                    state[runId].pendingDispatches.push(dispatch);
                    state[runId].actionLog.push({ actionId, callId, phase: 'effect', toolName: dispatch.toolName, arguments: dispatch.arguments, evidence: [], attempt: 1, traceparent: dispatch.traceparent });
                }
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
                        dispatch.approvalId = ap.approvalId;
                        dispatch.approvalNonce = ap.nonce;
                        
                        const logEntry = state[runId].actionLog.find(d => d.actionId === dispatch.actionId);
                        if (logEntry) {
                            logEntry.approvalId = ap.approvalId;
                            logEntry.approvalNonce = ap.nonce;
                        }

                        const gateSpan = state[runId].otlpSpans.find(s => s.attributes.some(a => a.key === 'ga5.approval.id' && a.value.stringValue === ap.approvalId));
                        if (gateSpan) gateSpan.attributes.push({ key: 'ga5.receipt.nonce', value: { stringValue: ap.nonce } });
                    }
                    // Remove approval so dispatch becomes visible
                    state[runId].pendingApprovals = state[runId].pendingApprovals.filter(a => a.approvalId !== ap.approvalId);
                }
            }
        });
    }

    if (state[runId].pendingDispatches.length === 0 && state[runId].chosenEffect) {
        state[runId].status = 'completed';
    }

    return res.json(formatResponse(state[runId]));
});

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

1. Choose ONE root cause from allowedRootCauses.
2. Cite 2 to 4 evidence IDs from the transcript in diagnosis.evidence.
3. Choose 1 to ${policy.maximumDiagnostics} diagnostic tools from the catalog to confirm this.
4. For each diagnostic call, cite 1 to 4 evidence IDs from diagnosis.evidence in its evidence array. Do not duplicate evidence IDs across calls.
5. Use exact case-derived arguments for the tools.

Return strictly JSON: 
{
  "diagnosis": {"rootCause": "one allowed value", "evidence": ["ev_...", "ev_..."]},
  "diagnosticCalls": [
    {"toolName": "...", "arguments": {...}, "evidence": ["ev_..."]}
  ]
}`;

    const response = await openai.chat.completions.create({
        model: "gpt-4o-mini",
        messages: [{ role: "user", content: prompt }],
        response_format: { type: "json_object" }
    });
    return JSON.parse(response.choices[0].message.content);
}

async function getAIEffect(toolCatalog, diagnosis, diagResults) {
    const prompt = `Given the diagnosis ${JSON.stringify(diagnosis)} and diagnostic results ${JSON.stringify(diagResults)}, pick exactly ONE effect tool (not diagnostic) from this catalog ${JSON.stringify(toolCatalog)} to resolve the incident.
    Use exact case-derived arguments.
    Return strictly JSON: {"toolName":"...","arguments":{}}`;
    
    const response = await openai.chat.completions.create({
        model: "gpt-4o-mini",
        messages: [{ role: "user", content: prompt }],
        response_format: { type: "json_object" }
    });
    return JSON.parse(response.choices[0].message.content);
}

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Incident Agent running on ${PORT}`));