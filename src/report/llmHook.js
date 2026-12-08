// Optional LLM verdict layer. The CLI works fully WITHOUT this.
// Provider-agnostic: you supply the endpoint, model, and key via env vars, so
// no model id is hardcoded and you can point it at any current Claude model.
//
//   SECPACK_LLM_URL     e.g. https://api.anthropic.com/v1/messages
//   SECPACK_LLM_MODEL   e.g. a current Claude model id
//   SECPACK_LLM_KEY     your API key
//   SECPACK_LLM_HEADER  auth header name (default: x-api-key)
//
// When unset, --explain prints the prompt so you can paste it into any agent
// (including a Claude Code plugin wrapper) instead of calling an API.

function buildPrompt(result) {
  return [
    'You are a security triage assistant. Given these deterministic scan findings',
    '(JSON), write a short prioritized verdict for whether this app is safe to',
    'deploy/redeploy. Lead with the single most important blocker. Be concrete.',
    '',
    JSON.stringify({ verdict: result.verdict, findings: result.findings }, null, 2),
  ].join('\n');
}

async function callLlm(prompt) {
  const url = process.env.SECPACK_LLM_URL;
  const model = process.env.SECPACK_LLM_MODEL;
  const key = process.env.SECPACK_LLM_KEY;
  const headerName = process.env.SECPACK_LLM_HEADER || 'x-api-key';
  if (!url || !model || !key) return null;

  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'anthropic-version': '2023-06-01',
      [headerName]: key,
    },
    body: JSON.stringify({
      model,
      max_tokens: 1024,
      messages: [{ role: 'user', content: prompt }],
    }),
  });
  if (!res.ok) throw new Error(`LLM request failed: ${res.status}`);
  const data = await res.json();
  if (Array.isArray(data.content)) {
    return data.content.map((b) => b.text || '').join('');
  }
  return JSON.stringify(data);
}

export async function explain(result) {
  const prompt = buildPrompt(result);
  try {
    const out = await callLlm(prompt);
    if (out) return { mode: 'llm', text: out };
  } catch (e) {
    return { mode: 'error', text: `LLM hook error: ${e.message}`, prompt };
  }
  return {
    mode: 'prompt-only',
    text: 'No LLM endpoint configured (set SECPACK_LLM_URL/MODEL/KEY). Prompt below:',
    prompt,
  };
}
