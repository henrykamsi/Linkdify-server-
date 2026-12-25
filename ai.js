// One place that talks to the AI provider chosen in the dashboard.
import fetch from 'node-fetch';
import admin from 'firebase-admin';

export const NOT_SURE = "Sorry, I'm not sure about that.";
const GEMINI_FALLBACK = ['gemini-3.8-flash', 'gemini-3.6-flash', 'gemini-2.5-flash'];
const settingsRef = () => admin.firestore().collection('admin_config').doc('ai_settings');

let unsealFn = x => x;
export const useUnseal = fn => { unsealFn = fn; };

export async function aiSettings() {
  const d = (await settingsRef().get()).data() || {};
  let apiKey = '';
  if (d.sealedKey) apiKey = unsealFn(d.sealedKey);
  else apiKey = d.geminiApiKey || '';
  return { provider: d.provider || 'gemini', model: d.model || '', dailyLimit: Number(d.dailyLimit) || 20, apiKey };
}

async function send(url, headers, body) {
  const r = await fetch(url, { method: body ? 'POST' : 'GET', headers: { 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  const d = await r.json();
  if (!r.ok || d.error) throw new Error(d.error?.message || 'AI error ' + r.status);
  return d;
}

const BASE = { openai: 'https://api.openai.com/v1', groq: 'https://api.groq.com/openai/v1' };
const claude = key => ({ 'x-api-key': key, 'anthropic-version': '2023-06-01' });

export async function listModels(provider, key) {
  if (provider === 'gemini') return (await send('https://generativelanguage.googleapis.com/v1beta/models?pageSize=200', { 'x-goog-api-key': key })).models.map(m => m.name.replace('models/', ''));
  if (provider === 'claude') return (await send('https://api.anthropic.com/v1/models?limit=100', claude(key))).data.map(m => m.id);
  if (!BASE[provider]) throw new Error('Unknown provider');
  return (await send(BASE[provider] + '/models', { Authorization: 'Bearer ' + key })).data.map(m => m.id);
}

export async function askAI(cfg, system, question) {
  const { provider, model, apiKey } = cfg;
  if (provider === 'gemini') {
    let last;
    for (const m of [...new Set([model, ...GEMINI_FALLBACK].filter(Boolean))]) {
      try {
        const d = await send('https://generativelanguage.googleapis.com/v1beta/interactions', { 'x-goog-api-key': apiKey }, { model: m, input: system + '\n\nUSER: ' + question });
        const text = (d.steps || []).filter(s => s.type === 'model_output').flatMap(s => s.content || []).filter(c => c.type === 'text').map(c => c.text).join('');
        if (text) return text;
      } catch (e) { last = e; }
    }
    throw last || new Error('The AI returned no reply');
  }
  if (!model) throw new Error('Choose an AI model in the dashboard');
  if (provider === 'claude') {
    const d = await send('https://api.anthropic.com/v1/messages', claude(apiKey), { model, max_tokens: 1024, system, messages: [{ role: 'user', content: question }] });
    return d.content.filter(c => c.type === 'text').map(c => c.text).join('');
  }
  if (!BASE[provider]) throw new Error('Unknown provider');
  const d = await send(BASE[provider] + '/chat/completions', { Authorization: 'Bearer ' + apiKey }, { model, messages: [{ role: 'system', content: system }, { role: 'user', content: question }] });
  return d.choices?.[0]?.message?.content || '';
}

// Notes written in the dashboard. Apps named in the question come first so they are never cut off.
export async function knowledgeFor(apps, question = '') {
  const snap = await admin.firestore().collection('hgt_knowledge').get();
  const notes = {};
  snap.forEach(d => { notes[d.id] = d.data().text || ''; });
  const q = question.toLowerCase();
  const named = a => q.includes(String(a.name || '').toLowerCase().split(':')[0].trim()) ? 0 : 1;
  return [...apps].filter(a => notes[a.id]).sort((a, b) => named(a) - named(b))
    .map(a => `### ${a.name}\n${notes[a.id]}`).join('\n\n').slice(0, 30000);
}
