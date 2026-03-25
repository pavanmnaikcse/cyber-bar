/**
 * SafeScan AI — Gemini API Service
 * 
 * Handles all communication with the Gemini 2.5 Flash API.
 * Uses expected JSON output generation config when structured responses are required.
 */
class GeminiService {
  static getApiKey() {
    return localStorage.getItem('GEMINI_API_KEY') || '';
  }

  /**
   * Core fetch wrapper for Gemini API
   * @param {string} prompt - The user prompt
   * @param {boolean} expectJson - Whether to enforce responseMimeType: application/json
   * @param {Array} history - Array of {role: 'user'|'model', text: '...'} for multi-turn chats
   */
  static async _fetch(prompt, expectJson = true, history = []) {
    const key = this.getApiKey();
    if (!key) throw new Error('NO_KEY');

    // Convert history format to Gemini format
    const contents = history.map(m => ({
      role: m.role || 'user',
      parts: [{ text: String(m.text || '') }]
    }));
    
    // Add current prompt
    if (prompt) {
      contents.push({ role: 'user', parts: [{ text: prompt }] });
    }

    const payload = {
      contents,
      generationConfig: {
        temperature: 0.2, // slightly lower to keep formats strict
      }
    };
    
    if (expectJson) {
      payload.generationConfig.responseMimeType = 'application/json';
    }

    try {
      const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${key}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(payload)
      });
      
      const data = await res.json();
      
      if (!res.ok) {
        if (res.status === 429) throw new Error('QUOTA_EXCEEDED');
        if (res.status === 400 && data.error?.message?.toLowerCase().includes('api key not valid')) {
          throw new Error('INVALID_KEY');
        }
        throw new Error(data.error?.message || 'API_ERROR');
      }

      const parts = data.candidates?.[0]?.content?.parts;
      if (!parts || parts.length === 0 || !parts[0].text) {
        throw new Error('EMPTY_RESPONSE');
      }

      const text = parts[0].text.trim();
      
      if (expectJson) {
        try {
          return JSON.parse(text);
        } catch (e) {
          // If Gemini returns markdown block despite JSON config (happens occasionally)
          const match = text.match(/\{[\s\S]*\}/);
          if (match) return JSON.parse(match[0]);
          throw new Error('JSON_PARSE_FAILED');
        }
      }
      return text;
      
    } catch (err) {
      // Pass through known errors, catch network failures as API_ERROR
      if (['NO_KEY', 'QUOTA_EXCEEDED', 'INVALID_KEY', 'EMPTY_RESPONSE', 'JSON_PARSE_FAILED'].includes(err.message)) {
        throw err;
      }
      throw new Error('API_ERROR');
    }
  }

  static async testApiKey(key) {
    if (!key) return { success: false, error: 'NO_KEY' };
    try {
      const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=${key}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          contents: [{ role: 'user', parts: [{ text: 'Respond with exactly: {"status": "ok"}' }] }],
          generationConfig: { responseMimeType: 'application/json' }
        })
      });
      
      if (!res.ok) {
        if (res.status === 429) return { success: false, error: 'QUOTA_EXCEEDED' };
        return { success: false, error: 'INVALID_KEY' };
      }
      return { success: true };
    } catch (e) {
      return { success: false, error: 'NETWORK_ERROR' };
    }
  }

  static async analyzeURL(url) {
    const prompt = `Analyze this URL for phishing, malware, and suspicious indicators (e.g. typosquatting, long subdomains, IP addresses instead of domains, malicious keywords):
URL: ${url}

Return ONLY a JSON object with this exact structure:
{
  "score": number (0-100 risk score, 100 being most dangerous),
  "risk": string ("safe", "low", "medium", "high"),
  "verdict": string (short 2-5 word conclusion, e.g., "Likely Phishing" or "Safe Domain"),
  "explanation": string (2-3 sentences explaining exactly why it is safe or dangerous),
  "highlights": array of strings (short 1-3 word red flags like "IP Address", "Missing HTTPS", "Misspelled Brand", "Safe TLD". max 4 items)
}`;
    return this._fetch(prompt, true);
  }

  static async analyzeEmail(emailText) {
    const prompt = `Analyze this email content for signs of phishing, scams, urgency tactics, fake authority, or credential harvesting:
EMAIL CONTENT:
${emailText}

Return ONLY a JSON object with this exact structure:
{
  "score": number (0-100 risk score),
  "risk": string ("safe", "low", "medium", "high"),
  "verdict": string (short 2-5 word conclusion),
  "explanation": string (2-3 sentences explaining exactly why),
  "highlights": array of strings (short 1-3 word red flags like "Urgency Tactic", "Gift Card Scam", "Fake Invoice", max 4 items)
}`;
    return this._fetch(prompt, true);
  }

  static async checkFile(fileName) {
    const prompt = `Analyze this file name and extension for potential security risks, malware types, and suspicious naming patterns like double extensions:
FILENAME: ${fileName}

Return ONLY a JSON object with this exact structure:
{
  "score": number (0-100 risk score),
  "risk": string ("safe", "low", "medium", "high"),
  "verdict": string (short 2-5 word conclusion, e.g., "Executable Malware Risk" or "Standard Document"),
  "explanation": string (2-3 sentences explaining risks associated with this extension),
  "highlights": array of strings (red flags like "Executable Code", "Script File", "Double Extension", max 4 items)
}`;
    return this._fetch(prompt, true);
  }

  static async checkPhone(phoneStr) {
    const prompt = `Analyze this phone number for scam patterns (e.g., repeating digits, common spoofed prefixes, invalid length, or known fraud blocks):
PHONE NUMBER: ${phoneStr}

Return ONLY a JSON object with this exact structure:
{
  "score": number (0-100 risk score),
  "risk": string ("safe", "low", "medium", "high"),
  "verdict": string (short 2-5 word conclusion),
  "explanation": string (2-3 sentences explaining exact risks),
  "highlights": array of strings (red flags like "Repeated Digits", "Invalid Length", "Premium Rate", max 4 items)
}`;
    return this._fetch(prompt, true);
  }

  static async getScamAlerts() {
    const prompt = `Generate a realistic summary of the top 6 current, real-world cyber scam campaigns (e.g., tax scams, parcel delivery phishing, fake tech support, crypto fraud).
Make them sound modern and urgent.

Return ONLY a JSON object with this exact structure containing an array of 6 items:
{
  "alerts": [
    {
      "title": string (3-6 words),
      "description": string (1-2 clear sentences explaining the scam mechanism),
      "level": string ("high", "medium", "low")
    }
  ]
}`;
    const result = await this._fetch(prompt, true);
    return result.alerts || [];
  }

  static async chatWithBot(message, history = []) {
    const systemInstruction = `You are SafeScan AI, an expert cybersecurity assistant. 
Keep your answers brief, friendly, and highly factual. Focus on actionable security advice, explaining phishing, malware, passwords, and safe browsing.
Format responses elegantly using simple plaintext, standard punctuation, and short paragraphs. Avoid aggressive markdown. Do not hallucinate tools outside your UI (the UI has URL, Email, Phone, and File scanning tabs).`;
    
    // Prefix the first message with system instruction implicitly
    const engineeredPrompt = history.length === 0 
      ? `${systemInstruction}\n\nUser Question: ${message}`
      : message;

    return this._fetch(engineeredPrompt, false, history);
  }
}

window.GeminiService = GeminiService;
