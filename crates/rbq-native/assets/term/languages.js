// The one list of interface languages for RAGBAZ: Pieces, Dash, Rebekah,
// RebSync and www.ragbaz offer the same choice, in the same order and groups.
// docs/LANGUAGES.md says how a site uses it.
//
// Groups, in the order a picker shows them:
//   source     Swedish, the language the texts are written in
//   minority   Sweden's national minority languages (lag 2009:724)
//   sweden     languages many people in Sweden speak
//   world      the large world languages
// A site lists every language here, also the ones it has no texts for yet,
// and shows those in its fallback language. `available` is per site.

export const STORAGE_KEY = 'ragbaz.language';
export const URL_PARAM = 'lang';
export const SOURCE = 'sv';

export const GROUPS = Object.freeze([
  { id: 'source', sv: 'Källspråk', en: 'Source language' },
  { id: 'minority', sv: 'Nationella minoritetsspråk', en: 'National minority languages' },
  { id: 'sweden', sv: 'Språk som många talar i Sverige', en: 'Languages many people speak in Sweden' },
  { id: 'world', sv: 'Stora världsspråk', en: 'Large world languages' },
]);

// name: the language's own name. sv/en: its name in Swedish and English.
// fallback: what to show, in order, where a text is missing (Swedish last).
export const LANGUAGES = Object.freeze([
  { code: 'sv', name: 'Svenska', sv: 'svenska', en: 'Swedish', group: 'source', dir: 'ltr', fallback: [] },
  { code: 'fi', name: 'Suomi', sv: 'finska', en: 'Finnish', group: 'minority', dir: 'ltr', fallback: ['sv'] },
  { code: 'yi', name: 'ייִדיש', sv: 'jiddisch', en: 'Yiddish', group: 'minority', dir: 'rtl', fallback: ['en', 'sv'] },
  { code: 'fit', name: 'Meänkieli', sv: 'meänkieli', en: 'Meänkieli', group: 'minority', dir: 'ltr', fallback: ['fi', 'sv'] },
  { code: 'rom', name: 'Romani chib', sv: 'romani chib', en: 'Romani', group: 'minority', dir: 'ltr', fallback: ['sv'] },
  { code: 'se', name: 'Davvisámegiella', sv: 'nordsamiska', en: 'Northern Sami', group: 'minority', dir: 'ltr', fallback: ['sv'] },
  { code: 'smj', name: 'Julevsámegiella', sv: 'lulesamiska', en: 'Lule Sami', group: 'minority', dir: 'ltr', fallback: ['sv'] },
  { code: 'sma', name: 'Åarjelsaemien gïele', sv: 'sydsamiska', en: 'Southern Sami', group: 'minority', dir: 'ltr', fallback: ['sv'] },
  { code: 'ar', name: 'العربية', sv: 'arabiska', en: 'Arabic', group: 'sweden', dir: 'rtl', fallback: ['en', 'sv'] },
  { code: 'bs', name: 'Bosanski / Hrvatski / Srpski', sv: 'bosniska, kroatiska, serbiska', en: 'Bosnian, Croatian, Serbian', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'prs', name: 'دری', sv: 'dari', en: 'Dari', group: 'sweden', dir: 'rtl', fallback: ['fa', 'en', 'sv'] },
  { code: 'fa', name: 'فارسی', sv: 'persiska', en: 'Persian', group: 'sweden', dir: 'rtl', fallback: ['en', 'sv'] },
  { code: 'kmr', name: 'Kurmancî', sv: 'kurmanji (nordkurdiska)', en: 'Kurmanji (Northern Kurdish)', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'ckb', name: 'کوردیی ناوەندی', sv: 'sorani (centralkurdiska)', en: 'Sorani (Central Kurdish)', group: 'sweden', dir: 'rtl', fallback: ['en', 'sv'] },
  { code: 'ps', name: 'پښتو', sv: 'pashto', en: 'Pashto', group: 'sweden', dir: 'rtl', fallback: ['fa', 'en', 'sv'] },
  { code: 'pl', name: 'Polski', sv: 'polska', en: 'Polish', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'so', name: 'Soomaali', sv: 'somaliska', en: 'Somali', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'sq', name: 'Shqip', sv: 'albanska', en: 'Albanian', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'ti', name: 'ትግርኛ', sv: 'tigrinja', en: 'Tigrinya', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'tr', name: 'Türkçe', sv: 'turkiska', en: 'Turkish', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'uk', name: 'Українська', sv: 'ukrainska', en: 'Ukrainian', group: 'sweden', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'en', name: 'English', sv: 'engelska', en: 'English', group: 'world', dir: 'ltr', fallback: ['sv'] },
  { code: 'fr', name: 'Français', sv: 'franska', en: 'French', group: 'world', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'zh', name: '中文（简体）', sv: 'kinesiska', en: 'Chinese (Simplified)', group: 'world', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'ru', name: 'Русский', sv: 'ryska', en: 'Russian', group: 'world', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'es', name: 'Español', sv: 'spanska', en: 'Spanish', group: 'world', dir: 'ltr', fallback: ['en', 'sv'] },
  { code: 'de', name: 'Deutsch', sv: 'tyska', en: 'German', group: 'world', dir: 'ltr', fallback: ['en', 'sv'] },
].map(Object.freeze));

const BY_CODE = new Map(LANGUAGES.map(l => [l.code, l]));
// Browser tags that name a language here under another code.
const ALIASES = { hr: 'bs', sr: 'bs', ku: 'kmr', sme: 'se', fkv: 'fit', rmn: 'rom', rmf: 'rom', 'zh-hans': 'zh', 'zh-cn': 'zh', 'zh-sg': 'zh', 'zh-hant': null, 'zh-tw': null, 'zh-hk': null };

export const languageOf = code => BY_CODE.get(code) || null;

/** The listed language a BCP 47 tag names, or null. */
export function normalizeLanguage(tag) {
  if (typeof tag !== 'string' || tag.length > 35 || !/^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$/.test(tag)) return null;
  const lower = tag.toLowerCase();
  if (lower in ALIASES) return ALIASES[lower];
  if (BY_CODE.has(lower)) return lower;
  const base = lower.split('-')[0];
  if (base in ALIASES) return ALIASES[base];
  return BY_CODE.has(base) ? base : null;
}

/**
 * The language to show. An explicit choice (from the URL, then this site's
 * storage) wins; then the first browser language the site has texts for;
 * then `defaultLanguage`. A chosen language without texts is kept: the site
 * shows it in its fallback chain and says so.
 */
export function chooseLanguage({ url = null, stored = null, browser = [], available = [SOURCE], defaultLanguage = 'en' } = {}) {
  const fromUrl = url ? normalizeLanguage(new URL(url, 'https://x.invalid').searchParams.get(URL_PARAM) || '') : null;
  if (fromUrl) return { code: fromUrl, source: 'url' };
  const saved = normalizeLanguage(stored || '');
  if (saved) return { code: saved, source: 'stored' };
  for (const tag of browser) {
    const code = normalizeLanguage(tag);
    if (code && available.includes(code)) return { code, source: 'browser' };
  }
  return { code: available.includes(defaultLanguage) ? defaultLanguage : available[0] || SOURCE, source: 'default' };
}

/** The languages to try, in order, for a text: the language, its fallbacks, then Swedish. */
export function fallbackChain(code, available) {
  const l = languageOf(code) || languageOf(SOURCE);
  const chain = [l.code, ...l.fallback, SOURCE].filter((c, i, a) => a.indexOf(c) === i);
  return available ? chain.filter(c => available.includes(c)) : chain;
}

/**
 * A link to another RAGBAZ site that carries the chosen language, so the
 * choice follows the person without a shared cookie. Only http(s) links
 * change; the rest of the URL stays as it was.
 */
export function withLanguage(href, code) {
  if (!languageOf(code)) return href;
  try {
    const u = new URL(href);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return href;
    u.searchParams.set(URL_PARAM, code);
    return u.toString();
  } catch { return href; }
}

/** Groups with their languages, for a picker. `label` names each language for the reader. */
export function pickerGroups(available = [], uiLanguage = SOURCE) {
  const nameIn = uiLanguage === SOURCE ? 'sv' : 'en';
  return GROUPS.map(g => ({
    id: g.id,
    label: g[nameIn],
    languages: LANGUAGES.filter(l => l.group === g.id).map(l => ({
      code: l.code, dir: l.dir, available: available.includes(l.code),
      label: l.name.toLowerCase() === l[nameIn].toLowerCase() ? l.name : `${l.name} · ${l[nameIn]}`,
    })),
  }));
}
