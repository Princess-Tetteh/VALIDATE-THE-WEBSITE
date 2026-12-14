import { parse as parseHtml, type HTMLElement } from 'node-html-parser';
import type { NormalizedTarget } from '@/lib/url/parse-input';
import { getDomain } from 'tldts';

export interface LinkInfo {
  href: string;
  text: string;
  rel: string;
  resolved: string | null;
  hostname: string | null;
  isExternal: boolean;
  isHttp: boolean;
}

export interface ScriptInfo {
  src: string | null;
  inline: string;
  isExternal: boolean;
  hostname: string | null;
  isModule: boolean;
  crossOrigin: boolean;
}

export interface FormInfo {
  action: string | null;
  resolvedAction: string | null;
  actionHostname: string | null;
  externalAction: boolean;
  method: string;
  inputs: { type: string; name: string; placeholder: string; autocomplete: string }[];
  hasPassword: boolean;
  hasEmail: boolean;
  hasCardNumber: boolean;
  hasCvv: boolean;
  hasSeedPhrase: boolean;
  hasSsn: boolean;
  hasFileUpload: boolean;
}

export interface ParsedPage {
  html: string;
  title: string;
  metaDescription: string;
  ogTitle: string;
  ogSiteName: string;
  canonical: string | null;
  generator: string | null;
  language: string | null;
  links: LinkInfo[];
  scripts: ScriptInfo[];
  stylesheets: string[];
  images: { src: string; alt: string }[];
  iframes: { src: string; sandbox: string | null }[];
  forms: FormInfo[];
  metaRefresh: string | null;
  hasViewport: boolean;
  hasNoIndex: boolean;
  hasJsonLd: boolean;
  text: string;
  wordCount: number;
  copyrightYear: number | null;
  h1: string | null;
  headings: string[];
}

function attr(el: HTMLElement | null, name: string): string {
  return (el?.getAttribute(name) ?? '').trim();
}

function getText(el: HTMLElement): string {
  return el.textContent.replace(/\s+/g, ' ').trim();
}

function resolveSafe(
  href: string,
  base: string,
): { resolved: string | null; hostname: string | null } {
  if (!href) return { resolved: null, hostname: null };
  if (/^(javascript|data|blob|#|tel:|sms:)/i.test(href)) return { resolved: null, hostname: null };
  try {
    const url = new URL(href, base);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return { resolved: url.toString(), hostname: null };
    }
    return { resolved: url.toString(), hostname: url.hostname.toLowerCase() };
  } catch {
    return { resolved: null, hostname: null };
  }
}

function sameSite(a: string | null, b: string): boolean {
  if (!a) return false;
  if (a === b) return true;
  const da = getDomain(a);
  const db = getDomain(b);
  return Boolean(da && db && da === db);
}

const CARD_WORDS = /card\s*number|cardnumber|ccnum|credit\s*card|cc-number|card_number|pan\b/i;
const CVV_WORDS = /cvv|cvc|csc|security\s*code/i;
const SEED_WORDS =
  /seed|mnemonic|recovery\s*phrase|secret\s*phrase|private\s*key|12[\s-]*word|24[\s-]*word/i;
const SSN_WORDS = /ssn|social\s*security|national\s*insurance|nino|tin\b|tax\s*id/i;

/**
 * Parse the HTML of a page into a structured, safe snapshot.
 * No DOM APIs — runs in Node/serverless. Scripts and styles are stripped before
 * computing visible text so keyword analysis only sees what a human would read.
 */
export function parsePageHtml(html: string, target: NormalizedTarget): ParsedPage {
  const root = parseHtml(html, {
    lowerCaseTagName: true,
    comment: false,
    blockTextElements: { script: true, noscript: true, style: true },
  });

  const baseHref = attr(root.querySelector('base'), 'href');
  const base = baseHref && /^https?:\/\//i.test(baseHref) ? baseHref : target.url;

  const titleEl = root.querySelector('title');
  const title = titleEl ? getText(titleEl) : '';

  const metas = root.querySelectorAll('meta');
  let metaDescription = '';
  let ogTitle = '';
  let ogSiteName = '';
  let metaRefresh: string | null = null;
  let hasViewport = false;
  let hasNoIndex = false;

  for (const meta of metas) {
    const name = attr(meta, 'name').toLowerCase();
    const property = attr(meta, 'property').toLowerCase();
    const content = attr(meta, 'content');
    const httpEquiv = attr(meta, 'http-equiv').toLowerCase();
    if (name === 'description') metaDescription = content;
    if (property === 'og:title') ogTitle = content;
    if (property === 'og:site_name') ogSiteName = content;
    if (name === 'viewport') hasViewport = content.length > 0;
    if (name === 'robots' && /noindex/i.test(content)) hasNoIndex = true;
    if (httpEquiv === 'refresh') metaRefresh = content;
  }

  const generator = root.querySelector('meta[name="generator"]');
  const canonicalEl = root.querySelector('link[rel="canonical"]');
  const htmlEl = root.querySelector('html');
  const language = htmlEl ? attr(htmlEl, 'lang') : null;

  const links: LinkInfo[] = [];
  for (const a of root.querySelectorAll('a')) {
    const href = attr(a, 'href');
    if (!href) continue;
    const { resolved, hostname } = resolveSafe(href, base);
    const isExternal = Boolean(hostname && !sameSite(hostname, target.hostname));
    links.push({
      href,
      text: getText(a).slice(0, 120),
      rel: attr(a, 'rel'),
      resolved,
      hostname,
      isExternal,
      isHttp: Boolean(resolved && resolved.startsWith('http://')),
    });
  }

  const scripts: ScriptInfo[] = [];
  for (const s of root.querySelectorAll('script')) {
    const src = attr(s, 'src');
    const { hostname } = src ? resolveSafe(src, base) : { hostname: null };
    scripts.push({
      src: src || null,
      inline: src ? '' : (s.textContent ?? '').slice(0, 20_000),
      isExternal: Boolean(src),
      hostname,
      isModule: attr(s, 'type').toLowerCase() === 'module',
      crossOrigin: Boolean(attr(s, 'crossorigin')),
    });
  }

  const stylesheets: string[] = [];
  for (const l of root.querySelectorAll('link[rel="stylesheet"]')) {
    const href = attr(l, 'href');
    if (href) stylesheets.push(href);
  }

  const images: { src: string; alt: string }[] = [];
  for (const img of root.querySelectorAll('img')) {
    const src = attr(img, 'src') || attr(img, 'data-src');
    if (src) images.push({ src, alt: attr(img, 'alt') });
  }

  const iframes: { src: string; sandbox: string | null }[] = [];
  for (const frame of root.querySelectorAll('iframe')) {
    const src = attr(frame, 'src');
    iframes.push({ src, sandbox: frame.getAttribute('sandbox') ?? null });
  }

  const forms: FormInfo[] = [];
  for (const form of root.querySelectorAll('form')) {
    const action = attr(form, 'action');
    const { resolved, hostname } = action
      ? resolveSafe(action, base)
      : { resolved: base, hostname: target.hostname };
    const inputs: FormInfo['inputs'] = [];
    const sensitive = {
      password: false,
      email: false,
      card: false,
      cvv: false,
      seed: false,
      ssn: false,
      file: false,
    };

    for (const input of form.querySelectorAll('input, textarea, select')) {
      const rawType = attr(input, 'type').toLowerCase();
      const isTextarea = input.tagName.toLowerCase() !== 'input';
      const type = isTextarea ? 'textarea' : rawType || 'text';
      const name = attr(input, 'name');
      const placeholder = attr(input, 'placeholder');
      const autocomplete = attr(input, 'autocomplete');
      inputs.push({ type, name, placeholder, autocomplete });

      const haystack = `${name} ${placeholder} ${autocomplete} ${attr(input, 'id')}`;
      if (type === 'password') sensitive.password = true;
      if (type === 'email' || /e-?mail/i.test(haystack)) sensitive.email = true;
      if (CARD_WORDS.test(haystack)) sensitive.card = true;
      if (CVV_WORDS.test(haystack)) sensitive.cvv = true;
      if (SEED_WORDS.test(haystack)) sensitive.seed = true;
      if (SSN_WORDS.test(haystack)) sensitive.ssn = true;
      if (type === 'file') sensitive.file = true;
    }

    forms.push({
      action: action || null,
      resolvedAction: resolved,
      actionHostname: hostname,
      externalAction: Boolean(hostname && !sameSite(hostname, target.hostname)),
      method: (form.getAttribute('method') ?? 'get').toLowerCase(),
      inputs,
      hasPassword: sensitive.password,
      hasEmail: sensitive.email,
      hasCardNumber: sensitive.card,
      hasCvv: sensitive.cvv,
      hasSeedPhrase: sensitive.seed,
      hasSsn: sensitive.ssn,
      hasFileUpload: sensitive.file,
    });
  }

  const hasJsonLd = root.querySelectorAll('script[type="application/ld+json"]').length > 0;

  const headings: string[] = [];
  for (const h of root.querySelectorAll('h1, h2')) {
    const text = getText(h);
    if (text) headings.push(text.slice(0, 140));
    if (headings.length >= 40) break;
  }
  const h1 = root.querySelector('h1') ? getText(root.querySelector('h1')!) : null;

  // Visible text: strip non-content elements from a fresh parse.
  const textRoot = parseHtml(html, {
    blockTextElements: { script: true, noscript: true, style: true },
  });
  textRoot.querySelectorAll('script, style, noscript, svg, template').forEach((n) => n.remove());
  const body = textRoot.querySelector('body') ?? textRoot;
  const text = body.textContent
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120_000);
  const wordCount = text ? text.split(/\s+/).filter(Boolean).length : 0;

  const yearMatch = text.match(/(?:©|\(c\)|copyright)\s*(?:\d{4}\s*[-–—]\s*)?((?:19|20)\d{2})/i);
  const copyrightYear = yearMatch?.[1] ? Number(yearMatch[1]) : null;

  return {
    html,
    title: title.slice(0, 300),
    metaDescription: metaDescription.slice(0, 500),
    ogTitle: ogTitle.slice(0, 300),
    ogSiteName: ogSiteName.slice(0, 200),
    canonical: canonicalEl ? attr(canonicalEl, 'href') : null,
    generator: generator ? attr(generator, 'content') : null,
    language,
    links,
    scripts,
    stylesheets,
    images,
    iframes,
    forms,
    metaRefresh,
    hasViewport,
    hasNoIndex,
    hasJsonLd,
    text,
    wordCount,
    copyrightYear,
    h1,
    headings,
  };
}
