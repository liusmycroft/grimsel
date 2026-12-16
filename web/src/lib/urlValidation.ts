// Strict URL validation to block javascript:/data:/file: injection and detect cross-origin switches.

export interface UrlValidationResult {
  valid: boolean;
  normalized: string;
  error?: string;
}

/**
 * Allows only relative paths starting with a single '/' (excluding '//protocol-relative')
 * or absolute http:// / https:// URLs.
 */
export function validateHttpUrl(raw: string): UrlValidationResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, normalized: '', error: 'URL 不能为空' };
  }

  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//')) {
      return { valid: false, normalized: '', error: '禁止使用协议相对 URL (//...)' };
    }
    return { valid: true, normalized: trimmed.replace(/\/+$/, '') || '/' };
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return {
        valid: false,
        normalized: '',
        error: `仅允许 http://、https:// 或站内相对路径，已拦截协议 ${parsed.protocol}`,
      };
    }
    return { valid: true, normalized: trimmed.replace(/\/+$/, '') };
  } catch {
    return { valid: false, normalized: '', error: `无效的 URL 格式：${trimmed}` };
  }
}

/**
 * Resolves the effective origin of a validated URL relative to window.location.origin.
 */
export function getEffectiveOrigin(
  raw: string,
  baseOrigin: string = typeof window !== 'undefined' && window.location?.origin
    ? window.location.origin
    : 'http://localhost',
): string | null {
  const checked = validateHttpUrl(raw);
  if (!checked.valid) return null;
  try {
    return new URL(checked.normalized, baseOrigin).origin;
  } catch {
    return null;
  }
}

export function isSameEffectiveOrigin(
  a: string,
  b: string,
  baseOrigin?: string,
): boolean {
  const oa = getEffectiveOrigin(a, baseOrigin);
  const ob = getEffectiveOrigin(b, baseOrigin);
  return Boolean(oa && ob && oa === ob);
}
