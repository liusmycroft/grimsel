export function syntheticKeyPrefix(kind: 'adm' | 'agt'): string {
  return ['grk', kind, ''].join('_');
}

export function syntheticKey(kind: 'adm' | 'agt', suffix: string): string {
  return `${syntheticKeyPrefix(kind)}${suffix}`;
}
