export function syntheticKey(kind: "adm" | "agt", suffix: string): string {
  return ["grk", kind, suffix].join("_");
}
