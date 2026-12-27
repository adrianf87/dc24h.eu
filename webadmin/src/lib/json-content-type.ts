// Shared strict content-type policy for every private C++ API adapter.
// Do not accept lookalike prefixes, other charsets or multiple media types.
export const isJsonContentType = (value: unknown): boolean =>
  typeof value === "string" &&
  /^application\/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?[ \t]*$/i.test(value);
