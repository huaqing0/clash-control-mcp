/**
 * Parse an integer environment setting without accepting partial numbers,
 * NaN, infinities, unsafe integers, or values outside the documented range.
 */
export function parseBoundedIntegerEnv(
  name: string,
  rawValue: string | undefined,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (rawValue === undefined) return defaultValue;
  if (!/^(?:0|[1-9]\d*)$/.test(rawValue)) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  const value = Number(rawValue);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}
