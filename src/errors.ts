/**
 * Bad input or an environment problem: the tool cannot give a verdict.
 * The CLI maps it to exit code 2, so CI never mistakes it for a pass or a finding.
 */
export class InputError extends Error {
  override name = 'InputError';
}
